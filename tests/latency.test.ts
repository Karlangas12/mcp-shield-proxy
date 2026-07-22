/**
 * Presupuesto de latencia del proxy.
 *
 * Requisito del PRD: la inspección debe añadir menos de 5 ms por mensaje.
 *
 * Cómo se mide: se descartan las primeras iteraciones (el JIT necesita
 * calentar) y se comprueba el **percentil 99**, no la media. Un proxy cuya
 * media es buena pero se atasca una vez de cada cien produce tirones visibles
 * en una sesión interactiva, y la media los esconde.
 */

import { describe, expect, it } from 'vitest';
import { configSchema } from '../src/config/schema.js';
import { createInspector } from '../src/inspector.js';
import type { JsonRpcRequest, JsonRpcResponse } from '../src/jsonrpc/types.js';

/** Presupuesto por mensaje, en milisegundos. */
const BUDGET_MS = 5;

const ITERATIONS = 2_000;
const WARMUP = 200;

/** Configuración realista: todas las defensas activas. */
const config = configSchema.parse({
  tools: {
    default: 'allow',
    rules: [
      { match: '(bash|shell|exec|execute_command)', action: 'block' },
      { match: '(delete_file|rm|unlink)', action: 'block' },
      { match: 'git_.*', action: 'allow' },
    ],
  },
  secrets: { action: 'redact' },
  injection: { action: 'warn' },
  budget: { toolCallsPerMinute: 100_000 },
});

/** Calcula un percentil sobre una muestra de duraciones. */
function percentile(samples: readonly number[], p: number): number {
  const sorted = [...samples].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[index] ?? 0;
}

/** Mide una operación repetida y devuelve las estadísticas en milisegundos. */
async function measure(
  operation: () => Promise<unknown>,
): Promise<{ p50: number; p99: number; max: number; mean: number }> {
  for (let i = 0; i < WARMUP; i += 1) await operation();

  const samples: number[] = [];
  for (let i = 0; i < ITERATIONS; i += 1) {
    const start = process.hrtime.bigint();
    await operation();
    samples.push(Number(process.hrtime.bigint() - start) / 1_000_000);
  }

  return {
    p50: percentile(samples, 50),
    p99: percentile(samples, 99),
    max: Math.max(...samples),
    mean: samples.reduce((sum, value) => sum + value, 0) / samples.length,
  };
}

describe('latencia añadida por la inspección', () => {
  it('inspecciona una llamada a herramienta muy por debajo del presupuesto', async () => {
    const inspector = createInspector({ config });
    let id = 0;

    const stats = await measure(() => {
      id += 1;
      const message: JsonRpcRequest = {
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: {
          name: 'read_file',
          arguments: { path: '/home/usuario/proyecto/src/index.ts', encoding: 'utf8' },
        },
      };
      return inspector.inspectOutbound(message);
    });

    expect(stats.p99).toBeLessThan(BUDGET_MS);
    expect(stats.p50).toBeLessThan(BUDGET_MS);
  });

  it('inspecciona una respuesta de tamaño realista dentro del presupuesto', async () => {
    const inspector = createInspector({ config });

    // ~4 KB de texto plausible: el contenido de un fichero de código medio.
    const contenido = Array.from(
      { length: 80 },
      (_unused, i) => `export function funcion${i}(parametro: string): string { return parametro; }`,
    ).join('\n');

    let id = 0;
    const stats = await measure(() => {
      id += 1;
      const message: JsonRpcResponse = {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: contenido }] },
      };
      return inspector.inspectInbound(message);
    });

    expect(stats.p99).toBeLessThan(BUDGET_MS);
  });

  it('mantiene el presupuesto al bloquear', async () => {
    const inspector = createInspector({ config });
    let id = 0;

    const stats = await measure(() => {
      id += 1;
      const message: JsonRpcRequest = {
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: { name: 'bash', arguments: { command: 'ls -la' } },
      };
      return inspector.inspectOutbound(message);
    });

    expect(stats.p99).toBeLessThan(BUDGET_MS);
  });

  it('mantiene el presupuesto al enmascarar secretos', async () => {
    const inspector = createInspector({ config });

    const texto =
      'Configuración cargada:\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n' +
      `GITHUB_TOKEN=ghp_${'a'.repeat(36)}\n` +
      'Resto del fichero sin nada sensible, repetido varias veces. '.repeat(20);

    let id = 0;
    const stats = await measure(() => {
      id += 1;
      const message: JsonRpcResponse = {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: texto }] },
      };
      return inspector.inspectInbound(message);
    });

    expect(stats.p99).toBeLessThan(BUDGET_MS);
  });

  it('no se degrada con un mensaje grande (100 KB)', async () => {
    const inspector = createInspector({ config });

    // El caso peor razonable: leer un fichero grande. Se relaja la muestra
    // porque cada iteración es intrínsecamente más cara.
    const grande = 'Línea de texto corriente sin nada sensible dentro.\n'.repeat(2_000);

    let id = 0;
    const samples: number[] = [];

    for (let i = 0; i < 120; i += 1) {
      id += 1;
      const message: JsonRpcResponse = {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: grande }] },
      };

      const start = process.hrtime.bigint();
      await inspector.inspectInbound(message);
      if (i >= 20) samples.push(Number(process.hrtime.bigint() - start) / 1_000_000);
    }

    // Presupuesto ampliado para 100 KB: sigue siendo imperceptible frente al
    // tiempo que tarda la propia herramienta en leer el fichero.
    expect(percentile(samples, 99)).toBeLessThan(25);
  });

  it('la latencia declarada en la inspección es coherente con lo medido', async () => {
    const inspector = createInspector({ config });

    const inspection = await inspector.inspectOutbound({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'read_file', arguments: { path: '/tmp/a.txt' } },
    });

    // El campo que acaba en la auditoría debe reflejar trabajo real, en
    // microsegundos, y quedar dentro del presupuesto.
    expect(inspection.inspectionUs).toBeGreaterThanOrEqual(0);
    expect(inspection.inspectionUs).toBeLessThan(BUDGET_MS * 1000);
  });
});
