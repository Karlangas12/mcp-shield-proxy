/**
 * Informe de latencia, para ejecutar a mano y ver las cifras reales.
 *
 * No es un test: los tests comprueban el umbral; esto imprime los números para
 * poder comparar entre versiones y detectar regresiones graduales.
 *
 *   npx tsx packages/mcp-shield-proxy/tests/latency-report.ts
 */

import { configSchema } from '../src/config/schema.js';
import { createInspector } from '../src/inspector.js';
import type { JsonRpcRequest, JsonRpcResponse } from '../src/jsonrpc/types.js';

const config = configSchema.parse({
  tools: {
    rules: [
      { match: '(bash|shell|exec)', action: 'block' },
      { match: '(delete_file|rm)', action: 'block' },
    ],
  },
});

const inspector = createInspector({ config });

function percentile(samples: readonly number[], p: number): number {
  const sorted = [...samples].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))] ?? 0;
}

async function bench(name: string, operation: () => Promise<unknown>): Promise<void> {
  for (let i = 0; i < 300; i += 1) await operation();

  const samples: number[] = [];
  for (let i = 0; i < 3_000; i += 1) {
    const start = process.hrtime.bigint();
    await operation();
    samples.push(Number(process.hrtime.bigint() - start) / 1_000_000);
  }

  const media = samples.reduce((sum, v) => sum + v, 0) / samples.length;

  process.stdout.write(
    `${name.padEnd(38)} ` +
      `media ${media.toFixed(4)} ms  ` +
      `p50 ${percentile(samples, 50).toFixed(4)} ms  ` +
      `p99 ${percentile(samples, 99).toFixed(4)} ms  ` +
      `máx ${Math.max(...samples).toFixed(4)} ms\n`,
  );
}

let id = 0;

const codigo = Array.from(
  { length: 80 },
  (_u, i) => `export function funcion${i}(p: string): string { return p; }`,
).join('\n');

process.stdout.write('\nLatencia añadida por la inspección (presupuesto: 5 ms)\n');
process.stdout.write(`${'─'.repeat(100)}\n`);

await bench('llamada permitida', () => {
  id += 1;
  const message: JsonRpcRequest = {
    jsonrpc: '2.0',
    id,
    method: 'tools/call',
    params: { name: 'read_file', arguments: { path: '/home/u/proyecto/src/index.ts' } },
  };
  return inspector.inspectOutbound(message);
});

await bench('llamada bloqueada', () => {
  id += 1;
  const message: JsonRpcRequest = {
    jsonrpc: '2.0',
    id,
    method: 'tools/call',
    params: { name: 'bash', arguments: { command: 'ls -la' } },
  };
  return inspector.inspectOutbound(message);
});

await bench('respuesta limpia (~4 KB)', () => {
  id += 1;
  const message: JsonRpcResponse = {
    jsonrpc: '2.0',
    id,
    result: { content: [{ type: 'text', text: codigo }] },
  };
  return inspector.inspectInbound(message);
});

await bench('respuesta con secreto (~4 KB)', () => {
  id += 1;
  const message: JsonRpcResponse = {
    jsonrpc: '2.0',
    id,
    result: {
      content: [{ type: 'text', text: `${codigo}\nAWS_KEY=AKIAIOSFODNN7EXAMPLE` }],
    },
  };
  return inspector.inspectInbound(message);
});

process.stdout.write(`${'─'.repeat(100)}\n\n`);
