import { mkdtemp, rm, writeFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { DEFAULT_CONFIG_YAML } from '../src/config/defaults.js';
import { findConfigFile, parseConfigContent, validateConfig } from '../src/config/load.js';
import { configSchema } from '../src/config/schema.js';

let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'mcp-shield-config-'));
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe('valores por defecto', () => {
  it('un objeto vacío produce una configuración completa', () => {
    const config = configSchema.parse({});

    expect(config.version).toBe(1);
    expect(config.tools.default).toBe('allow');
    expect(config.secrets.enabled).toBe(true);
    expect(config.secrets.action).toBe('redact');
    expect(config.injection.action).toBe('warn');
    expect(config.budget.toolCallsPerMinute).toBe(60);
    expect(config.audit.enabled).toBe(true);
  });

  it('falla cerrado: sin terminal para confirmar, se bloquea', () => {
    expect(configSchema.parse({}).prompt.fallback).toBe('block');
  });

  it('no registra los argumentos por defecto', () => {
    expect(configSchema.parse({}).audit.includeArguments).toBe(false);
  });

  it('no reenvía por stdout la salida no-JSON del servidor', () => {
    expect(configSchema.parse({}).log.passthroughNonJson).toBe(false);
  });

  it('no incluye detectores de PII por defecto', () => {
    const detectores = configSchema.parse({}).secrets.detectors;

    // Email y tarjeta generan demasiados falsos positivos en código para
    // activarlos sin que el usuario lo pida.
    expect(detectores).not.toContain('email');
    expect(detectores).not.toContain('credit_card');
    expect(detectores).toContain('aws');
  });
});

describe('validación', () => {
  it('rechaza una acción de herramienta desconocida', () => {
    expect(() =>
      validateConfig({ tools: { rules: [{ match: 'bash', action: 'explotar' }] } }, null),
    ).toThrowError(/tools\.rules/);
  });

  it('rechaza un umbral de inyección fuera de rango', () => {
    expect(() => validateConfig({ injection: { threshold: 0 } }, null)).toThrowError(/threshold/);
  });

  it('rechaza una versión de formato desconocida', () => {
    expect(() => validateConfig({ version: 2 }, null)).toThrowError(/version/);
  });

  it('enumera todos los problemas de una vez', () => {
    expect(() =>
      validateConfig({ injection: { threshold: 0 }, budget: { toolCallsPerMinute: 0 } }, null),
    ).toThrowError(/threshold[\s\S]*toolCallsPerMinute/);
  });

  it('un fichero vacío equivale a la configuración por defecto', () => {
    expect(validateConfig(null, null).tools.default).toBe('allow');
  });
});

describe('interpretación de ficheros', () => {
  it('lee YAML', () => {
    const raw = parseConfigContent(
      'version: 1\ntools:\n  default: block\n',
      '/x/mcp-shield.config.yaml',
    );

    expect(validateConfig(raw, null).tools.default).toBe('block');
  });

  it('lee JSON', () => {
    const raw = parseConfigContent(
      '{"version":1,"tools":{"default":"ask"}}',
      '/x/mcp-shield.config.json',
    );

    expect(validateConfig(raw, null).tools.default).toBe('ask');
  });

  it('da un error claro con YAML mal formado', () => {
    expect(() =>
      parseConfigContent('tools:\n  - a\n b: c\n', '/x/mcp-shield.config.yaml'),
    ).toThrowError(/No se pudo interpretar/);
  });

  it('la plantilla que genera init es válida', () => {
    const raw = parseConfigContent(DEFAULT_CONFIG_YAML, 'mcp-shield.config.yaml');
    const config = validateConfig(raw, null);

    // La plantilla debe traer una política útil de partida, no un fichero vacío.
    expect(config.tools.rules.length).toBeGreaterThan(0);
    expect(config.tools.rules.some((r) => r.action === 'ask')).toBe(true);
    expect(config.tools.rules.some((r) => r.action === 'block')).toBe(true);
  });

  it('la plantilla protege las herramientas destructivas más comunes', () => {
    const config = validateConfig(
      parseConfigContent(DEFAULT_CONFIG_YAML, 'mcp-shield.config.yaml'),
      null,
    );

    const peligrosas = ['bash', 'delete_file', 'drop_table', 'read_env'];

    for (const herramienta of peligrosas) {
      const regla = config.tools.rules.find((r) =>
        new RegExp(`^(?:${r.match})$`, 'i').test(herramienta),
      );
      expect(regla, `"${herramienta}" debería estar cubierta por la plantilla`).toBeDefined();
      expect(regla?.action).not.toBe('allow');
    }
  });
});

describe('localización del fichero', () => {
  it('encuentra la configuración en el directorio indicado', async () => {
    const path = join(dir, 'mcp-shield.config.yaml');
    await writeFile(path, 'version: 1\n', 'utf8');

    expect(findConfigFile(dir, dir)).toBe(path);
  });

  it('sube por el árbol de directorios hasta encontrarla', async () => {
    const path = join(dir, 'mcp-shield.config.yaml');
    await writeFile(path, 'version: 1\n', 'utf8');

    const anidado = join(dir, 'a', 'b', 'c');
    await mkdir(anidado, { recursive: true });

    expect(findConfigFile(anidado, dir)).toBe(path);
  });

  it('recurre a ~/.mcp-shield/ si no hay nada en el proyecto', async () => {
    const home = await mkdtemp(join(tmpdir(), 'mcp-shield-home-'));
    const globalDir = join(home, '.mcp-shield');
    await mkdir(globalDir, { recursive: true });

    const path = join(globalDir, 'mcp-shield.config.yaml');
    await writeFile(path, 'version: 1\n', 'utf8');

    const vacio = await mkdtemp(join(tmpdir(), 'mcp-shield-vacio-'));

    expect(findConfigFile(vacio, home)).toBe(path);

    await rm(home, { recursive: true, force: true });
    await rm(vacio, { recursive: true, force: true });
  });

  it('devuelve null si no existe en ningún sitio', async () => {
    const vacio = await mkdtemp(join(tmpdir(), 'mcp-shield-nada-'));
    const home = await mkdtemp(join(tmpdir(), 'mcp-shield-sinhome-'));

    expect(findConfigFile(vacio, home)).toBeNull();

    await rm(vacio, { recursive: true, force: true });
    await rm(home, { recursive: true, force: true });
  });
});
