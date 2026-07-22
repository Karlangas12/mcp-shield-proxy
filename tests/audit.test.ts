import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  canonicalize,
  computeHash,
  createAuditLog,
  expandPath,
  verifyAuditLog,
  type AuditRecord,
  type SignedAuditRecord,
} from '../src/audit.js';

let dir: string;
let logPath: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'mcp-shield-test-'));
  logPath = join(dir, 'audit.log');
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

/** Lee el registro como lista de objetos. */
async function readRecords(): Promise<SignedAuditRecord[]> {
  const content = await readFile(logPath, 'utf8');
  return content
    .split('\n')
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line) as SignedAuditRecord);
}

/** Registro de ejemplo. */
const sample = {
  server: 'servidor-prueba',
  direction: 'outbound',
  method: 'tools/call',
  tool: 'bash',
  verdict: 'BLOCKED',
  reasons: ['tools:bash: Ejecuta comandos arbitrarios.'],
  inspectionUs: 120,
} as const;

describe('serialización canónica', () => {
  it('ordena las claves para que el hash no dependa del orden', () => {
    expect(canonicalize({ b: 1, a: 2 })).toBe(canonicalize({ a: 2, b: 1 }));
  });

  it('descarta las propiedades indefinidas', () => {
    expect(canonicalize({ a: 1, b: undefined })).toBe('{"a":1}');
  });

  it('recorre listas y objetos anidados', () => {
    expect(canonicalize({ lista: [{ z: 1, a: 2 }] })).toBe('{"lista":[{"a":2,"z":1}]}');
  });
});

describe('escritura del registro', () => {
  it('escribe una línea JSONL por registro con secuencia creciente', async () => {
    const audit = await createAuditLog({ path: logPath, sign: true, now: () => 1_700_000_000_000 });

    await audit.append(sample);
    await audit.append({ ...sample, tool: 'read_file', verdict: 'ALLOWED' });
    await audit.flush();

    const records = await readRecords();

    expect(records).toHaveLength(2);
    expect(records.map((r) => r.seq)).toEqual([1, 2]);
    expect(records[0]?.ts).toBe('2023-11-14T22:13:20.000Z');
    expect(records[0]?.tool).toBe('bash');
    expect(records[1]?.verdict).toBe('ALLOWED');
  });

  it('encadena cada registro con el hash del anterior', async () => {
    const audit = await createAuditLog({ path: logPath, sign: true });

    await audit.append(sample);
    await audit.append(sample);
    await audit.flush();

    const records = await readRecords();

    expect(records[0]?.prev).toBe('0'.repeat(64));
    expect(records[1]?.prev).toBe(records[0]?.hash);
    expect(records[0]?.hash).not.toBe(records[1]?.hash);
  });

  it('no registra los argumentos salvo que se pidan explícitamente', async () => {
    const audit = await createAuditLog({ path: logPath, sign: true });

    await audit.append(sample);
    await audit.flush();

    expect((await readRecords())[0]?.args).toBeUndefined();
  });

  it('registra los argumentos cuando se le pasan', async () => {
    const audit = await createAuditLog({ path: logPath, sign: true });

    await audit.append({ ...sample, args: { command: 'ls' } });
    await audit.flush();

    expect((await readRecords())[0]?.args).toEqual({ command: 'ls' });
  });

  it('continúa la cadena tras reabrir el fichero', async () => {
    const primera = await createAuditLog({ path: logPath, sign: true });
    await primera.append(sample);
    await primera.flush();

    const segunda = await createAuditLog({ path: logPath, sign: true });
    await segunda.append(sample);
    await segunda.flush();

    const records = await readRecords();

    expect(records.map((r) => r.seq)).toEqual([1, 2]);
    expect(records[1]?.prev).toBe(records[0]?.hash);
    await expect(verifyAuditLog(logPath)).resolves.toMatchObject({ valid: true });
  });

  it('preserva el orden con escrituras concurrentes', async () => {
    const audit = await createAuditLog({ path: logPath, sign: true });

    // Se lanzan sin esperar: la cola interna debe serializarlas igualmente,
    // porque cada hash depende del registro inmediatamente anterior.
    await Promise.all(
      Array.from({ length: 25 }, (_unused, i) =>
        audit.append({ ...sample, tool: `herramienta_${i}` }),
      ),
    );
    await audit.flush();

    const records = await readRecords();

    expect(records.map((r) => r.seq)).toEqual(Array.from({ length: 25 }, (_u, i) => i + 1));
    await expect(verifyAuditLog(logPath)).resolves.toMatchObject({ valid: true });
  });

  it('avisa pero no lanza si no se puede escribir', async () => {
    const errores: string[] = [];
    const audit = await createAuditLog({
      path: logPath,
      sign: true,
      onError: (message) => errores.push(message),
    });

    // Se elimina el directorio bajo los pies del escritor.
    await rm(dir, { recursive: true, force: true });

    await expect(audit.append(sample)).resolves.toBeUndefined();
    expect(errores.length).toBeGreaterThan(0);
  });
});

describe('verificación de integridad', () => {
  it('valida una cadena intacta', async () => {
    const audit = await createAuditLog({ path: logPath, sign: true });
    for (let i = 0; i < 5; i += 1) await audit.append(sample);
    await audit.flush();

    await expect(verifyAuditLog(logPath)).resolves.toEqual({
      valid: true,
      records: 5,
      brokenAt: null,
      problem: null,
    });
  });

  it('detecta la modificación de un registro', async () => {
    const audit = await createAuditLog({ path: logPath, sign: true });
    for (let i = 0; i < 3; i += 1) await audit.append(sample);
    await audit.flush();

    // Alguien reescribe un BLOCKED como ALLOWED para tapar sus huellas.
    const records = await readRecords();
    const manipulado = records.map((record, index) =>
      index === 1 ? { ...record, verdict: 'ALLOWED' } : record,
    );
    await writeFile(logPath, `${manipulado.map((r) => JSON.stringify(r)).join('\n')}\n`, 'utf8');

    const result = await verifyAuditLog(logPath);

    expect(result.valid).toBe(false);
    expect(result.brokenAt).toBe(2);
    expect(result.problem).toContain('modificado');
  });

  it('detecta el borrado de una línea intermedia', async () => {
    const audit = await createAuditLog({ path: logPath, sign: true });
    for (let i = 0; i < 4; i += 1) await audit.append(sample);
    await audit.flush();

    const records = await readRecords();
    const sinLaSegunda = records.filter((_unused, index) => index !== 1);
    await writeFile(logPath, `${sinLaSegunda.map((r) => JSON.stringify(r)).join('\n')}\n`, 'utf8');

    const result = await verifyAuditLog(logPath);

    expect(result.valid).toBe(false);
    expect(result.problem).toContain('borrado o reordenado');
  });

  it('informa si el fichero no existe', async () => {
    const result = await verifyAuditLog(join(dir, 'no-existe.log'));

    expect(result.valid).toBe(false);
    expect(result.problem).toContain('no existe');
  });

  it('calcula el hash de forma determinista', () => {
    const record: AuditRecord = {
      ts: '2023-11-14T22:13:20.000Z',
      seq: 1,
      ...sample,
    };

    const primero = computeHash('secreto', '0'.repeat(64), record);
    const segundo = computeHash('secreto', '0'.repeat(64), record);

    expect(primero).toBe(segundo);
    expect(computeHash('otro', '0'.repeat(64), record)).not.toBe(primero);
  });
});

describe('expansión de rutas', () => {
  it('expande la virgulilla al directorio del usuario', () => {
    expect(expandPath('~/.mcp-shield/audit.log', '/home/ana')).toBe(
      join('/home/ana', '.mcp-shield/audit.log'),
    );
  });

  it('deja intactas las rutas absolutas', () => {
    const absoluta = join(tmpdir(), 'audit.log');
    expect(expandPath(absoluta)).toBe(absoluta);
  });
});
