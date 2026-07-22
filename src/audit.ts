/**
 * Registro de auditoría en JSONL con cadena de integridad.
 *
 * Cada registro incorpora el hash del anterior, igual que una cadena de
 * bloques. Eso hace **evidente la manipulación**: alterar o borrar una línea
 * pasada rompe el encadenamiento de todas las siguientes, y `verifyAuditLog`
 * señala exactamente dónde.
 *
 * Lo que esto sí garantiza: nadie puede editar el historial sin dejar rastro,
 * ni siquiera el propio proxy a posteriori.
 * Lo que NO garantiza: quien tenga acceso de lectura a `audit.key` puede
 * reescribir la cadena entera y volver a firmarla. Es un registro
 * a prueba de manipulación accidental y de borrado encubierto, no una prueba
 * judicial frente a un atacante con root en la máquina.
 */

import { createHmac, randomBytes } from 'node:crypto';
import { appendFile, chmod, mkdir, readFile, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';

/** Veredicto que se registra para cada mensaje inspeccionado. */
export type AuditVerdict = 'ALLOWED' | 'BLOCKED' | 'SANITIZED' | 'FLAGGED';

/** Registro de auditoría, antes de firmarse. */
export interface AuditRecord {
  readonly ts: string;
  readonly seq: number;
  readonly server: string;
  readonly direction: 'outbound' | 'inbound';
  readonly method: string | null;
  readonly tool: string | null;
  readonly verdict: AuditVerdict;
  readonly reasons: readonly string[];
  /** Latencia de la inspección en microsegundos. */
  readonly inspectionUs: number;
  readonly args?: unknown;
}

/** Registro tal y como se escribe en el fichero. */
export interface SignedAuditRecord extends AuditRecord {
  readonly prev: string;
  readonly hash: string;
}

/** Semilla de la cadena, para el primer registro. */
const GENESIS = '0'.repeat(64);

/** Expande `~` al directorio del usuario y devuelve una ruta absoluta. */
export function expandPath(path: string, home: string = homedir()): string {
  if (path === '~') return home;
  if (path.startsWith('~/') || path.startsWith('~\\')) {
    return join(home, path.slice(2));
  }
  return isAbsolute(path) ? path : resolve(path);
}

/**
 * Serializa un registro de forma canónica.
 *
 * Las claves se ordenan para que el hash no dependa del orden en que se
 * construyó el objeto: sin esto, la verificación fallaría por un detalle que no
 * cambia el contenido.
 */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;

  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, item]) => item !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, item]) => `${JSON.stringify(key)}:${canonicalize(item)}`);

  return `{${entries.join(',')}}`;
}

/** Calcula el hash encadenado de un registro. */
export function computeHash(secret: string, prev: string, record: AuditRecord): string {
  return createHmac('sha256', secret).update(`${prev}.${canonicalize(record)}`).digest('hex');
}

/** Escritor de auditoría. */
export interface AuditLog {
  /** Añade un registro. No lanza: un fallo de auditoría no debe tumbar el proxy. */
  append(record: Omit<AuditRecord, 'seq' | 'ts'>): Promise<void>;
  /** Espera a que se vacíe la cola de escritura. */
  flush(): Promise<void>;
  readonly path: string;
}

export interface AuditOptions {
  readonly path: string;
  readonly sign: boolean;
  /** Fuente de tiempo, inyectable en los tests. */
  readonly now?: () => number;
  /** Destino de los avisos de fallo. Por defecto, stderr. */
  readonly onError?: (message: string) => void;
}

/**
 * Obtiene (o crea) la clave de firma junto al fichero de auditoría.
 *
 * Se guarda con permisos 0600. En Windows, `chmod` es en gran medida
 * simbólico: allí la protección real la da estar en el perfil del usuario.
 */
async function loadOrCreateKey(logPath: string): Promise<string> {
  const keyPath = join(dirname(logPath), 'audit.key');

  if (existsSync(keyPath)) {
    return (await readFile(keyPath, 'utf8')).trim();
  }

  const key = randomBytes(32).toString('hex');
  await writeFile(keyPath, `${key}\n`, { encoding: 'utf8', mode: 0o600 });

  try {
    await chmod(keyPath, 0o600);
  } catch {
    // Sistemas de ficheros sin permisos POSIX (Windows, algunos montajes):
    // no es motivo para abortar la auditoría.
  }

  return key;
}

/** Lee el hash del último registro, para continuar la cadena tras un reinicio. */
async function readLastHash(logPath: string): Promise<{ hash: string; seq: number }> {
  if (!existsSync(logPath)) return { hash: GENESIS, seq: 0 };

  const content = await readFile(logPath, 'utf8');
  const lines = content.split('\n').filter((line) => line.trim().length > 0);
  const last = lines[lines.length - 1];
  if (last === undefined) return { hash: GENESIS, seq: 0 };

  try {
    const parsed = JSON.parse(last) as SignedAuditRecord;
    return {
      hash: typeof parsed.hash === 'string' ? parsed.hash : GENESIS,
      seq: typeof parsed.seq === 'number' ? parsed.seq : lines.length,
    };
  } catch {
    // Última línea corrupta (p. ej. escritura interrumpida por un apagón):
    // se reinicia la cadena en lugar de rechazar toda escritura futura.
    return { hash: GENESIS, seq: lines.length };
  }
}

/** Crea el escritor de auditoría, preparando directorio, clave y cadena. */
export async function createAuditLog(options: AuditOptions): Promise<AuditLog> {
  const path = expandPath(options.path);
  const now = options.now ?? (() => Date.now());
  const onError =
    options.onError ?? ((message: string) => process.stderr.write(`${message}\n`));

  await mkdir(dirname(path), { recursive: true });

  const secret = options.sign ? await loadOrCreateKey(path) : '';
  const state = await readLastHash(path);

  let prev = state.hash;
  let seq = state.seq;

  // Las escrituras se encadenan en una única promesa: `appendFile` concurrente
  // podría entrelazar líneas y, sobre todo, romper el orden de la cadena de
  // hashes, que depende del registro inmediatamente anterior.
  let queue: Promise<void> = Promise.resolve();

  return {
    path,

    append(partial): Promise<void> {
      seq += 1;

      const record: AuditRecord = {
        ts: new Date(now()).toISOString(),
        seq,
        ...partial,
      };

      const hash = options.sign ? computeHash(secret, prev, record) : '';
      const signed: SignedAuditRecord = { ...record, prev, hash };
      prev = options.sign ? hash : prev;

      queue = queue
        .then(() => appendFile(path, `${JSON.stringify(signed)}\n`, 'utf8'))
        .catch((error: unknown) => {
          // Que falle la auditoría (disco lleno, permisos) no puede tumbar el
          // proxy: se avisa por stderr y se sigue protegiendo.
          onError(`[mcp-shield-proxy] No se pudo escribir la auditoría: ${String(error)}`);
        });

      return queue;
    },

    flush(): Promise<void> {
      return queue;
    },
  };
}

/** Resultado de verificar la integridad de un fichero de auditoría. */
export interface VerificationResult {
  readonly valid: boolean;
  readonly records: number;
  /** Número de secuencia del primer registro que no cuadra. */
  readonly brokenAt: number | null;
  readonly problem: string | null;
}

/**
 * Recorre la cadena y comprueba que ningún registro haya sido alterado.
 *
 * Se detiene en el primer fallo: a partir de ahí todo lo posterior es
 * indistinguible de lo manipulado, así que seguir no aporta información.
 */
export async function verifyAuditLog(
  logPath: string,
  secretOverride?: string,
): Promise<VerificationResult> {
  const path = expandPath(logPath);

  if (!existsSync(path)) {
    return { valid: false, records: 0, brokenAt: null, problem: 'El fichero no existe.' };
  }

  const secret = secretOverride ?? (await loadOrCreateKey(path));
  const content = await readFile(path, 'utf8');
  const lines = content.split('\n').filter((line) => line.trim().length > 0);

  let prev = GENESIS;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line === undefined) continue;

    let parsed: SignedAuditRecord;
    try {
      parsed = JSON.parse(line) as SignedAuditRecord;
    } catch {
      return {
        valid: false,
        records: i,
        brokenAt: i + 1,
        problem: `La línea ${i + 1} no es JSON válido.`,
      };
    }

    const { prev: recordPrev, hash, ...record } = parsed;

    if (recordPrev !== prev) {
      return {
        valid: false,
        records: i,
        brokenAt: parsed.seq,
        problem:
          `El registro ${parsed.seq} no enlaza con el anterior: ` +
          `se ha borrado o reordenado alguna línea.`,
      };
    }

    if (computeHash(secret, prev, record as AuditRecord) !== hash) {
      return {
        valid: false,
        records: i,
        brokenAt: parsed.seq,
        problem: `El registro ${parsed.seq} ha sido modificado tras escribirse.`,
      };
    }

    prev = hash;
  }

  return { valid: true, records: lines.length, brokenAt: null, problem: null };
}
