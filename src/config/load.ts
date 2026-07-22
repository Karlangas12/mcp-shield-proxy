/**
 * Localización y carga de la configuración.
 *
 * Orden de búsqueda: la ruta explícita (`--config`), luego el directorio
 * actual y sus ancestros, y por último `~/.mcp-shield/`. Así conviven una
 * política global del usuario y una más estricta por proyecto.
 */

import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, extname, join, resolve } from 'node:path';
import { parse as parseYaml } from 'yaml';

import { AppError } from '../utils/errors.js';
import { CONFIG_FILENAMES } from './defaults.js';
import { configSchema, type ShieldConfig } from './schema.js';

/** Configuración cargada, con constancia de su procedencia. */
export interface LoadedConfig {
  readonly config: ShieldConfig;
  /** Ruta del fichero, o `null` si se han aplicado los valores por defecto. */
  readonly path: string | null;
}

/**
 * Busca el fichero de configuración subiendo por el árbol de directorios.
 *
 * Se recorre hacia arriba, como hacen `.gitignore` o `tsconfig.json`: permite
 * ejecutar el proxy desde cualquier subcarpeta del proyecto sin indicar la ruta.
 */
export function findConfigFile(startDir: string = process.cwd(), home: string = homedir()): string | null {
  let current = resolve(startDir);

  for (;;) {
    for (const filename of CONFIG_FILENAMES) {
      const candidate = join(current, filename);
      if (existsSync(candidate)) return candidate;
    }

    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }

  for (const filename of CONFIG_FILENAMES) {
    const candidate = join(home, '.mcp-shield', filename);
    if (existsSync(candidate)) return candidate;
  }

  return null;
}

/** Interpreta el contenido según la extensión. YAML acepta también JSON. */
export function parseConfigContent(content: string, path: string): unknown {
  const extension = extname(path).toLowerCase();

  try {
    // El parser de YAML admite JSON, que es un subconjunto suyo. Se usa para
    // ambos y así un `.json` con comentarios de más no revienta.
    return extension === '.json' ? JSON.parse(content) : parseYaml(content);
  } catch (cause) {
    throw new AppError(
      'bad_request',
      `No se pudo interpretar la configuración de ${path}: ${
        cause instanceof Error ? cause.message : String(cause)
      }`,
      { cause },
    );
  }
}

/**
 * Valida un objeto de configuración ya interpretado.
 *
 * Un fichero vacío es válido y equivale a la configuración por defecto: es lo
 * que la gente espera al crear el fichero y aún no rellenarlo.
 */
export function validateConfig(raw: unknown, path: string | null): ShieldConfig {
  const result = configSchema.safeParse(raw ?? {});

  if (!result.success) {
    const problems = result.error.issues
      .map((issue) => `  - ${issue.path.join('.') || '(raíz)'}: ${issue.message}`)
      .join('\n');

    throw new AppError(
      'bad_request',
      `Configuración no válida${path === null ? '' : ` en ${path}`}:\n${problems}`,
      { cause: result.error },
    );
  }

  return result.data;
}

/**
 * Carga la configuración.
 *
 * Si no se encuentra ningún fichero se usan los valores por defecto, que son
 * permisivos con las herramientas (`default: allow`) pero mantienen activos el
 * saneado de secretos y la auditoría. Es deliberado: un proxy que bloquea todo
 * nada más instalarse se desinstala en cinco minutos, y entonces no protege de
 * nada. Ejecuta `init` para endurecerlo.
 */
export async function loadConfig(explicitPath?: string): Promise<LoadedConfig> {
  const path = explicitPath === undefined ? findConfigFile() : resolve(explicitPath);

  if (path === null) {
    return { config: validateConfig({}, null), path: null };
  }

  if (!existsSync(path)) {
    throw new AppError('not_found', `No existe el fichero de configuración: ${path}`);
  }

  const content = await readFile(path, 'utf8');
  const raw = parseConfigContent(content, path);

  return { config: validateConfig(raw, path), path };
}
