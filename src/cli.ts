#!/usr/bin/env node
/**
 * Interfaz de línea de comandos de mcp-shield-proxy.
 *
 * Subcomandos:
 *   (por defecto)  Envuelve un servidor MCP y lo vigila.
 *   init           Crea mcp-shield.config.yaml con una política razonable.
 *   check          Valida la configuración y muestra la política resultante.
 *   verify         Comprueba la integridad de la cadena del registro de auditoría.
 *
 * REGLA CRÍTICA: en modo proxy stdio, stdout pertenece al protocolo JSON-RPC.
 * Toda la salida para humanos va por stderr. Los subcomandos auxiliares
 * (`check`, `verify`) sí escriben en stdout porque ahí no hay protocolo.
 */

import { existsSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { mkdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { parseArgs } from 'node:util';

import { createLogger, type Logger } from './core/telemetry/index.js';
import { toAppError } from './utils/errors.js';

import { createAuditLog, expandPath, verifyAuditLog, type AuditLog } from './audit.js';
import { confirmToolCall } from './confirm.js';
import { DEFAULT_CONFIG_YAML } from './config/defaults.js';
import { loadConfig } from './config/load.js';
import type { ShieldConfig } from './config/schema.js';
import { createInspector } from './inspector.js';
import { startHttpProxy } from './proxy/http.js';
import { startStdioProxy } from './proxy/stdio.js';
import { createPalette, writeStderr, type Palette } from './ui/format.js';

const NAME = 'mcp-shield-proxy';
const VERSION = '0.1.0';

const HELP = `
${NAME} v${VERSION} — cortafuegos local para servidores MCP

Se interpone entre tu cliente MCP y un servidor de terceros: inspecciona las
llamadas a herramientas, enmascara secretos, detecta inyecciones de prompts y
deja constancia de todo en un registro de auditoría verificable.

USO
  ${NAME} --command "node servidor.js"     Vigila un servidor por stdio
  ${NAME} -- node servidor.js --flag       Igual, todo tras -- va al servidor
  ${NAME} --url https://host/mcp           Vigila un servidor por HTTP/SSE
  ${NAME} init                             Crea el fichero de configuración
  ${NAME} check                            Valida la configuración actual
  ${NAME} verify                           Verifica la auditoría

OPCIONES
  -c, --command <cmd>   Orden que lanza el servidor MCP
  -u, --url <url>       URL del servidor MCP remoto (modo HTTP)
  -p, --port <puerto>   Puerto local en modo HTTP (por defecto: 8231)
      --config <ruta>   Fichero de configuración (por defecto: se busca solo)
  -n, --name <nombre>   Nombre del servidor en la auditoría
      --no-audit        Desactiva el registro de auditoría
      --force           En 'init', sobrescribe el fichero existente
  -h, --help            Muestra esta ayuda
  -v, --version         Muestra la versión

CONFIGURACIÓN EN CLAUDE DESKTOP / CURSOR
  Sustituye el comando del servidor por el proxy:

  "mcpServers": {
    "mi-servidor": {
      "command": "npx",
      "args": ["-y", "${NAME}", "--", "node", "/ruta/al/servidor.js"]
    }
  }
`.trim();

/** Códigos de salida: 0 correcto, 1 fallo de ejecución, 2 uso incorrecto. */
const EXIT = { ok: 0, error: 1, usage: 2 } as const;

async function main(argv: readonly string[]): Promise<number> {
  let values;
  let positionals: string[];

  // Todo lo que va tras `--` pertenece al servidor, no al proxy. Se separa
  // antes de analizar para que un `--config` del servidor no nos confunda.
  const separator = argv.indexOf('--');
  const ownArgs = separator === -1 ? [...argv] : argv.slice(0, separator);
  const passthrough = separator === -1 ? [] : argv.slice(separator + 1);

  try {
    const parsed = parseArgs({
      args: ownArgs,
      options: {
        command: { type: 'string', short: 'c' },
        url: { type: 'string', short: 'u' },
        port: { type: 'string', short: 'p' },
        config: { type: 'string' },
        name: { type: 'string', short: 'n' },
        'no-audit': { type: 'boolean', default: false },
        force: { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
      allowPositionals: true,
    });
    values = parsed.values;
    positionals = parsed.positionals;
  } catch (error) {
    writeStderr(`${NAME}: ${toAppError(error).message}\n\n${HELP}`);
    return EXIT.usage;
  }

  const palette = createPalette();

  if (values.help === true) {
    process.stdout.write(`${HELP}\n`);
    return EXIT.ok;
  }

  if (values.version === true) {
    process.stdout.write(`${VERSION}\n`);
    return EXIT.ok;
  }

  const subcommand = positionals[0];

  if (subcommand === 'init') {
    return runInit(values.force === true, palette);
  }

  if (subcommand === 'check') {
    return runCheck(values.config, palette);
  }

  if (subcommand === 'verify') {
    return runVerify(values.config, palette);
  }

  if (subcommand !== undefined) {
    writeStderr(`${NAME}: subcomando desconocido "${subcommand}".\n\n${HELP}`);
    return EXIT.usage;
  }

  // --- Modo proxy -----------------------------------------------------------

  const { config: loaded, path: configPath } = await loadConfig(values.config);
  const config: ShieldConfig =
    values.name === undefined ? loaded : { ...loaded, server: values.name };

  const logger = createLogger({
    level: config.log.level,
    service: NAME,
    // Las trazas van a stderr: stdout es el protocolo.
    transport: { emit: (record) => process.stderr.write(`${JSON.stringify(record)}\n`) },
  });

  const audit = values['no-audit'] === true ? null : await openAudit(config, logger);

  const inspector = createInspector({
    config,
    confirm: async (toolName, reason) => {
      const outcome = await confirmToolCall({
        toolName,
        reason,
        server: config.server,
        timeoutMs: config.prompt.timeoutMs,
        palette,
      });

      // Sin terminal donde preguntar, manda la política de reserva. Por defecto
      // es `block`: si nadie puede autorizar, nadie autoriza.
      if (outcome === 'unavailable') {
        logger.warn('No hay terminal para confirmar; se aplica la política de reserva.', {
          tool: toolName,
          fallback: config.prompt.fallback,
        });
        return config.prompt.fallback === 'allow';
      }

      return outcome === 'allowed';
    },
  });

  banner(config, configPath, audit, palette);

  // Modo HTTP.
  if (values.url !== undefined) {
    const port = values.port === undefined ? 8231 : Number.parseInt(values.port, 10);
    if (!Number.isInteger(port) || port < 1 || port > 65_535) {
      writeStderr(`${NAME}: puerto no válido: "${values.port ?? ''}".`);
      return EXIT.usage;
    }

    const proxy = startHttpProxy({
      upstream: values.url,
      port,
      config,
      inspector,
      logger,
      audit,
      palette,
    });

    writeStderr(
      `${palette.green('▶')} Escuchando en ${palette.bold(`http://127.0.0.1:${port}`)} ` +
        `${palette.gray(`→ ${values.url}`)}`,
    );

    // El proxy HTTP vive hasta que lo maten; se espera a la señal de cierre.
    await new Promise<void>((resolvePromise) => {
      const stop = (): void => {
        void proxy.close().then(() => audit?.flush()).then(() => resolvePromise());
      };
      process.on('SIGINT', stop);
      process.on('SIGTERM', stop);
    });

    return EXIT.ok;
  }

  // Modo stdio.
  const commandLine = resolveCommand(values.command, passthrough);

  if (commandLine === null) {
    writeStderr(
      `${NAME}: falta indicar el servidor MCP.\n` +
        `Usa --command "node servidor.js", -- node servidor.js, o --url para HTTP.\n\n${HELP}`,
    );
    return EXIT.usage;
  }

  const proxy = startStdioProxy({
    command: commandLine.command,
    args: commandLine.args,
    config,
    inspector,
    logger,
    audit,
    palette,
  });

  return proxy.exitCode;
}

/** Orden y argumentos del servidor, vengan de `--command` o de tras `--`. */
function resolveCommand(
  command: string | undefined,
  passthrough: readonly string[],
): { command: string; args: string[] } | null {
  if (passthrough.length > 0) {
    const [head, ...rest] = passthrough;
    if (head === undefined) return null;
    return { command: head, args: rest };
  }

  if (command === undefined || command.trim().length === 0) return null;

  // `--command "node servidor.js --flag"` llega como una sola cadena. Se trocea
  // respetando las comillas, para admitir rutas con espacios.
  const parts = command.match(/"[^"]*"|'[^']*'|\S+/g) ?? [];
  const cleaned = parts.map((part) => part.replace(/^["']|["']$/g, ''));

  const [head, ...rest] = cleaned;
  if (head === undefined) return null;

  return { command: head, args: rest };
}

/** Abre la auditoría, degradando a "sin auditoría" si no es posible. */
async function openAudit(config: ShieldConfig, logger: Logger): Promise<AuditLog | null> {
  if (!config.audit.enabled) return null;

  try {
    return await createAuditLog({ path: config.audit.path, sign: config.audit.sign });
  } catch (error) {
    // No poder auditar es grave, pero dejar al usuario sin protección lo es
    // más: se avisa con claridad y se sigue inspeccionando.
    logger.error('No se pudo abrir el registro de auditoría; se continúa sin él.', { error });
    writeStderr(`[${NAME}] AVISO: auditoría desactivada (${toAppError(error).message}).`);
    return null;
  }
}

/** Resumen de la política activa, para que el usuario sepa qué está corriendo. */
function banner(
  config: ShieldConfig,
  configPath: string | null,
  audit: AuditLog | null,
  palette: Palette,
): void {
  const rules = config.tools.rules.length;

  writeStderr(
    `${palette.cyan('◆ mcp-shield-proxy')} ${palette.dim(`v${VERSION}`)}  ` +
      `${palette.gray(
        configPath === null
          ? 'sin fichero de configuración (valores por defecto)'
          : configPath,
      )}`,
  );
  writeStderr(
    `${palette.dim('  política:')} default=${config.tools.default}, ${rules} regla(s)  ` +
      `${palette.dim('secretos:')} ${config.secrets.enabled ? config.secrets.action : 'off'}  ` +
      `${palette.dim('inyección:')} ${config.injection.enabled ? config.injection.action : 'off'}  ` +
      `${palette.dim('presupuesto:')} ${
        config.budget.enabled ? `${config.budget.toolCallsPerMinute}/min` : 'off'
      }`,
  );
  writeStderr(
    `${palette.dim('  auditoría:')} ${audit === null ? 'desactivada' : audit.path}`,
  );

  if (configPath === null) {
    writeStderr(
      `${palette.yellow('  ⚠')} Sin configuración propia las herramientas se permiten por ` +
        `defecto. Ejecuta ${palette.bold(`${NAME} init`)} para endurecer la política.`,
    );
  }
}

// --- Subcomandos -------------------------------------------------------------

async function runInit(force: boolean, palette: Palette): Promise<number> {
  const target = resolve(process.cwd(), 'mcp-shield.config.yaml');

  if (existsSync(target) && !force) {
    writeStderr(
      `${palette.yellow('!')} Ya existe ${target}\n` +
        `  Usa ${palette.bold('--force')} para sobrescribirlo.`,
    );
    return EXIT.error;
  }

  await writeFile(target, DEFAULT_CONFIG_YAML, 'utf8');

  process.stdout.write(
    `${palette.green('✓')} Configuración creada en ${palette.bold(target)}\n\n` +
      `Política de partida: las herramientas destructivas (shell, borrado, DDL)\n` +
      `piden confirmación, y el acceso directo a credenciales está bloqueado.\n\n` +
      `Siguiente paso:\n` +
      `  ${palette.dim('$')} ${NAME} -- node tu-servidor.js\n`,
  );

  return EXIT.ok;
}

async function runCheck(configPath: string | undefined, palette: Palette): Promise<number> {
  try {
    const { config, path } = await loadConfig(configPath);

    process.stdout.write(
      `${palette.green('✓')} Configuración válida${path === null ? ' (valores por defecto)' : `: ${path}`}\n\n`,
    );

    process.stdout.write(`${palette.bold('Herramientas')}\n`);
    process.stdout.write(`  por defecto: ${config.tools.default}\n`);
    for (const rule of config.tools.rules) {
      const color =
        rule.action === 'block' ? palette.red : rule.action === 'ask' ? palette.yellow : palette.green;
      process.stdout.write(`  ${color(rule.action.padEnd(5))} ${rule.match}\n`);
    }

    process.stdout.write(
      `\n${palette.bold('Secretos')}\n  ${
        config.secrets.enabled
          ? `${config.secrets.action}, ${config.secrets.detectors.length} detector(es), dirección ${config.secrets.direction}`
          : 'desactivado'
      }\n`,
    );

    process.stdout.write(
      `\n${palette.bold('Inyección')}\n  ${
        config.injection.enabled
          ? `${config.injection.action}, umbral ${config.injection.threshold}`
          : 'desactivada'
      }\n`,
    );

    process.stdout.write(
      `\n${palette.bold('Presupuesto')}\n  ${
        config.budget.enabled ? `${config.budget.toolCallsPerMinute} llamadas/min` : 'desactivado'
      }\n`,
    );

    process.stdout.write(
      `\n${palette.bold('Auditoría')}\n  ${
        config.audit.enabled
          ? `${expandPath(config.audit.path)}${config.audit.sign ? ' (firmada)' : ''}`
          : 'desactivada'
      }\n`,
    );

    return EXIT.ok;
  } catch (error) {
    writeStderr(`${palette.red('✗')} ${toAppError(error).message}`);
    return EXIT.error;
  }
}

async function runVerify(configPath: string | undefined, palette: Palette): Promise<number> {
  const { config } = await loadConfig(configPath);
  const path = expandPath(config.audit.path);

  // `verifyAuditLog` crearía la clave si no existe; se comprueba antes para dar
  // un mensaje útil en lugar de un "0 registros" desconcertante.
  await mkdir(dirname(path), { recursive: true });

  const result = await verifyAuditLog(path);

  if (result.valid) {
    process.stdout.write(
      `${palette.green('✓')} Auditoría íntegra: ${result.records} registro(s) verificado(s).\n` +
        `  ${palette.gray(path)}\n`,
    );
    return EXIT.ok;
  }

  writeStderr(
    `${palette.red('✗')} La auditoría NO es íntegra.\n` +
      `  ${palette.gray(path)}\n` +
      `  ${result.problem ?? 'motivo desconocido'}\n` +
      `  Registros correctos antes del fallo: ${result.records}`,
  );

  return EXIT.error;
}

// --- Arranque ----------------------------------------------------------------

const code = await main(process.argv.slice(2));
process.exit(code);
