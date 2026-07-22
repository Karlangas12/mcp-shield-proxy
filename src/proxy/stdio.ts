/**
 * Proxy del transporte stdio.
 *
 * Se interpone como envoltorio transparente: lanza el servidor MCP real como
 * proceso hijo y se coloca entre las tuberías.
 *
 *   cliente MCP  <--stdin/stdout-->  [proxy]  <--stdin/stdout-->  servidor real
 *
 * Invariante que no se puede romper: **stdout del proxy es el protocolo**.
 * Todo lo que lea un humano sale por stderr. El stderr del hijo se hereda, de
 * modo que los mensajes del servidor real siguen llegando al usuario.
 */

import { spawn, type ChildProcessByStdio } from 'node:child_process';
import type { Readable, Writable } from 'node:stream';

import type { Logger } from '../core/telemetry/index.js';
import type { AuditLog } from '../audit.js';
import type { ShieldConfig } from '../config/schema.js';
import { LineFramer, parseLine, serializeMessage } from '../jsonrpc/framing.js';
import { extractToolCall, type JsonRpcMessage } from '../jsonrpc/types.js';
import type { Inspection, Inspector } from '../inspector.js';
import { createPalette, verdictLabel, type Palette } from '../ui/format.js';

export interface StdioProxyOptions {
  readonly command: string;
  readonly args: readonly string[];
  readonly config: ShieldConfig;
  readonly inspector: Inspector;
  readonly logger: Logger;
  readonly audit: AuditLog | null;
  readonly palette?: Palette;
  /** Entorno del proceso hijo. Por defecto, el del proxy. */
  readonly env?: NodeJS.ProcessEnv;
  /**
   * Flujos del lado del cliente. Por defecto, los del propio proceso.
   *
   * Se inyectan para poder probar el proxy de extremo a extremo sin secuestrar
   * la entrada y la salida del proceso de tests.
   */
  readonly input?: Readable;
  readonly output?: Writable;
}

export interface StdioProxy {
  /** Resuelve con el código de salida del servidor real. */
  readonly exitCode: Promise<number>;
  /** Termina el hijo y cierra la auditoría. */
  stop(): Promise<void>;
}

/** Levanta el proxy stdio alrededor del servidor indicado. */
export function startStdioProxy(options: StdioProxyOptions): StdioProxy {
  const palette = options.palette ?? createPalette();
  const { inspector, logger, audit, config } = options;

  const input: Readable = options.input ?? process.stdin;
  const output: Writable = options.output ?? process.stdout;

  // `stderr` es `null` en el tipo porque se hereda: el servidor real escribe
  // directamente en el stderr del proxy, sin pasar por aquí.
  const child: ChildProcessByStdio<Writable, Readable, null> = spawn(options.command, [...options.args], {
    // stdin y stdout se interceptan; stderr se hereda para que los mensajes del
    // servidor real lleguen al usuario sin pasar por el proxy.
    stdio: ['pipe', 'pipe', 'inherit'],
    env: options.env ?? process.env,
    shell: false,
  });

  logger.info('Servidor MCP lanzado bajo supervisión.', {
    command: options.command,
    args: options.args,
    pid: child.pid,
  });

  /** Registra la inspección en la auditoría y en la consola. */
  const record = async (
    direction: 'outbound' | 'inbound',
    inspection: Inspection,
    args: unknown,
  ): Promise<void> => {
    const verdictName = inspection.verdict.toUpperCase() as
      | 'ALLOWED'
      | 'BLOCKED'
      | 'SANITIZED'
      | 'FLAGGED';

    if (audit !== null) {
      void audit.append({
        server: config.server,
        direction,
        method: inspection.method,
        tool: inspection.tool,
        verdict: verdictName,
        reasons: inspection.reasons.map((r) => `${r.rule}: ${r.detail}`),
        inspectionUs: inspection.inspectionUs,
        ...(config.audit.includeArguments && args !== undefined ? { args } : {}),
      });
    }

    // Sólo se muestra al usuario lo que no es rutina: un proxy que escupe una
    // línea por mensaje es ruido que se acaba ignorando.
    if (inspection.verdict !== 'allowed') {
      const detail = inspection.reasons.map((r) => r.detail).join(' | ');
      process.stderr.write(
        `${palette.dim('[mcp-shield]')} ${verdictLabel(inspection.verdict, palette)} ` +
          `${palette.bold(inspection.tool ?? inspection.method ?? '?')} ${palette.gray(detail)}\n`,
      );
    }
  };

  // --- Cliente -> servidor ---------------------------------------------------

  const outboundFramer = new LineFramer();
  let outboundQueue: Promise<void> = Promise.resolve();

  input.setEncoding('utf8');
  input.on('data', (chunk: string) => {
    let lines: string[];
    try {
      lines = outboundFramer.push(chunk);
    } catch (error) {
      logger.error('Fallo al encuadrar la entrada del cliente.', { error });
      return;
    }

    for (const line of lines) {
      const framed = parseLine(line);

      if (framed.kind === 'invalid') {
        // Lo que venga del cliente y no entendamos se reenvía tal cual: el
        // proxy no es quien para decidir que el cliente se equivoca.
        logger.debug('Línea no reconocida del cliente; se reenvía sin tocar.', {
          reason: framed.reason,
        });
        child.stdin.write(`${framed.raw}\n`);
        continue;
      }

      // Las inspecciones se encadenan para preservar el orden de los mensajes:
      // `ask` es asíncrono y podría adelantar mensajes posteriores.
      outboundQueue = outboundQueue.then(async () => {
        const call = extractToolCall(framed.message);
        const inspection = await inspector.inspectOutbound(framed.message);
        await record('outbound', inspection, call?.args);

        if (inspection.synthetic !== null) {
          // Bloqueada: la respuesta sintética vuelve al cliente y el servidor
          // real nunca llega a enterarse de la llamada.
          output.write(serializeMessage(inspection.synthetic));
          return;
        }

        if (inspection.message !== null) {
          child.stdin.write(serializeMessage(inspection.message));
        }
      });
    }
  });

  // --- Servidor -> cliente ---------------------------------------------------

  const inboundFramer = new LineFramer();
  let inboundQueue: Promise<void> = Promise.resolve();

  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk: string) => {
    let lines: string[];
    try {
      lines = inboundFramer.push(chunk);
    } catch (error) {
      logger.error('Fallo al encuadrar la salida del servidor.', { error });
      return;
    }

    for (const line of lines) {
      const framed = parseLine(line);

      if (framed.kind === 'invalid') {
        // El transporte stdio prohíbe al servidor escribir en stdout cualquier
        // cosa que no sea JSON-RPC. Muchos servidores lo incumplen registrando
        // ahí sus trazas, y eso corrompe la sesión del cliente. Por defecto se
        // desvían a stderr: el proxy arregla de paso al servidor.
        if (config.log.passthroughNonJson) {
          output.write(`${framed.raw}\n`);
        } else {
          process.stderr.write(
            `${palette.dim('[mcp-shield] salida no-JSON del servidor:')} ${framed.raw}\n`,
          );
        }
        continue;
      }

      inboundQueue = inboundQueue.then(async () => {
        const inspection = await inspector.inspectInbound(framed.message);
        await record('inbound', inspection, undefined);

        const outgoing: JsonRpcMessage | null =
          inspection.synthetic !== null ? inspection.synthetic : inspection.message;

        if (outgoing !== null) {
          output.write(serializeMessage(outgoing));
        }
      });
    }
  });

  // --- Ciclo de vida ---------------------------------------------------------

  input.on('end', () => {
    // El cliente ha cerrado: se deja terminar la cola pendiente antes de
    // cerrar la entrada del hijo, para no perder el último mensaje.
    void outboundQueue.then(() => child.stdin.end());
  });

  child.stdin.on('error', (error: NodeJS.ErrnoException) => {
    // EPIPE es normal si el servidor muere antes de leer lo que le enviamos.
    if (error.code !== 'EPIPE') {
      logger.error('Error al escribir en el servidor MCP.', { error });
    }
  });

  const exitCode = new Promise<number>((resolvePromise) => {
    child.on('error', (error) => {
      logger.error('No se pudo lanzar el servidor MCP.', { error });
      process.stderr.write(
        `${palette.red('[mcp-shield] No se pudo lanzar el servidor:')} ${String(error)}\n`,
      );
      resolvePromise(127);
    });

    child.on('close', (code, signal) => {
      void Promise.all([outboundQueue, inboundQueue])
        .then(() => audit?.flush())
        .then(() => {
          logger.info('El servidor MCP ha terminado.', { code, signal });
          resolvePromise(code ?? (signal === null ? 0 : 1));
        });
    });
  });

  return {
    exitCode,
    async stop(): Promise<void> {
      child.kill();
      await audit?.flush();
    },
  };
}
