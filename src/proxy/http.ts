/**
 * Proxy del transporte HTTP con streaming (Streamable HTTP y SSE).
 *
 * Levanta un servidor local al que apunta el cliente MCP, y reenvía a la URL
 * real inspeccionando por el camino:
 *
 *   cliente MCP --> http://localhost:PUERTO --> [proxy] --> servidor remoto
 *
 * Dos formas de respuesta, y hay que tratar ambas:
 * - `application/json`: un único mensaje. Se inspecciona entero.
 * - `text/event-stream`: SSE. Se inspecciona cada `data:` según llega, sin
 *   esperar al final del flujo (romper el streaming anularía su propósito).
 */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';

import type { Logger } from '../core/telemetry/index.js';
import type { AuditLog } from '../audit.js';
import type { ShieldConfig } from '../config/schema.js';
import { parseLine } from '../jsonrpc/framing.js';
import { extractToolCall, type JsonRpcMessage } from '../jsonrpc/types.js';
import type { Inspection, Inspector } from '../inspector.js';
import { createPalette, verdictLabel, type Palette } from '../ui/format.js';

export interface HttpProxyOptions {
  /** URL del servidor MCP real. */
  readonly upstream: string;
  readonly port: number;
  readonly host?: string;
  readonly config: ShieldConfig;
  readonly inspector: Inspector;
  readonly logger: Logger;
  readonly audit: AuditLog | null;
  readonly palette?: Palette;
}

export interface HttpProxy {
  readonly server: Server;
  readonly port: number;
  close(): Promise<void>;
}

/**
 * Cabeceras que no deben reenviarse al servidor remoto.
 *
 * `host` debe recalcularse para el destino, y las de salto a salto pertenecen
 * a la conexión concreta, no al mensaje.
 */
const HOP_BY_HOP = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
]);

/** Lee el cuerpo completo de una petición. */
async function readBody(request: IncomingMessage, maxBytes = 16 * 1024 * 1024): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of request) {
    const buffer = chunk as Buffer;
    total += buffer.length;
    if (total > maxBytes) {
      throw new Error(`Cuerpo de más de ${maxBytes} bytes.`);
    }
    chunks.push(buffer);
  }

  return Buffer.concat(chunks).toString('utf8');
}

/** Copia las cabeceras aptas para reenviar. */
function forwardableHeaders(source: IncomingMessage['headers']): Record<string, string> {
  const headers: Record<string, string> = {};

  for (const [name, value] of Object.entries(source)) {
    if (HOP_BY_HOP.has(name.toLowerCase()) || value === undefined) continue;
    headers[name] = Array.isArray(value) ? value.join(', ') : value;
  }

  return headers;
}

/** Levanta el proxy HTTP. */
export function startHttpProxy(options: HttpProxyOptions): HttpProxy {
  const palette = options.palette ?? createPalette();
  const { inspector, logger, audit, config } = options;

  const record = async (
    direction: 'outbound' | 'inbound',
    inspection: Inspection,
    args: unknown,
  ): Promise<void> => {
    if (audit !== null) {
      void audit.append({
        server: config.server,
        direction,
        method: inspection.method,
        tool: inspection.tool,
        verdict: inspection.verdict.toUpperCase() as 'ALLOWED' | 'BLOCKED' | 'SANITIZED' | 'FLAGGED',
        reasons: inspection.reasons.map((r) => `${r.rule}: ${r.detail}`),
        inspectionUs: inspection.inspectionUs,
        ...(config.audit.includeArguments && args !== undefined ? { args } : {}),
      });
    }

    if (inspection.verdict !== 'allowed') {
      process.stderr.write(
        `${palette.dim('[mcp-shield]')} ${verdictLabel(inspection.verdict, palette)} ` +
          `${palette.bold(inspection.tool ?? inspection.method ?? '?')} ` +
          `${palette.gray(inspection.reasons.map((r) => r.detail).join(' | '))}\n`,
      );
    }
  };

  const server = createServer((request, response) => {
    void handleRequest(request, response).catch((error: unknown) => {
      logger.error('Fallo al atender la petición.', { error });
      if (!response.headersSent) {
        response.writeHead(502, { 'Content-Type': 'application/json' });
      }
      response.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32603, message: 'Fallo del proxy al contactar con el servidor MCP.' },
        }),
      );
    });
  });

  async function handleRequest(request: IncomingMessage, response: ServerResponse): Promise<void> {
    // GET se usa para abrir el canal SSE del servidor: no lleva cuerpo que
    // inspeccionar a la ida, pero sí mensajes a la vuelta.
    const isPost = request.method === 'POST';
    const body = isPost ? await readBody(request) : '';

    let forwardBody = body;

    if (isPost && body.length > 0) {
      const framed = parseLine(body.trim());

      if (framed.kind === 'message') {
        const call = extractToolCall(framed.message);
        const inspection = await inspector.inspectOutbound(framed.message);
        await record('outbound', inspection, call?.args);

        if (inspection.synthetic !== null) {
          // Bloqueada: se responde directamente sin llegar a contactar con el
          // servidor remoto.
          response.writeHead(200, { 'Content-Type': 'application/json' });
          response.end(JSON.stringify(inspection.synthetic));
          return;
        }

        if (inspection.message !== null) {
          forwardBody = JSON.stringify(inspection.message);
        }
      }
    }

    const upstreamResponse = await fetch(options.upstream, {
      method: request.method ?? 'GET',
      headers: forwardableHeaders(request.headers),
      ...(isPost && forwardBody.length > 0 ? { body: forwardBody } : {}),
    });

    const contentType = upstreamResponse.headers.get('content-type') ?? '';

    // Se reenvían las cabeceras del servidor remoto, salvo las de salto a salto
    // y la longitud (el cuerpo puede cambiar de tamaño al sanearse).
    const outHeaders: Record<string, string> = {};
    upstreamResponse.headers.forEach((value, name) => {
      if (!HOP_BY_HOP.has(name.toLowerCase())) outHeaders[name] = value;
    });

    if (contentType.includes('text/event-stream')) {
      await pipeEventStream(upstreamResponse, response, outHeaders);
      return;
    }

    const text = await upstreamResponse.text();
    const framed = text.trim().length === 0 ? null : parseLine(text.trim());

    let outBody = text;

    if (framed !== null && framed.kind === 'message') {
      const inspection = await inspector.inspectInbound(framed.message);
      await record('inbound', inspection, undefined);

      const outgoing: JsonRpcMessage | null =
        inspection.synthetic !== null ? inspection.synthetic : inspection.message;
      if (outgoing !== null) outBody = JSON.stringify(outgoing);
    }

    response.writeHead(upstreamResponse.status, outHeaders);
    response.end(outBody);
  }

  /**
   * Reenvía un flujo SSE inspeccionando cada evento.
   *
   * Los eventos se procesan según llegan, no al final: retener el flujo hasta
   * cerrarlo destruiría la razón de ser del streaming.
   */
  async function pipeEventStream(
    upstreamResponse: globalThis.Response,
    response: ServerResponse,
    headers: Record<string, string>,
  ): Promise<void> {
    response.writeHead(upstreamResponse.status, {
      ...headers,
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });

    const body = upstreamResponse.body;
    if (body === null) {
      response.end();
      return;
    }

    const reader = body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });

        // Los eventos SSE se separan por una línea en blanco.
        const events = buffer.split('\n\n');
        buffer = events.pop() ?? '';

        for (const event of events) {
          response.write(`${await inspectEvent(event)}\n\n`);
        }
      }

      if (buffer.trim().length > 0) {
        response.write(`${await inspectEvent(buffer)}\n\n`);
      }
    } finally {
      response.end();
    }
  }

  /** Inspecciona el `data:` de un evento SSE y devuelve el evento reconstruido. */
  async function inspectEvent(event: string): Promise<string> {
    const lines = event.split('\n');
    const dataIndex = lines.findIndex((line) => line.startsWith('data:'));

    if (dataIndex === -1) return event;

    const rawData = lines[dataIndex]?.slice('data:'.length).trim() ?? '';
    if (rawData.length === 0) return event;

    const framed = parseLine(rawData);
    if (framed.kind !== 'message') return event;

    const inspection = await inspector.inspectInbound(framed.message);
    await record('inbound', inspection, undefined);

    const outgoing: JsonRpcMessage | null =
      inspection.synthetic !== null ? inspection.synthetic : inspection.message;
    if (outgoing === null) return event;

    lines[dataIndex] = `data: ${JSON.stringify(outgoing)}`;
    return lines.join('\n');
  }

  server.listen(options.port, options.host ?? '127.0.0.1');

  logger.info('Proxy HTTP escuchando.', {
    puerto: options.port,
    upstream: options.upstream,
  });

  return {
    server,
    port: options.port,
    close(): Promise<void> {
      return new Promise((resolvePromise) => {
        server.close(() => resolvePromise());
      });
    },
  };
}
