/**
 * Encuadre de mensajes del transporte stdio de MCP.
 *
 * El transporte es JSON delimitado por saltos de línea: un mensaje por línea,
 * sin saltos embebidos. El troceado de un `stream` no respeta esas fronteras
 * (una lectura puede traer media línea, o tres líneas y media), así que hace
 * falta un acumulador que reconstruya las líneas completas.
 */

import { isJsonRpcMessage, type JsonRpcMessage } from './types.js';

/** Resultado de encuadrar una línea recibida. */
export type FramedLine =
  | { readonly kind: 'message'; readonly message: JsonRpcMessage; readonly raw: string }
  | { readonly kind: 'invalid'; readonly raw: string; readonly reason: string };

/**
 * Acumulador de líneas.
 *
 * Guarda el resto incompleto entre lecturas y emite sólo líneas cerradas por
 * salto de línea.
 */
export class LineFramer {
  private buffer = '';

  /** Límite de seguridad: una línea que no cierra nunca no puede crecer sin fin. */
  constructor(private readonly maxLineBytes = 32 * 1024 * 1024) {}

  /**
   * Incorpora un trozo y devuelve las líneas completas que hayan quedado.
   *
   * El resto parcial se conserva para la siguiente llamada.
   */
  push(chunk: string): string[] {
    this.buffer += chunk;

    if (this.buffer.length > this.maxLineBytes) {
      // Un mensaje absurdamente grande es más probable que sea un fallo del
      // servidor que un mensaje legítimo. Se descarta el acumulado antes de
      // agotar la memoria del proceso.
      this.buffer = '';
      throw new Error(
        `Línea de más de ${this.maxLineBytes} bytes sin cerrar; se descarta el acumulado.`,
      );
    }

    const lines = this.buffer.split('\n');

    // El último elemento es el resto incompleto (o cadena vacía si el trozo
    // terminaba justo en un salto de línea).
    this.buffer = lines.pop() ?? '';

    return lines.map((line) => line.replace(/\r$/, '')).filter((line) => line.length > 0);
  }

  /** Devuelve y limpia el resto pendiente, al cerrarse el flujo. */
  flush(): string {
    const rest = this.buffer.trim();
    this.buffer = '';
    return rest;
  }
}

/** Analiza una línea y determina si contiene un mensaje JSON-RPC utilizable. */
export function parseLine(raw: string): FramedLine {
  let parsed: unknown;

  try {
    parsed = JSON.parse(raw);
  } catch {
    return { kind: 'invalid', raw, reason: 'no es JSON válido' };
  }

  if (!isJsonRpcMessage(parsed)) {
    return { kind: 'invalid', raw, reason: 'no es un mensaje JSON-RPC 2.0' };
  }

  return { kind: 'message', message: parsed, raw };
}

/**
 * Serializa un mensaje para el transporte stdio.
 *
 * `JSON.stringify` no emite saltos de línea sin `space`, así que el mensaje
 * ocupa exactamente una línea, como exige el transporte.
 */
export function serializeMessage(message: JsonRpcMessage): string {
  return `${JSON.stringify(message)}\n`;
}
