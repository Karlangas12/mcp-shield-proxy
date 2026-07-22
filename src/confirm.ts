/**
 * Confirmación interactiva de acciones marcadas como `ask`.
 *
 * El problema: en el transporte stdio, `stdin` y `stdout` del proceso son las
 * tuberías del protocolo JSON-RPC. No se puede preguntar al usuario por ahí sin
 * corromper la sesión.
 *
 * La solución: abrir la terminal de control directamente (`/dev/tty` en POSIX,
 * `CONIN$` en Windows), que es un canal distinto de las tuberías heredadas.
 *
 * Cuando no hay terminal —cliente en segundo plano, CI, servicio— no hay nadie
 * a quien preguntar, y entonces manda `prompt.fallback`, que por defecto
 * bloquea. Preferimos una llamada denegada de más a una acción destructiva
 * autorizada por nadie.
 */

import { open } from 'node:fs/promises';
import { platform } from 'node:os';

import { createPalette, type Palette } from './ui/format.js';

/** Resultado de pedir confirmación. */
export type ConfirmOutcome = 'allowed' | 'denied' | 'unavailable' | 'timeout';

export interface ConfirmOptions {
  readonly toolName: string;
  readonly reason: string;
  readonly server: string;
  readonly timeoutMs: number;
  readonly palette?: Palette;
}

/** Ruta de la terminal de control según el sistema. */
function ttyPath(): string {
  return platform() === 'win32' ? '\\\\.\\CONIN$' : '/dev/tty';
}

/**
 * Pregunta al usuario si autoriza la llamada.
 *
 * Devuelve `unavailable` si no hay terminal accesible, para que quien llama
 * aplique la política de reserva en lugar de asumir una respuesta.
 */
export async function confirmToolCall(options: ConfirmOptions): Promise<ConfirmOutcome> {
  const palette = options.palette ?? createPalette();

  const question =
    `\n${palette.yellow('┌─ mcp-shield-proxy ─────────────────────────────')}\n` +
    `${palette.yellow('│')} Confirmación requerida\n` +
    `${palette.yellow('│')} Servidor:    ${palette.bold(options.server)}\n` +
    `${palette.yellow('│')} Herramienta: ${palette.bold(options.toolName)}\n` +
    `${palette.yellow('│')} Motivo:      ${options.reason}\n` +
    `${palette.yellow('└─')} ¿Autorizar? [s/N] `;

  let handle;
  try {
    // Se abre en lectura y escritura: la pregunta se escribe en la propia
    // terminal, nunca en stdout, que pertenece al protocolo.
    handle = await open(ttyPath(), 'r+');
  } catch {
    return 'unavailable';
  }

  try {
    await handle.write(question);

    const answer = await readLine(handle, options.timeoutMs);
    if (answer === null) {
      await handle.write(`\n${palette.red('Tiempo agotado; se deniega.')}\n`);
      return 'timeout';
    }

    const normalized = answer.trim().toLowerCase();
    // Sólo una afirmación explícita autoriza. Enter, cualquier otra cosa o un
    // carácter suelto equivalen a "no": el usuario que duda no autoriza.
    const allowed = normalized === 's' || normalized === 'si' || normalized === 'sí' || normalized === 'y' || normalized === 'yes';

    await handle.write(
      allowed ? `${palette.green('Autorizada.')}\n\n` : `${palette.red('Denegada.')}\n\n`,
    );

    return allowed ? 'allowed' : 'denied';
  } catch {
    return 'unavailable';
  } finally {
    await handle.close().catch(() => undefined);
  }
}

/**
 * Lee una línea de la terminal con tiempo límite.
 *
 * Devuelve `null` si se agota el plazo: una confirmación que espera para
 * siempre deja colgado al cliente MCP, que acabará dando la sesión por muerta.
 */
async function readLine(
  handle: Awaited<ReturnType<typeof open>>,
  timeoutMs: number,
): Promise<string | null> {
  const buffer = Buffer.alloc(256);

  const read = handle.read(buffer, 0, buffer.length, null).then((result) => {
    return buffer.subarray(0, result.bytesRead).toString('utf8');
  });

  const timeout = new Promise<null>((resolvePromise) => {
    const timer = setTimeout(() => resolvePromise(null), timeoutMs);
    // El temporizador no debe mantener vivo el proceso si todo lo demás acaba.
    timer.unref?.();
  });

  return Promise.race([read, timeout]);
}
