/**
 * Formato de la salida por terminal, sin dependencias.
 *
 * REGLA CRÍTICA: en el transporte stdio, **stdout pertenece al protocolo**.
 * Todo lo que lea un humano va por stderr. Un solo carácter de más en stdout
 * corrompe la sesión JSON-RPC y el cliente desconecta sin explicación útil.
 */

/**
 * Decide si conviene emitir códigos de color.
 *
 * Respeta los convenios habituales: `NO_COLOR` desactiva, `FORCE_COLOR` fuerza,
 * y por defecto sólo se colorea si stderr es una terminal interactiva (al
 * redirigir a fichero, los códigos ANSI sólo estorban).
 */
export function shouldUseColor(
  env: Readonly<Record<string, string | undefined>> = process.env,
  isTty: boolean = process.stderr.isTTY === true,
): boolean {
  if (env['NO_COLOR'] !== undefined && env['NO_COLOR'] !== '') return false;
  if (env['FORCE_COLOR'] !== undefined && env['FORCE_COLOR'] !== '') return true;
  return isTty;
}

const CODES = {
  reset: '[0m',
  bold: '[1m',
  dim: '[2m',
  red: '[31m',
  green: '[32m',
  yellow: '[33m',
  blue: '[34m',
  magenta: '[35m',
  cyan: '[36m',
  gray: '[90m',
} as const;

export type ColorName = keyof typeof CODES;

/** Conjunto de funciones de color. Cuando el color está apagado, son la identidad. */
export type Palette = Record<ColorName, (text: string) => string>;

/** Crea la paleta. Con `enabled: false` devuelve el texto sin tocar. */
export function createPalette(enabled: boolean = shouldUseColor()): Palette {
  const build = (code: string) => (text: string) =>
    enabled ? `${code}${text}${CODES.reset}` : text;

  return {
    reset: build(''),
    bold: build(CODES.bold),
    dim: build(CODES.dim),
    red: build(CODES.red),
    green: build(CODES.green),
    yellow: build(CODES.yellow),
    blue: build(CODES.blue),
    magenta: build(CODES.magenta),
    cyan: build(CODES.cyan),
    gray: build(CODES.gray),
  };
}

/** Etiqueta de un veredicto, con color e icono coherentes. */
export function verdictLabel(
  verdict: 'allowed' | 'blocked' | 'sanitized' | 'flagged',
  palette: Palette,
): string {
  switch (verdict) {
    case 'allowed':
      return palette.green('✓ PERMITIDA');
    case 'blocked':
      return palette.red('✗ BLOQUEADA');
    case 'sanitized':
      return palette.yellow('▲ SANEADA');
    case 'flagged':
      return palette.magenta('! MARCADA');
  }
}

/** Escribe una línea por stderr. Nunca por stdout. */
export function writeStderr(text: string): void {
  process.stderr.write(`${text}\n`);
}
