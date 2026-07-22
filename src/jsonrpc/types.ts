/**
 * Tipos y ayudantes del protocolo JSON-RPC 2.0 tal y como lo usa MCP.
 *
 * El proxy no valida el protocolo entero: sólo necesita reconocer con certeza
 * los mensajes que le interesa inspeccionar (llamadas a herramientas, listados
 * y resultados) y dejar pasar el resto intacto. Ser permisivo aquí es
 * deliberado: un proxy que rompe mensajes que no entiende es peor que no tener
 * proxy.
 */

/** Identificador de petición JSON-RPC. */
export type JsonRpcId = string | number;

export interface JsonRpcRequest {
  readonly jsonrpc: '2.0';
  readonly id: JsonRpcId;
  readonly method: string;
  readonly params?: unknown;
}

export interface JsonRpcNotification {
  readonly jsonrpc: '2.0';
  readonly method: string;
  readonly params?: unknown;
}

export interface JsonRpcError {
  readonly code: number;
  readonly message: string;
  readonly data?: unknown;
}

export interface JsonRpcResponse {
  readonly jsonrpc: '2.0';
  readonly id: JsonRpcId;
  readonly result?: unknown;
  readonly error?: JsonRpcError;
}

export type JsonRpcMessage = JsonRpcRequest | JsonRpcNotification | JsonRpcResponse;

/** Sentido del mensaje respecto al cliente MCP. */
export type Direction = 'outbound' | 'inbound';

// --- Reconocimiento de mensajes ---------------------------------------------

/** Comprueba que el valor tenga la forma mínima de un mensaje JSON-RPC. */
export function isJsonRpcMessage(value: unknown): value is JsonRpcMessage {
  if (value === null || typeof value !== 'object') return false;
  return (value as { jsonrpc?: unknown }).jsonrpc === '2.0';
}

/** Petición: tiene método e identificador (espera respuesta). */
export function isRequest(message: JsonRpcMessage): message is JsonRpcRequest {
  return 'method' in message && 'id' in message && message.id !== undefined;
}

/** Notificación: tiene método pero no identificador (no espera respuesta). */
export function isNotification(message: JsonRpcMessage): message is JsonRpcNotification {
  return 'method' in message && !('id' in message);
}

/** Respuesta: tiene identificador pero no método. */
export function isResponse(message: JsonRpcMessage): message is JsonRpcResponse {
  return !('method' in message) && 'id' in message;
}

// --- Formas de MCP -----------------------------------------------------------

/** Llamada a herramienta ya extraída de un `tools/call`. */
export interface ToolCall {
  readonly id: JsonRpcId;
  readonly name: string;
  readonly args: Record<string, unknown>;
}

/**
 * Extrae la llamada a herramienta de un mensaje, si lo es.
 *
 * Devuelve `null` para cualquier otra cosa: es el punto único donde el proxy
 * decide "esto es una ejecución de herramienta y hay que inspeccionarla".
 */
export function extractToolCall(message: JsonRpcMessage): ToolCall | null {
  if (!isRequest(message) || message.method !== 'tools/call') return null;

  const params = message.params;
  if (params === null || typeof params !== 'object') return null;

  const name = (params as { name?: unknown }).name;
  if (typeof name !== 'string' || name.length === 0) return null;

  const args = (params as { arguments?: unknown }).arguments;

  return {
    id: message.id,
    name,
    args: args !== null && typeof args === 'object' ? (args as Record<string, unknown>) : {},
  };
}

/** Un elemento de contenido de un resultado de herramienta. */
export interface ContentBlock {
  readonly type: string;
  readonly text?: string;
  readonly [key: string]: unknown;
}

/**
 * Extrae los bloques de texto del resultado de una herramienta.
 *
 * Es el texto que acabará en el contexto del modelo, y por tanto la superficie
 * donde viven la fuga de secretos y la inyección de prompts.
 */
export function extractResultText(message: JsonRpcMessage): string[] {
  if (!isResponse(message) || message.result === null || typeof message.result !== 'object') {
    return [];
  }

  const content = (message.result as { content?: unknown }).content;
  if (!Array.isArray(content)) return [];

  return content
    .filter(
      (block): block is ContentBlock =>
        block !== null && typeof block === 'object' && typeof block.type === 'string',
    )
    .filter((block) => block.type === 'text' && typeof block.text === 'string')
    .map((block) => block.text as string);
}

/**
 * Devuelve una copia del mensaje con los textos del resultado sustituidos.
 *
 * `replacer` recibe cada texto en orden y devuelve el que debe ocupar su lugar.
 */
export function mapResultText(
  message: JsonRpcResponse,
  replacer: (text: string) => string,
): JsonRpcResponse {
  const result = message.result as { content?: unknown } | null;
  if (result === null || typeof result !== 'object' || !Array.isArray(result.content)) {
    return message;
  }

  const content = result.content.map((block: unknown) => {
    if (
      block === null ||
      typeof block !== 'object' ||
      (block as ContentBlock).type !== 'text' ||
      typeof (block as ContentBlock).text !== 'string'
    ) {
      return block;
    }
    return { ...(block as ContentBlock), text: replacer((block as ContentBlock).text as string) };
  });

  return { ...message, result: { ...result, content } };
}

/** Herramienta anunciada por el servidor en `tools/list`. */
export interface ToolDescriptor {
  readonly name: string;
  readonly description?: string;
  readonly [key: string]: unknown;
}

/** Extrae el catálogo de herramientas de una respuesta a `tools/list`. */
export function extractToolList(message: JsonRpcMessage): ToolDescriptor[] | null {
  if (!isResponse(message) || message.result === null || typeof message.result !== 'object') {
    return null;
  }

  const tools = (message.result as { tools?: unknown }).tools;
  if (!Array.isArray(tools)) return null;

  return tools.filter(
    (tool): tool is ToolDescriptor =>
      tool !== null && typeof tool === 'object' && typeof (tool as ToolDescriptor).name === 'string',
  );
}

// --- Construcción de respuestas sintéticas ----------------------------------

/**
 * Construye la respuesta con la que el proxy sustituye a una llamada bloqueada.
 *
 * Se devuelve un **resultado con `isError`**, no un error de protocolo: así el
 * modelo lee el motivo del bloqueo, lo entiende y puede cambiar de estrategia.
 * Un error JSON-RPC se lo tragaría el cliente y el modelo reintentaría a ciegas.
 */
export function buildBlockedResponse(id: JsonRpcId, reason: string): JsonRpcResponse {
  return {
    jsonrpc: '2.0',
    id,
    result: {
      isError: true,
      content: [
        {
          type: 'text',
          text:
            `[mcp-shield-proxy] Llamada bloqueada por la política de seguridad local.\n` +
            `Motivo: ${reason}\n` +
            `No reintentes esta llamada: el bloqueo es determinista. ` +
            `Si es un falso positivo, el usuario debe ajustar mcp-shield.config.yaml.`,
        },
      ],
    },
  };
}
