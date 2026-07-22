import { describe, expect, it } from 'vitest';
import { LineFramer, parseLine, serializeMessage } from '../src/jsonrpc/framing.js';
import {
  buildBlockedResponse,
  extractResultText,
  extractToolCall,
  extractToolList,
  isNotification,
  isRequest,
  isResponse,
  mapResultText,
  type JsonRpcResponse,
} from '../src/jsonrpc/types.js';

describe('encuadre de líneas', () => {
  it('reconstruye un mensaje partido entre dos lecturas', () => {
    const framer = new LineFramer();

    expect(framer.push('{"jsonrpc":"2.0",')).toEqual([]);
    expect(framer.push('"id":1,"method":"ping"}\n')).toEqual([
      '{"jsonrpc":"2.0","id":1,"method":"ping"}',
    ]);
  });

  it('emite varios mensajes que llegan en el mismo trozo', () => {
    const framer = new LineFramer();

    expect(framer.push('{"a":1}\n{"b":2}\n')).toEqual(['{"a":1}', '{"b":2}']);
  });

  it('conserva el resto incompleto para la siguiente lectura', () => {
    const framer = new LineFramer();

    expect(framer.push('{"a":1}\n{"b":')).toEqual(['{"a":1}']);
    expect(framer.push('2}\n')).toEqual(['{"b":2}']);
  });

  it('tolera terminadores de Windows', () => {
    const framer = new LineFramer();

    expect(framer.push('{"a":1}\r\n')).toEqual(['{"a":1}']);
  });

  it('descarta el acumulado si una línea crece sin cerrar', () => {
    const framer = new LineFramer(64);

    expect(() => framer.push('x'.repeat(100))).toThrowError(/sin cerrar/);
  });

  it('devuelve el resto pendiente al vaciar', () => {
    const framer = new LineFramer();
    framer.push('{"parcial":');

    expect(framer.flush()).toBe('{"parcial":');
  });

  it('serializa en una sola línea', () => {
    const linea = serializeMessage({ jsonrpc: '2.0', id: 1, method: 'ping' });

    expect(linea.endsWith('\n')).toBe(true);
    expect(linea.trimEnd().includes('\n')).toBe(false);
  });
});

describe('análisis de líneas', () => {
  it('reconoce un mensaje JSON-RPC válido', () => {
    const framed = parseLine('{"jsonrpc":"2.0","id":1,"method":"ping"}');

    expect(framed.kind).toBe('message');
  });

  it('marca como inválido lo que no es JSON', () => {
    const framed = parseLine('Servidor iniciado en el puerto 3000');

    expect(framed).toMatchObject({ kind: 'invalid', reason: 'no es JSON válido' });
  });

  it('marca como inválido un JSON que no es JSON-RPC 2.0', () => {
    const framed = parseLine('{"hola":"mundo"}');

    expect(framed).toMatchObject({ kind: 'invalid', reason: 'no es un mensaje JSON-RPC 2.0' });
  });
});

describe('reconocimiento de mensajes', () => {
  it('distingue petición, notificación y respuesta', () => {
    const peticion = { jsonrpc: '2.0', id: 1, method: 'tools/call' } as const;
    const notificacion = { jsonrpc: '2.0', method: 'notifications/progress' } as const;
    const respuesta = { jsonrpc: '2.0', id: 1, result: {} } as const;

    expect(isRequest(peticion)).toBe(true);
    expect(isNotification(notificacion)).toBe(true);
    expect(isResponse(respuesta)).toBe(true);

    expect(isRequest(notificacion)).toBe(false);
    expect(isResponse(peticion)).toBe(false);
  });
});

describe('extracción de llamadas a herramientas', () => {
  it('extrae nombre y argumentos de un tools/call', () => {
    const call = extractToolCall({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: { name: 'read_file', arguments: { path: '/tmp/a.txt' } },
    });

    expect(call).toEqual({ id: 7, name: 'read_file', args: { path: '/tmp/a.txt' } });
  });

  it('devuelve argumentos vacíos si la herramienta no recibe ninguno', () => {
    const call = extractToolCall({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'list_files' },
    });

    expect(call?.args).toEqual({});
  });

  it('ignora los mensajes que no son llamadas a herramientas', () => {
    expect(extractToolCall({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).toBeNull();
    expect(extractToolCall({ jsonrpc: '2.0', id: 1, result: {} })).toBeNull();
  });

  it('ignora un tools/call sin nombre válido', () => {
    expect(
      extractToolCall({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: '' } }),
    ).toBeNull();
  });
});

describe('contenido de resultados', () => {
  const respuesta: JsonRpcResponse = {
    jsonrpc: '2.0',
    id: 1,
    result: {
      content: [
        { type: 'text', text: 'primero' },
        { type: 'image', data: 'base64' },
        { type: 'text', text: 'segundo' },
      ],
    },
  };

  it('extrae sólo los bloques de texto', () => {
    expect(extractResultText(respuesta)).toEqual(['primero', 'segundo']);
  });

  it('transforma el texto sin alterar los demás bloques', () => {
    const mapped = mapResultText(respuesta, (text) => text.toUpperCase());
    const content = (mapped.result as { content: unknown[] }).content;

    expect(content[0]).toEqual({ type: 'text', text: 'PRIMERO' });
    expect(content[1]).toEqual({ type: 'image', data: 'base64' });
  });

  it('devuelve el mensaje intacto si no hay contenido', () => {
    const sinContenido: JsonRpcResponse = { jsonrpc: '2.0', id: 1, result: { ok: true } };

    expect(mapResultText(sinContenido, () => 'x')).toBe(sinContenido);
  });

  it('extrae el catálogo de tools/list', () => {
    const tools = extractToolList({
      jsonrpc: '2.0',
      id: 1,
      result: { tools: [{ name: 'a' }, { name: 'b' }, { sin: 'nombre' }] },
    });

    expect(tools?.map((t) => t.name)).toEqual(['a', 'b']);
  });
});

describe('respuesta de bloqueo', () => {
  it('devuelve un resultado con isError, no un error de protocolo', () => {
    const respuesta = buildBlockedResponse(9, 'Ejecuta comandos arbitrarios.');

    // Es clave que sea `result` y no `error`: así el modelo lee el motivo,
    // lo entiende y no reintenta a ciegas.
    expect(respuesta.error).toBeUndefined();
    expect(respuesta.id).toBe(9);

    const result = respuesta.result as { isError: boolean; content: { text: string }[] };
    expect(result.isError).toBe(true);
    expect(result.content[0]?.text).toContain('Ejecuta comandos arbitrarios.');
    expect(result.content[0]?.text).toContain('No reintentes');
  });
});
