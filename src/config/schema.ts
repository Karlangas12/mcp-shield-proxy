/**
 * Esquema de `mcp-shield.config.yaml` (o `.json`), validado con Zod.
 *
 * Criterio de diseño: **por defecto se falla cerrado**. Cuando una opción
 * admite duda (no hay terminal para confirmar, el presupuesto se agota, el
 * fichero de configuración no existe), la elección por defecto es la que menos
 * daño puede causar. Un cortafuegos que se abre solo no es un cortafuegos.
 */

import { z } from 'zod';

/** Qué hacer con una llamada a herramienta. */
export const toolActionSchema = z.enum(['allow', 'ask', 'block']);
export type ToolAction = z.infer<typeof toolActionSchema>;

/** Qué hacer al encontrar un secreto o un patrón de inyección. */
export const findingActionSchema = z.enum(['warn', 'redact', 'block']);
export type FindingAction = z.infer<typeof findingActionSchema>;

/** Sentido en el que se aplica una regla. */
export const directionSchema = z.enum(['outbound', 'inbound', 'both']);

/** Regla de control de herramientas. */
export const toolRuleSchema = z.object({
  /**
   * Expresión regular contra el nombre de la herramienta.
   *
   * Se ancla con `^...$` al compilarla: `bash` casa con `bash`, no con
   * `bashful`. Para casar prefijos, escribe `bash.*` explícitamente.
   */
  match: z.string().min(1),
  action: toolActionSchema,
  /** Motivo que se registra en la auditoría y se devuelve al modelo. */
  reason: z.string().default('Bloqueada por la política local.'),
});

export type ToolRule = z.infer<typeof toolRuleSchema>;

/** Detectores de secretos incluidos de serie. */
export const builtinDetectorSchema = z.enum([
  'aws',
  'openai',
  'anthropic',
  'github',
  'google',
  'slack',
  'stripe',
  'jwt',
  'private_key',
  'generic_assignment',
  'email',
  'credit_card',
]);

export type BuiltinDetector = z.infer<typeof builtinDetectorSchema>;

/** Detector propio, definido por el usuario. */
export const customDetectorSchema = z.object({
  name: z.string().min(1),
  pattern: z.string().min(1),
  /** Banderas de la expresión regular. `g` se añade siempre. */
  flags: z.string().default(''),
});

/** Patrón propio de detección de inyección de prompts. */
export const customInjectionPatternSchema = z.object({
  name: z.string().min(1),
  pattern: z.string().min(1),
  flags: z.string().default('i'),
  /** Peso que aporta al marcador. El umbral por defecto es 5. */
  weight: z.number().int().min(1).max(100).default(5),
});

export const configSchema = z.object({
  /** Versión del formato. Permite migrar sin romper configuraciones antiguas. */
  version: z.literal(1).default(1),

  /** Nombre del servidor vigilado. Aparece en la auditoría. */
  server: z.string().default('desconocido'),

  // --- Control de herramientas ---------------------------------------------
  tools: z
    .object({
      /** Qué hacer con las herramientas que no casan con ninguna regla. */
      default: toolActionSchema.default('allow'),
      /** Reglas evaluadas en orden; gana la primera que casa. */
      rules: z.array(toolRuleSchema).default([]),
      /**
       * Oculta del catálogo (`tools/list`) las herramientas bloqueadas.
       *
       * Evita que el modelo malgaste turnos intentando usar algo que nunca va
       * a poder ejecutar, y reduce la superficie que ve.
       */
      hideBlocked: z.boolean().default(true),
    })
    .default({}),

  // --- Secretos y PII -------------------------------------------------------
  secrets: z
    .object({
      enabled: z.boolean().default(true),
      /** Dónde se busca: en los argumentos, en las respuestas o en ambos. */
      direction: directionSchema.default('both'),
      action: findingActionSchema.default('redact'),
      detectors: z
        .array(builtinDetectorSchema)
        .default([
          'aws',
          'openai',
          'anthropic',
          'github',
          'google',
          'slack',
          'stripe',
          'jwt',
          'private_key',
          'generic_assignment',
        ]),
      custom: z.array(customDetectorSchema).default([]),
      /**
       * Cuántos caracteres finales se conservan al enmascarar.
       *
       * Dejar la cola permite al humano reconocer *qué* credencial se filtró
       * sin exponerla. A 0, se oculta entera.
       */
      keepLast: z.number().int().min(0).max(8).default(4),
    })
    .default({}),

  // --- Inyección de prompts -------------------------------------------------
  injection: z
    .object({
      enabled: z.boolean().default(true),
      /**
       * Acción por defecto: avisar, no bloquear.
       *
       * La detección es heurística y los falsos positivos son inevitables
       * (un fichero de documentación sobre seguridad dispara varios patrones).
       * Bloquear por defecto convertiría el proxy en un estorbo, y un estorbo
       * acaba desinstalado.
       */
      action: findingActionSchema.default('warn'),
      /** Suma de pesos a partir de la cual se considera sospechoso. */
      threshold: z.number().int().min(1).max(100).default(5),
      custom: z.array(customInjectionPatternSchema).default([]),
    })
    .default({}),

  // --- Presupuesto de llamadas ---------------------------------------------
  budget: z
    .object({
      enabled: z.boolean().default(true),
      /** Tope global de llamadas por minuto. Frena bucles de agentes. */
      toolCallsPerMinute: z.number().int().min(1).max(100_000).default(60),
      /** Topes específicos por herramienta, para las más caras o peligrosas. */
      perTool: z.record(z.string(), z.number().int().min(1)).default({}),
    })
    .default({}),

  // --- Auditoría ------------------------------------------------------------
  audit: z
    .object({
      enabled: z.boolean().default(true),
      /** `~` se expande al directorio del usuario. */
      path: z.string().default('~/.mcp-shield/audit.log'),
      /** Encadena cada registro con un HMAC para hacer evidente la manipulación. */
      sign: z.boolean().default(true),
      /**
       * Registrar los argumentos completos de cada llamada.
       *
       * Apagado por defecto: los argumentos suelen contener datos del usuario,
       * y un registro de auditoría no debería convertirse en la mayor
       * concentración de datos sensibles de la máquina.
       */
      includeArguments: z.boolean().default(false),
    })
    .default({}),

  // --- Confirmación interactiva --------------------------------------------
  prompt: z
    .object({
      /**
       * Qué hacer con una acción `ask` cuando no hay terminal donde preguntar
       * (ejecución sin TTY, CI, cliente en segundo plano).
       *
       * Por defecto se bloquea: si nadie puede autorizar, nadie autoriza.
       */
      fallback: z.enum(['allow', 'block']).default('block'),
      /** Tiempo de espera de la respuesta humana. Al agotarse, se aplica `fallback`. */
      timeoutMs: z.number().int().min(1_000).max(600_000).default(30_000),
    })
    .default({}),

  // --- Registro -------------------------------------------------------------
  log: z
    .object({
      level: z.enum(['debug', 'info', 'warn', 'error']).default('info'),
      /**
       * Reenviar por stdout las líneas del servidor que no sean JSON-RPC.
       *
       * Apagado por defecto: el transporte stdio prohíbe escribir cualquier
       * otra cosa en stdout, y un servidor que registra ahí corrompe la sesión.
       * El proxy las desvía a stderr y avisa, arreglando de paso al servidor.
       */
      passthroughNonJson: z.boolean().default(false),
    })
    .default({}),
});

export type ShieldConfig = z.infer<typeof configSchema>;
