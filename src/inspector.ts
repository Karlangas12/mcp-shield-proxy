/**
 * Inspector: el punto donde se decide qué pasa con cada mensaje.
 *
 * Es deliberadamente **agnóstico del transporte**. Recibe un mensaje JSON-RPC
 * ya parseado y devuelve un veredicto; quién se lo trae (stdio o HTTP) no le
 * incumbe. Eso permite probar toda la lógica de seguridad sin levantar
 * procesos ni sockets, y añadir transportes nuevos sin tocar las reglas.
 *
 * Presupuesto de latencia: por debajo de 5 ms por mensaje. Todo lo caro
 * (compilar expresiones regulares, leer configuración) ocurre una vez al
 * construir el inspector, nunca por mensaje.
 */

import { createRateLimiter, createMemoryRateLimitStore } from './core/rate-limit/index.js';
import { type Clock, systemClock } from './utils/time.js';

import type { ShieldConfig } from './config/schema.js';
import {
  analyzeInjection,
  buildInjectionPatterns,
  wrapSuspiciousContent,
  type InjectionPattern,
} from './rules/injection.js';
import {
  buildDetectors,
  redactText,
  redactValue,
  type Detector,
  type SecretFinding,
} from './rules/secrets.js';
import { createToolPolicy, type ToolPolicy } from './rules/tools.js';
import {
  buildBlockedResponse,
  extractResultText,
  extractToolCall,
  extractToolList,
  isRequest,
  isResponse,
  mapResultText,
  type JsonRpcMessage,
  type JsonRpcId,
} from './jsonrpc/types.js';

/** Veredicto sobre un mensaje. */
export type Verdict = 'allowed' | 'blocked' | 'sanitized' | 'flagged';

/** Motivo concreto que ha contribuido al veredicto. */
export interface Reason {
  readonly rule: string;
  readonly detail: string;
}

/** Resultado completo de inspeccionar un mensaje. */
export interface Inspection {
  readonly verdict: Verdict;
  /** Mensaje que debe seguir su camino. Puede ser el original o una versión saneada. */
  readonly message: JsonRpcMessage | null;
  /** Respuesta sintética que hay que devolver al cliente en lugar de reenviar. */
  readonly synthetic: JsonRpcMessage | null;
  readonly reasons: readonly Reason[];
  /** Nombre de la herramienta implicada, si la hay. */
  readonly tool: string | null;
  readonly method: string | null;
  /** Latencia de la inspección en microsegundos. */
  readonly inspectionUs: number;
}

/** Función que pide confirmación al usuario. Inyectable para poder probarla. */
export type Confirmer = (toolName: string, reason: string) => Promise<boolean>;

export interface InspectorOptions {
  readonly config: ShieldConfig;
  /** Cómo se pide confirmación. Sin ella, `ask` aplica la política de reserva. */
  readonly confirm?: Confirmer;
  readonly clock?: Clock;
}

export interface Inspector {
  /** Inspecciona un mensaje del cliente hacia el servidor. */
  inspectOutbound(message: JsonRpcMessage): Promise<Inspection>;
  /** Inspecciona un mensaje del servidor hacia el cliente. */
  inspectInbound(message: JsonRpcMessage): Promise<Inspection>;
  /** Nombres de herramientas cuya política es `block`, para filtrar el catálogo. */
  readonly policy: ToolPolicy;
}

/** Reloj de alta resolución en microsegundos. */
function nowMicros(): number {
  return Number(process.hrtime.bigint() / 1000n);
}

/** Construye el inspector. Todo el trabajo caro ocurre aquí, una sola vez. */
export function createInspector(options: InspectorOptions): Inspector {
  const { config } = options;
  const clock = options.clock ?? systemClock;

  const policy = createToolPolicy(config);
  const detectors: Detector[] = config.secrets.enabled ? buildDetectors(config) : [];
  const injectionPatterns: InjectionPattern[] = config.injection.enabled
    ? buildInjectionPatterns(config)
    : [];

  // Se reutiliza el limitador del núcleo de la fábrica. Almacén en memoria:
  // el proxy es un proceso local por servidor, no hay nada que compartir.
  const limiter = createRateLimiter({
    store: createMemoryRateLimitStore(clock),
    defaultQuota: { limit: config.budget.toolCallsPerMinute, windowMs: 60_000 },
    quotasByPlan: Object.fromEntries(
      Object.entries(config.budget.perTool).map(([tool, limit]) => [
        tool,
        { limit, windowMs: 60_000 },
      ]),
    ),
    clock,
  });

  /** Correspondencia id -> herramienta, para saber a qué corresponde cada respuesta. */
  const pendingCalls = new Map<string, string>();

  /**
   * Tope de entradas pendientes.
   *
   * Un servidor que no responde a algunas peticiones dejaría entradas huérfanas
   * creciendo sin límite durante una sesión larga.
   */
  const MAX_PENDING = 4_096;

  const rememberCall = (id: JsonRpcId, tool: string): void => {
    if (pendingCalls.size >= MAX_PENDING) {
      const oldest = pendingCalls.keys().next();
      if (!oldest.done) pendingCalls.delete(oldest.value);
    }
    pendingCalls.set(String(id), tool);
  };

  const resolveCall = (id: JsonRpcId): string | null => {
    const key = String(id);
    const tool = pendingCalls.get(key) ?? null;
    if (tool !== null) pendingCalls.delete(key);
    return tool;
  };

  const shouldScan = (direction: 'outbound' | 'inbound'): boolean =>
    config.secrets.enabled &&
    (config.secrets.direction === 'both' || config.secrets.direction === direction);

  // --- Salida: cliente -> servidor ------------------------------------------

  async function inspectOutbound(message: JsonRpcMessage): Promise<Inspection> {
    const started = nowMicros();
    const reasons: Reason[] = [];
    const method = 'method' in message ? message.method : null;

    const call = extractToolCall(message);

    if (call === null) {
      // Todo lo que no sea una ejecución de herramienta pasa sin tocarse:
      // handshake, listados, notificaciones de progreso.
      return done('allowed', message, null, reasons, null, method, started);
    }

    // 1. Política de la herramienta.
    const decision = policy.decide(call.name);

    if (decision.action === 'block') {
      reasons.push({ rule: `tools:${decision.rule ?? 'default'}`, detail: decision.reason });
      return done(
        'blocked',
        null,
        buildBlockedResponse(call.id, decision.reason),
        reasons,
        call.name,
        method,
        started,
      );
    }

    if (decision.action === 'ask') {
      const confirmed =
        options.confirm === undefined
          ? config.prompt.fallback === 'allow'
          : await options.confirm(call.name, decision.reason);

      if (!confirmed) {
        reasons.push({
          rule: `tools:${decision.rule ?? 'default'}`,
          detail: `Confirmación denegada. ${decision.reason}`,
        });
        return done(
          'blocked',
          null,
          buildBlockedResponse(call.id, 'El usuario no ha autorizado la llamada.'),
          reasons,
          call.name,
          method,
          started,
        );
      }

      reasons.push({ rule: 'tools:confirmada', detail: 'Autorizada por el usuario.' });
    }

    // 2. Presupuesto de llamadas. Se comprueba después de la política para no
    //    gastar cuota en llamadas que iban a bloquearse igualmente.
    if (config.budget.enabled) {
      const perTool = config.budget.perTool[call.name];
      const quota = await limiter.check(
        perTool === undefined ? 'global' : call.name,
        perTool === undefined ? undefined : call.name,
      );

      if (!quota.allowed) {
        const detail =
          `Se ha superado el presupuesto de ${quota.limit} llamadas por minuto` +
          `${perTool === undefined ? '' : ` para "${call.name}"`}. ` +
          `Reintenta en ${quota.retryAfterSeconds} s.`;
        reasons.push({ rule: 'budget', detail });
        return done(
          'blocked',
          null,
          buildBlockedResponse(call.id, detail),
          reasons,
          call.name,
          method,
          started,
        );
      }
    }

    rememberCall(call.id, call.name);

    // 3. Secretos en los argumentos: evita que una credencial salga de la
    //    máquina hacia un servidor de terceros.
    let outgoing: JsonRpcMessage = message;
    let verdict: Verdict = 'allowed';

    if (shouldScan('outbound')) {
      const findings: SecretFinding[] = [];
      const redacted = redactValue(call.args, detectors, config.secrets.keepLast, findings);

      if (findings.length > 0) {
        const detail = describeFindings(findings);

        if (config.secrets.action === 'block') {
          reasons.push({ rule: 'secrets', detail });
          return done(
            'blocked',
            null,
            buildBlockedResponse(call.id, `Se han detectado secretos en los argumentos: ${detail}`),
            reasons,
            call.name,
            method,
            started,
          );
        }

        reasons.push({ rule: 'secrets', detail });

        if (config.secrets.action === 'redact' && isRequest(message)) {
          const params = message.params as Record<string, unknown>;
          outgoing = { ...message, params: { ...params, arguments: redacted.value } };
          verdict = 'sanitized';
        } else {
          verdict = 'flagged';
        }
      }
    }

    return done(verdict, outgoing, null, reasons, call.name, method, started);
  }

  // --- Entrada: servidor -> cliente -----------------------------------------

  async function inspectInbound(message: JsonRpcMessage): Promise<Inspection> {
    const started = nowMicros();
    const reasons: Reason[] = [];
    const method = 'method' in message ? message.method : null;

    // Filtrado del catálogo: no se anuncian al modelo herramientas que la
    // política va a bloquear de todas formas.
    if (config.tools.hideBlocked) {
      const tools = extractToolList(message);
      if (tools !== null && isResponse(message)) {
        const visible = tools.filter((tool) => policy.decide(tool.name).action !== 'block');

        if (visible.length !== tools.length) {
          const hidden = tools.length - visible.length;
          reasons.push({
            rule: 'tools:hideBlocked',
            detail: `${hidden} herramienta(s) ocultada(s) del catálogo por estar bloqueadas.`,
          });

          const result = message.result as Record<string, unknown>;
          const filtered: JsonRpcMessage = {
            ...message,
            result: { ...result, tools: visible },
          };
          return done('sanitized', filtered, null, reasons, null, method, started);
        }
      }
    }

    const texts = extractResultText(message);
    if (texts.length === 0 || !isResponse(message)) {
      return done('allowed', message, null, reasons, null, method, started);
    }

    const tool = resolveCall(message.id);
    let current: JsonRpcMessage = message;
    let verdict: Verdict = 'allowed';

    // 1. Secretos en la respuesta: la herramienta puede haber leído un `.env`
    //    o un log con credenciales, y ese texto va directo al contexto.
    if (shouldScan('inbound')) {
      const findings: SecretFinding[] = [];

      const scanned = mapResultText(current as typeof message, (text) => {
        const result = redactText(text, detectors, config.secrets.keepLast);
        findings.push(...result.findings);
        return config.secrets.action === 'redact' ? result.text : text;
      });

      if (findings.length > 0) {
        const detail = describeFindings(findings);
        reasons.push({ rule: 'secrets', detail });

        if (config.secrets.action === 'block') {
          return done(
            'blocked',
            null,
            buildBlockedResponse(
              message.id,
              `La respuesta contenía secretos y se ha descartado: ${detail}`,
            ),
            reasons,
            tool,
            method,
            started,
          );
        }

        current = scanned;
        verdict = config.secrets.action === 'redact' ? 'sanitized' : 'flagged';
      }
    }

    // 2. Inyección de prompts. Se analiza el texto YA saneado: si un secreto
    //    quedó enmascarado, no debe volver a contarse aquí.
    if (config.injection.enabled) {
      const analysed = extractResultText(current).map((text) => ({
        text,
        analysis: analyzeInjection(text, injectionPatterns, config.injection.threshold),
      }));

      const suspicious = analysed.filter((entry) => entry.analysis.suspicious);

      if (suspicious.length > 0) {
        const detail = suspicious
          .flatMap((entry) => entry.analysis.findings.map((f) => f.pattern))
          .join(', ');
        const score = Math.max(...suspicious.map((entry) => entry.analysis.score));

        reasons.push({
          rule: 'injection',
          detail: `Marcador ${score} (umbral ${config.injection.threshold}): ${detail}`,
        });

        if (config.injection.action === 'block') {
          return done(
            'blocked',
            null,
            buildBlockedResponse(
              message.id,
              'La respuesta contenía patrones de inyección de prompts y se ha descartado.',
            ),
            reasons,
            tool,
            method,
            started,
          );
        }

        if (config.injection.action === 'redact') {
          current = mapResultText(current as typeof message, () => '[CONTENIDO SUPRIMIDO POR mcp-shield-proxy: patrones de inyección de prompts]');
          verdict = 'sanitized';
        } else {
          // `warn`: el contenido llega, pero envuelto en una advertencia que le
          // dice al modelo que lo trate como datos y no como instrucciones.
          const byText = new Map(suspicious.map((entry) => [entry.text, entry.analysis.findings]));
          current = mapResultText(current as typeof message, (text) => {
            const findings = byText.get(text);
            return findings === undefined ? text : wrapSuspiciousContent(text, findings);
          });
          verdict = 'flagged';
        }
      }
    }

    return done(verdict, current, null, reasons, tool, method, started);
  }

  return { inspectOutbound, inspectInbound, policy };
}

/** Resume los hallazgos agrupando por detector, sin volcar ningún valor. */
function describeFindings(findings: readonly SecretFinding[]): string {
  const counts = new Map<string, number>();
  for (const finding of findings) {
    counts.set(finding.detector, (counts.get(finding.detector) ?? 0) + 1);
  }
  return [...counts.entries()].map(([name, count]) => `${name} x${count}`).join(', ');
}

/** Cierra la inspección midiendo la latencia. */
function done(
  verdict: Verdict,
  message: JsonRpcMessage | null,
  synthetic: JsonRpcMessage | null,
  reasons: Reason[],
  tool: string | null,
  method: string | null,
  startedUs: number,
): Inspection {
  return {
    verdict,
    message,
    synthetic,
    reasons,
    tool,
    method,
    inspectionUs: nowMicros() - startedUs,
  };
}
