/**
 * Política de control de herramientas.
 *
 * Decide, para cada nombre de herramienta, si se permite, se pregunta o se
 * bloquea. Las reglas se evalúan en orden y gana la primera que casa, de modo
 * que se pueden escribir excepciones antes que la regla general:
 *
 *   - match: "git_status"        -> allow
 *   - match: "git_.*"            -> ask
 */

import type { ShieldConfig, ToolAction, ToolRule } from '../config/schema.js';

/** Regla ya compilada. */
export interface CompiledToolRule {
  readonly source: string;
  readonly pattern: RegExp;
  readonly action: ToolAction;
  readonly reason: string;
}

/** Decisión de la política sobre una herramienta. */
export interface ToolDecision {
  readonly action: ToolAction;
  readonly reason: string;
  /** Regla que ha decidido, o `null` si se ha aplicado el valor por defecto. */
  readonly rule: string | null;
}

/**
 * Compila las reglas anclándolas a nombre completo.
 *
 * El anclaje es deliberado: una regla `bash` que casara con `bashful_helper`
 * bloquearía de más, y una que no casara con `bash` exacto no protegería. Quien
 * quiera prefijos escribe `bash.*` y lo hace explícito.
 */
export function compileToolRules(rules: readonly ToolRule[]): CompiledToolRule[] {
  return rules.map((rule) => ({
    source: rule.match,
    pattern: new RegExp(`^(?:${rule.match})$`, 'i'),
    action: rule.action,
    reason: rule.reason,
  }));
}

/** Motivo por defecto según la acción, cuando ninguna regla aporta el suyo. */
const DEFAULT_REASONS: Record<ToolAction, string> = {
  allow: 'Permitida por la política por defecto.',
  ask: 'La política por defecto exige confirmación del usuario.',
  block: 'Bloqueada por la política por defecto.',
};

/** Resuelve qué hacer con una herramienta. */
export function decideTool(
  toolName: string,
  rules: readonly CompiledToolRule[],
  defaultAction: ToolAction,
): ToolDecision {
  for (const rule of rules) {
    // `test` con expresiones sin bandera `g` no arrastra estado, así que es
    // seguro reutilizar el objeto compilado entre llamadas.
    if (rule.pattern.test(toolName)) {
      return { action: rule.action, reason: rule.reason, rule: rule.source };
    }
  }

  return { action: defaultAction, reason: DEFAULT_REASONS[defaultAction], rule: null };
}

/** Contexto de política reutilizable entre mensajes. */
export interface ToolPolicy {
  readonly rules: readonly CompiledToolRule[];
  readonly defaultAction: ToolAction;
  decide(toolName: string): ToolDecision;
}

/** Construye la política a partir de la configuración. */
export function createToolPolicy(config: ShieldConfig): ToolPolicy {
  const rules = compileToolRules(config.tools.rules);
  const defaultAction = config.tools.default;

  return {
    rules,
    defaultAction,
    decide: (toolName) => decideTool(toolName, rules, defaultAction),
  };
}
