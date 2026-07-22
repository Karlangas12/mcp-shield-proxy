/**
 * Detección y enmascarado de secretos y datos personales.
 *
 * Dos criterios gobiernan los patrones de este fichero:
 *
 * 1. **Precisión antes que cobertura.** Un detector que marca de más entrena al
 *    usuario a ignorar los avisos, y entonces deja de proteger. Por eso las
 *    claves se reconocen por su formato específico (`AKIA` + 16, `sk-ant-` +
 *    cuerpo) en lugar de por "cadena larga con aspecto aleatorio".
 * 2. **Coste acotado.** Todo se compila una vez y se ejecuta sobre el texto en
 *    una pasada por detector. El presupuesto de latencia del proxy es de pocos
 *    milisegundos por mensaje.
 */

import type { BuiltinDetector, ShieldConfig } from '../config/schema.js';

/** Un detector compilado y listo para usar. */
export interface Detector {
  readonly name: string;
  readonly pattern: RegExp;
  /**
   * Validación adicional sobre la coincidencia.
   *
   * Permite exigir más que el formato: la tarjeta de crédito debe pasar Luhn,
   * y así se descartan los números de pedido de 16 cifras.
   */
  readonly validate?: (match: string) => boolean;
  /** Grupo de captura que contiene el secreto, si no es la coincidencia entera. */
  readonly captureGroup?: number;
}

/** Hallazgo concreto dentro de un texto. */
export interface SecretFinding {
  readonly detector: string;
  readonly start: number;
  readonly end: number;
  readonly value: string;
}

/**
 * Comprueba el dígito de control de Luhn.
 *
 * Sin esta validación, cualquier secuencia de 16 dígitos (un identificador,
 * un número de pedido) se marcaría como tarjeta.
 */
export function passesLuhn(value: string): boolean {
  const digits = value.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;

  let sum = 0;
  let double = false;

  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = digits.charCodeAt(i) - 48;
    if (double) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    double = !double;
  }

  return sum % 10 === 0;
}

/** Catálogo de detectores incluidos de serie. */
const BUILTIN_DETECTORS: Record<BuiltinDetector, Detector> = {
  // AKIA (clave permanente), ASIA (temporal de STS), ABIA/ACCA (otros tipos).
  aws: {
    name: 'aws_access_key_id',
    pattern: /\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b/g,
  },
  // `sk-proj-` es el formato nuevo por proyecto; `sk-` el clásico.
  openai: {
    name: 'openai_api_key',
    pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  anthropic: {
    name: 'anthropic_api_key',
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
  },
  // ghp_ personal, gho_ oauth, ghu_ usuario, ghs_ servidor, ghr_ refresco.
  github: {
    name: 'github_token',
    pattern: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g,
  },
  google: {
    name: 'google_api_key',
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  slack: {
    name: 'slack_token',
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
  },
  stripe: {
    name: 'stripe_secret_key',
    pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  },
  // Cabecera y carga útil de un JWT: dos bloques base64url separados por punto,
  // más la firma. Se exige que empiece por `eyJ` (el `{"` codificado).
  jwt: {
    name: 'jwt',
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  },
  private_key: {
    name: 'private_key',
    pattern: /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z ]+ )?PRIVATE KEY-----/g,
  },
  // Última red: `API_KEY = "..."`. Sólo se enmascara el valor (grupo 1), para
  // que el registro siga indicando *qué* variable se filtró.
  generic_assignment: {
    name: 'generic_secret_assignment',
    // El prefijo opcional `[A-Za-z0-9_.-]*` es imprescindible: sin él,
    // `DATABASE_PASSWORD` no casa, porque `_` es carácter de palabra y `\b`
    // no encuentra frontera entre `E_` y `P`.
    pattern:
      /(?:^|[^A-Za-z0-9])[A-Za-z0-9_.-]*(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret|password|passwd)\s*[=:]\s*["']?([A-Za-z0-9_\-./+]{12,})["']?/gi,
    captureGroup: 1,
  },
  email: {
    name: 'email',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  credit_card: {
    name: 'credit_card',
    pattern: /\b(?:\d[ -]*?){13,19}\b/g,
    validate: passesLuhn,
  },
};

/** Compila los detectores activos según la configuración. */
export function buildDetectors(config: ShieldConfig): Detector[] {
  const detectors: Detector[] = config.secrets.detectors.map(
    (name) => BUILTIN_DETECTORS[name],
  );

  for (const custom of config.secrets.custom) {
    const flags = custom.flags.includes('g') ? custom.flags : `${custom.flags}g`;
    detectors.push({ name: custom.name, pattern: new RegExp(custom.pattern, flags) });
  }

  return detectors;
}

/**
 * Enmascara un valor conservando su cola.
 *
 * `AKIAIOSFODNN7EXAMPLE` con `keepLast: 4` queda como
 * `[REDACTADO:aws_access_key_id…MPLE]`: suficiente para que un humano
 * identifique qué credencial se ha filtrado, inútil para quien la reciba.
 */
export function maskValue(value: string, detectorName: string, keepLast: number): string {
  if (keepLast <= 0 || value.length <= keepLast) {
    return `[REDACTADO:${detectorName}]`;
  }
  return `[REDACTADO:${detectorName}…${value.slice(-keepLast)}]`;
}

/** Busca todos los secretos presentes en un texto. */
export function findSecrets(text: string, detectors: readonly Detector[]): SecretFinding[] {
  const findings: SecretFinding[] = [];

  for (const detector of detectors) {
    // `lastIndex` es estado mutable de la expresión regular: reiniciarlo evita
    // que una búsqueda anterior deje fuera coincidencias de ésta.
    detector.pattern.lastIndex = 0;

    let match: RegExpExecArray | null;
    while ((match = detector.pattern.exec(text)) !== null) {
      // Una coincidencia vacía no avanzaría `lastIndex` y colgaría el bucle.
      if (match[0].length === 0) {
        detector.pattern.lastIndex += 1;
        continue;
      }

      const group = detector.captureGroup;
      const value = group === undefined ? match[0] : match[group];
      if (value === undefined || value.length === 0) continue;

      if (detector.validate !== undefined && !detector.validate(value)) continue;

      const start =
        group === undefined ? match.index : match.index + match[0].lastIndexOf(value);

      findings.push({ detector: detector.name, start, end: start + value.length, value });
    }
  }

  return findings.sort((a, b) => a.start - b.start);
}

/** Resultado de sanear un texto. */
export interface RedactionResult {
  readonly text: string;
  readonly findings: readonly SecretFinding[];
}

/**
 * Sustituye por máscaras todos los secretos de un texto.
 *
 * Los hallazgos se aplican de atrás hacia delante para que los índices de los
 * anteriores sigan siendo válidos tras cada sustitución. Los solapamientos se
 * descartan quedándose con el primero.
 */
export function redactText(
  text: string,
  detectors: readonly Detector[],
  keepLast: number,
): RedactionResult {
  const findings = findSecrets(text, detectors);
  if (findings.length === 0) return { text, findings: [] };

  const applied: SecretFinding[] = [];
  let lastEnd = -1;
  for (const finding of findings) {
    if (finding.start >= lastEnd) {
      applied.push(finding);
      lastEnd = finding.end;
    }
  }

  let result = text;
  for (let i = applied.length - 1; i >= 0; i -= 1) {
    const finding = applied[i];
    if (finding === undefined) continue;
    result =
      result.slice(0, finding.start) +
      maskValue(finding.value, finding.detector, keepLast) +
      result.slice(finding.end);
  }

  return { text: result, findings: applied };
}

/**
 * Sanea recursivamente cualquier estructura de datos.
 *
 * Los argumentos de una herramienta son JSON arbitrario: el secreto puede estar
 * en la raíz, dentro de un array o a cinco niveles de profundidad.
 */
export function redactValue(
  value: unknown,
  detectors: readonly Detector[],
  keepLast: number,
  findings: SecretFinding[] = [],
  depth = 0,
): { value: unknown; findings: SecretFinding[] } {
  if (depth > 12) return { value, findings };

  if (typeof value === 'string') {
    const result = redactText(value, detectors, keepLast);
    findings.push(...result.findings);
    return { value: result.text, findings };
  }

  if (Array.isArray(value)) {
    const mapped = value.map(
      (item) => redactValue(item, detectors, keepLast, findings, depth + 1).value,
    );
    return { value: mapped, findings };
  }

  if (value !== null && typeof value === 'object') {
    const mapped: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      mapped[key] = redactValue(item, detectors, keepLast, findings, depth + 1).value;
    }
    return { value: mapped, findings };
  }

  return { value, findings };
}
