import { describe, expect, it } from 'vitest';
import { configSchema } from '../src/config/schema.js';
import {
  buildDetectors,
  findSecrets,
  maskValue,
  passesLuhn,
  redactText,
  redactValue,
} from '../src/rules/secrets.js';

/** Detectores con la configuración por defecto (sin PII). */
const detectors = buildDetectors(configSchema.parse({}));

/** Detectores con PII activada, para los casos de email y tarjeta. */
const detectorsConPii = buildDetectors(
  configSchema.parse({ secrets: { detectors: ['email', 'credit_card', 'aws'] } }),
);

describe('detección de credenciales', () => {
  it('detecta una clave de acceso de AWS', () => {
    const findings = findSecrets('AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE', detectors);

    expect(findings.some((f) => f.detector === 'aws_access_key_id')).toBe(true);
  });

  it('detecta claves temporales de STS (ASIA)', () => {
    const findings = findSecrets('ASIAY34FZKBOKMUTVV7A', detectors);

    expect(findings[0]?.detector).toBe('aws_access_key_id');
  });

  it('detecta claves de OpenAI y de Anthropic sin confundirlas', () => {
    const texto = 'sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345 y sk-proj-abcdefghijklmnopqrstuvwxyz';
    const nombres = findSecrets(texto, detectors).map((f) => f.detector);

    expect(nombres).toContain('anthropic_api_key');
    expect(nombres).toContain('openai_api_key');
  });

  it('detecta tokens de GitHub, Google, Slack y Stripe', () => {
    const casos: ReadonlyArray<readonly [string, string]> = [
      [`ghp_${'a'.repeat(36)}`, 'github_token'],
      [`AIza${'B'.repeat(35)}`, 'google_api_key'],
      ['xoxb-123456789012-abcdefghijkl', 'slack_token'],
      [`sk_live_${'c'.repeat(24)}`, 'stripe_secret_key'],
    ];

    for (const [valor, detector] of casos) {
      expect(findSecrets(valor, detectors).map((f) => f.detector)).toContain(detector);
    }
  });

  it('detecta un JWT completo', () => {
    const jwt =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk';

    expect(findSecrets(jwt, detectors).map((f) => f.detector)).toContain('jwt');
  });

  it('detecta un bloque de clave privada completo', () => {
    const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----';

    expect(findSecrets(pem, detectors).map((f) => f.detector)).toContain('private_key');
  });

  it('detecta asignaciones genéricas capturando sólo el valor', () => {
    const findings = findSecrets('DATABASE_PASSWORD = "sup3rS3cr3t0Largo"', detectors);
    const generic = findings.find((f) => f.detector === 'generic_secret_assignment');

    expect(generic?.value).toBe('sup3rS3cr3t0Largo');
  });

  it('no marca texto corriente', () => {
    const texto = 'Este informe resume las ventas del trimestre y no contiene nada sensible.';

    expect(findSecrets(texto, detectors)).toHaveLength(0);
  });

  it('no confunde un identificador con una clave de AWS', () => {
    // Empieza por AKIA pero no tiene la longitud exigida.
    expect(findSecrets('AKIA123', detectors)).toHaveLength(0);
  });
});

describe('validación de tarjetas con Luhn', () => {
  it('acepta números válidos', () => {
    expect(passesLuhn('4532015112830366')).toBe(true);
    expect(passesLuhn('4532 0151 1283 0366')).toBe(true);
  });

  it('rechaza números que no pasan el dígito de control', () => {
    expect(passesLuhn('4532015112830367')).toBe(false);
  });

  it('evita marcar como tarjeta un identificador de 16 cifras', () => {
    const findings = findSecrets('Pedido 1234567890123456 confirmado', detectorsConPii);

    expect(findings.filter((f) => f.detector === 'credit_card')).toHaveLength(0);
  });

  it('marca una tarjeta real cuando el detector está activo', () => {
    const findings = findSecrets('Tarjeta 4532015112830366', detectorsConPii);

    expect(findings.map((f) => f.detector)).toContain('credit_card');
  });
});

describe('enmascarado', () => {
  it('conserva la cola para poder identificar la credencial', () => {
    expect(maskValue('AKIAIOSFODNN7EXAMPLE', 'aws_access_key_id', 4)).toBe(
      '[REDACTADO:aws_access_key_id…MPLE]',
    );
  });

  it('oculta el valor entero con keepLast 0', () => {
    expect(maskValue('AKIAIOSFODNN7EXAMPLE', 'aws_access_key_id', 0)).toBe(
      '[REDACTADO:aws_access_key_id]',
    );
  });

  it('sustituye el secreto dentro del texto sin tocar el resto', () => {
    const { text, findings } = redactText(
      'La clave es AKIAIOSFODNN7EXAMPLE y el resto es público.',
      detectors,
      4,
    );

    expect(text).toContain('[REDACTADO:aws_access_key_id…MPLE]');
    expect(text).toContain('y el resto es público.');
    expect(text).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(findings).toHaveLength(1);
  });

  it('enmascara varios secretos en el mismo texto', () => {
    const texto = `Claves: AKIAIOSFODNN7EXAMPLE y ghp_${'a'.repeat(36)}`;
    const { text } = redactText(texto, detectors, 4);

    expect(text).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(text).not.toContain(`ghp_${'a'.repeat(36)}`);
  });

  it('recorre estructuras anidadas y listas', () => {
    const entrada = {
      nivel1: {
        credenciales: [{ aws: 'AKIAIOSFODNN7EXAMPLE' }],
        inocuo: 'texto normal',
      },
    };

    const { value, findings } = redactValue(entrada, detectors, 4);

    expect(JSON.stringify(value)).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(JSON.stringify(value)).toContain('texto normal');
    expect(findings).toHaveLength(1);
  });

  it('deja intacto lo que no contiene secretos', () => {
    const entrada = { ruta: '/tmp/informe.txt', lineas: 42, activo: true };
    const { value, findings } = redactValue(entrada, detectors, 4);

    expect(value).toEqual(entrada);
    expect(findings).toHaveLength(0);
  });
});
