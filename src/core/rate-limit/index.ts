/**
 * Limitación de peticiones (throttling).
 *
 * Algoritmo: ventana fija con contador. Es el que mejor encaja con almacenes
 * clave-valor con TTL (Cloudflare KV, Upstash Redis) y el más barato de operar.
 *
 * Aviso sobre la exactitud: Cloudflare KV es eventualmente consistente y no
 * ofrece incrementos atómicos, así que bajo mucha concurrencia el contador se
 * queda corto. Para cuotas de facturación estricta usa un Durable Object o
 * Redis (`createRedisRateLimitStore`), que sí son atómicos. KV vale de sobra
 * para protegerse de abusos.
 */

import { rateLimited } from '../../utils/errors.js';
import { type Clock, systemClock } from '../../utils/time.js';

/** Cuota: cuántas peticiones se permiten por ventana de tiempo. */
export interface Quota {
  /** Peticiones permitidas dentro de la ventana. */
  readonly limit: number;
  /** Duración de la ventana en milisegundos. */
  readonly windowMs: number;
}

/** Resultado de consultar el limitador. */
export interface RateLimitResult {
  /** `true` si la petición puede seguir adelante. */
  readonly allowed: boolean;
  /** Límite aplicado. */
  readonly limit: number;
  /** Peticiones que quedan en la ventana actual. */
  readonly remaining: number;
  /** Momento (ms Unix) en que se reinicia la ventana. */
  readonly resetAt: number;
  /** Segundos que conviene esperar antes de reintentar. */
  readonly retryAfterSeconds: number;
}

/** Almacén del contador. La implementación decide la atomicidad. */
export interface RateLimitStore {
  /**
   * Incrementa el contador de `key` y devuelve el valor resultante.
   *
   * La entrada debe expirar sola pasado `ttlMs`: el limitador nunca borra.
   */
  increment(key: string, ttlMs: number): Promise<number>;
}

export interface RateLimiterOptions {
  readonly store: RateLimitStore;
  /** Cuota por defecto cuando el plan no tiene una específica. */
  readonly defaultQuota: Quota;
  /** Cuotas por plan: `{ gratis: {...}, pro: {...} }`. */
  readonly quotasByPlan?: Readonly<Record<string, Quota>>;
  /** Prefijo de las claves, para no colisionar con otros datos del almacén. */
  readonly prefix?: string;
  /** Fuente de tiempo. Inyectable en tests. */
  readonly clock?: Clock;
}

export interface RateLimiter {
  /** Consulta y consume una unidad de cuota. No lanza. */
  check(identifier: string, plan?: string): Promise<RateLimitResult>;
  /** Igual que `check`, pero lanza `rate_limited` si se ha superado la cuota. */
  enforce(identifier: string, plan?: string): Promise<RateLimitResult>;
}

/** Cabeceras estándar `RateLimit-*` que acompañan a la respuesta. */
export function rateLimitHeaders(result: RateLimitResult): Record<string, string> {
  return {
    'RateLimit-Limit': String(result.limit),
    'RateLimit-Remaining': String(result.remaining),
    'RateLimit-Reset': String(Math.ceil(result.resetAt / 1000)),
  };
}

/** Crea el limitador de peticiones. */
export function createRateLimiter(options: RateLimiterOptions): RateLimiter {
  const clock = options.clock ?? systemClock;
  const prefix = options.prefix ?? 'rl';
  const quotasByPlan = options.quotasByPlan ?? {};

  const resolveQuota = (plan: string | undefined): Quota =>
    (plan === undefined ? undefined : quotasByPlan[plan]) ?? options.defaultQuota;

  const check = async (identifier: string, plan?: string): Promise<RateLimitResult> => {
    const quota = resolveQuota(plan);
    const now = clock.now();

    // La ventana se ancla a múltiplos de `windowMs` desde la época: todos los
    // nodos del edge calculan la misma ventana sin coordinarse entre ellos.
    const windowStart = Math.floor(now / quota.windowMs) * quota.windowMs;
    const resetAt = windowStart + quota.windowMs;
    const key = `${prefix}:${identifier}:${windowStart}`;

    // Se da un margen al TTL para cubrir el desfase de reloj entre nodos.
    const count = await options.store.increment(key, quota.windowMs + 1000);
    const remaining = Math.max(0, quota.limit - count);

    return {
      allowed: count <= quota.limit,
      limit: quota.limit,
      remaining,
      resetAt,
      retryAfterSeconds: Math.max(1, Math.ceil((resetAt - now) / 1000)),
    };
  };

  return {
    check,
    enforce: async (identifier, plan) => {
      const result = await check(identifier, plan);
      if (!result.allowed) {
        throw rateLimited(
          `Has superado el límite de ${result.limit} peticiones. Reintenta en ${result.retryAfterSeconds} s.`,
          result.retryAfterSeconds,
        );
      }
      return result;
    },
  };
}

// --- Implementaciones del almacén -------------------------------------------

/**
 * Almacén en memoria. Válido para tests, desarrollo y procesos únicos (CLI).
 *
 * En el edge cada aislado tiene su propia memoria, así que el límite efectivo
 * se multiplica por el número de aislados: no lo uses en Workers.
 */
export function createMemoryRateLimitStore(clock: Clock = systemClock): RateLimitStore {
  const counters = new Map<string, { count: number; expiresAt: number }>();

  return {
    increment(key: string, ttlMs: number): Promise<number> {
      const now = clock.now();

      // Purga perezosa: sin temporizadores, que en el edge no sobreviven.
      for (const [existingKey, entry] of counters) {
        if (entry.expiresAt <= now) counters.delete(existingKey);
      }

      const current = counters.get(key);
      if (current === undefined || current.expiresAt <= now) {
        counters.set(key, { count: 1, expiresAt: now + ttlMs });
        return Promise.resolve(1);
      }

      current.count += 1;
      return Promise.resolve(current.count);
    },
  };
}

/** Subconjunto de `KVNamespace` que necesitamos. Evita acoplarnos al tipo completo. */
export interface KVLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

/**
 * Almacén sobre Cloudflare KV.
 *
 * Recuerda: KV no es atómico. Dos peticiones simultáneas pueden leer el mismo
 * valor y escribir el mismo incremento, contando una sola. Es aceptable para
 * frenar abusos, no para facturar.
 */
export function createKvRateLimitStore(kv: KVLike): RateLimitStore {
  return {
    async increment(key: string, ttlMs: number): Promise<number> {
      const raw = await kv.get(key);
      const current = raw === null ? 0 : Number.parseInt(raw, 10);
      const next = (Number.isNaN(current) ? 0 : current) + 1;

      // El TTL mínimo de KV es de 60 segundos; por debajo, la API rechaza.
      await kv.put(key, String(next), {
        expirationTtl: Math.max(60, Math.ceil(ttlMs / 1000)),
      });

      return next;
    },
  };
}

/** Cliente Redis mínimo, compatible con la API REST de Upstash. */
export interface RedisLike {
  incr(key: string): Promise<number>;
  expire(key: string, seconds: number): Promise<unknown>;
}

/**
 * Almacén sobre Redis. `INCR` es atómico, así que el conteo es exacto.
 *
 * El TTL sólo se fija en el primer incremento: reajustarlo en cada petición
 * alargaría la ventana indefinidamente para un cliente que no deja de pedir.
 */
export function createRedisRateLimitStore(redis: RedisLike): RateLimitStore {
  return {
    async increment(key: string, ttlMs: number): Promise<number> {
      const count = await redis.incr(key);
      if (count === 1) {
        await redis.expire(key, Math.ceil(ttlMs / 1000));
      }
      return count;
    },
  };
}
