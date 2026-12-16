/**
 * Generic cell rate algorithm. One number per key, the theoretical arrival
 * time (TAT), is enough to allow a burst of `limit` requests and then one
 * request every `windowMs / limit`.
 */

export interface Quota {
  /** Requests allowed in a burst. */
  limit: number;
  /** Time over which the full `limit` is given back, in milliseconds. */
  windowMs: number;
}

export interface GcraResult {
  allowed: boolean;
  /** Requests that would still pass right now. */
  remaining: number;
  /** Milliseconds until one request of the same cost passes. 0 when allowed. */
  retryAfterMs: number;
  /** Milliseconds until the quota is whole again. */
  resetAfterMs: number;
  /** New TAT to store, or null when nothing must be written. */
  tat: number | null;
}

export interface GcraInput extends Quota {
  /** Stored TAT, or null when the key is unknown. */
  tat: number | null;
  now: number;
  cost: number;
  /** Compute the answer without spending. */
  peek?: boolean;
  /** Spend even when the quota is exhausted (to charge a cost known after the fact). */
  force?: boolean;
}

export function assertQuota(quota: Quota): void {
  if (!Number.isInteger(quota.limit) || quota.limit < 1) {
    throw new RangeError(`limit must be a positive integer, got ${quota.limit}`);
  }
  if (!Number.isFinite(quota.windowMs) || quota.windowMs <= 0) {
    throw new RangeError(`windowMs must be a positive number, got ${quota.windowMs}`);
  }
}

export function gcra(input: GcraInput): GcraResult {
  const { limit, windowMs, now, cost } = input;
  const interval = windowMs / limit;
  const base = Math.max(input.tat ?? now, now);
  const next = base + cost * interval;
  const allowed = next - windowMs <= now;

  if (!allowed && !input.force) {
    // A cost above the limit can never pass: report a full window.
    const retryAfterMs = cost > limit ? windowMs : Math.ceil(next - windowMs - now);
    return {
      allowed: false,
      remaining: Math.max(0, Math.floor((windowMs - (base - now)) / interval)),
      retryAfterMs,
      resetAfterMs: Math.ceil(base - now),
      tat: null,
    };
  }
  const spent = input.peek ? base : next;
  return {
    allowed,
    remaining: Math.max(0, Math.floor((windowMs - (spent - now)) / interval)),
    retryAfterMs: allowed ? 0 : Math.ceil(next - windowMs - now),
    resetAfterMs: Math.ceil(spent - now),
    tat: input.peek ? null : next,
  };
}
