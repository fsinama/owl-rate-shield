import { type GcraResult, gcra, type Quota } from "./gcra.ts";

export interface ConsumeOptions extends Quota {
  cost: number;
  peek?: boolean;
  force?: boolean;
}

export type ConsumeResult = Omit<GcraResult, "tat">;

/** Where the counters live. `consume` must be atomic for one key. */
export interface Store {
  consume(key: string, options: ConsumeOptions): Promise<ConsumeResult>;
  reset(key: string): Promise<void>;
}

export interface MemoryStoreOptions {
  /** Keys kept at most. The oldest are dropped first. Default 100000. */
  maxKeys?: number;
  /** Clock in milliseconds. Default Date.now. */
  now?: () => number;
}

/**
 * In-process store for a single instance. Counters are lost on restart and
 * are not shared between processes: use RedisStore behind a load balancer.
 */
export class MemoryStore implements Store {
  readonly #entries = new Map<string, number>();
  readonly #maxKeys: number;
  readonly #now: () => number;

  constructor(options: MemoryStoreOptions = {}) {
    this.#maxKeys = options.maxKeys ?? 100_000;
    this.#now = options.now ?? Date.now;
  }

  get size(): number {
    return this.#entries.size;
  }

  consume(key: string, options: ConsumeOptions): Promise<ConsumeResult> {
    const now = this.#now();
    const stored = this.#entries.get(key);
    const { tat, ...result } = gcra({
      ...options,
      tat: stored === undefined || stored <= now ? null : stored,
      now,
    });
    if (tat !== null) {
      // Re-insert so the map stays ordered from the least to the most recently used key.
      this.#entries.delete(key);
      this.#entries.set(key, tat);
      this.#evict(now);
    }
    return Promise.resolve(result);
  }

  reset(key: string): Promise<void> {
    this.#entries.delete(key);
    return Promise.resolve();
  }

  #evict(now: number): void {
    if (this.#entries.size <= this.#maxKeys) return;
    for (const [key, tat] of this.#entries) {
      if (tat <= now) this.#entries.delete(key);
    }
    for (const key of this.#entries.keys()) {
      if (this.#entries.size <= this.#maxKeys) break;
      this.#entries.delete(key);
    }
  }
}

/** The two commands RedisStore needs. node-redis clients match this shape. */
export interface RedisLike {
  eval(script: string, options: { keys: string[]; arguments: string[] }): Promise<unknown>;
  del(key: string): Promise<unknown>;
}

// KEYS[1] counter key. ARGV: limit, windowMs, cost, peek (0|1), force (0|1), now (ms, -1 for the Redis clock).
// Returns {allowed, remaining, retryAfterMs, resetAfterMs}. Mirrors gcra() in gcra.ts.
export const GCRA_SCRIPT = `
local limit = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local peek = ARGV[4] == '1'
local force = ARGV[5] == '1'
local now = tonumber(ARGV[6])
if now < 0 then
  local t = redis.call('TIME')
  now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end
local interval = window / limit
local stored = tonumber(redis.call('GET', KEYS[1]))
local base = now
if stored and stored > now then base = stored end
local nxt = base + cost * interval
local allowed = (nxt - window) <= now
if not allowed and not force then
  local retry = math.ceil(nxt - window - now)
  if cost > limit then retry = window end
  return {0, math.max(0, math.floor((window - (base - now)) / interval)), retry, math.ceil(base - now)}
end
local spent = nxt
if peek then spent = base end
if not peek then
  redis.call('SET', KEYS[1], string.format('%.3f', nxt), 'PX', math.max(1, math.ceil(nxt - now)))
end
local retry = 0
if not allowed then retry = math.ceil(nxt - window - now) end
local ok = 0
if allowed then ok = 1 end
return {ok, math.max(0, math.floor((window - (spent - now)) / interval)), retry, math.ceil(spent - now)}
`;

export interface RedisStoreOptions {
  /** Fixed clock for tests. By default the Redis server clock is used, so instances cannot disagree. */
  now?: () => number;
}

/** Shared store: one Lua script per call, atomic on the Redis side. */
export class RedisStore implements Store {
  readonly #client: RedisLike;
  readonly #now: (() => number) | undefined;

  constructor(client: RedisLike, options: RedisStoreOptions = {}) {
    this.#client = client;
    this.#now = options.now;
  }

  async consume(key: string, options: ConsumeOptions): Promise<ConsumeResult> {
    const reply = await this.#client.eval(GCRA_SCRIPT, {
      keys: [key],
      arguments: [
        String(options.limit),
        String(options.windowMs),
        String(options.cost),
        options.peek ? "1" : "0",
        options.force ? "1" : "0",
        String(this.#now ? this.#now() : -1),
      ],
    });
    if (!Array.isArray(reply) || reply.length !== 4) {
      throw new Error("unexpected reply from the rate limit script");
    }
    const [allowed, remaining, retryAfterMs, resetAfterMs] = reply.map(Number) as [
      number,
      number,
      number,
      number,
    ];
    return { allowed: allowed === 1, remaining, retryAfterMs, resetAfterMs };
  }

  async reset(key: string): Promise<void> {
    await this.#client.del(key);
  }
}
