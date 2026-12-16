import { createHash } from "node:crypto";
import { assertQuota } from "./gcra.ts";
import { ipKey } from "./ip.ts";
import { MemoryStore, type Store } from "./store.ts";

/** What a rule can use to decide who is being counted. */
export interface RequestContext {
  /** Client address, already resolved (see clientIp). */
  ip: string;
  /** What the caller claims to be before authentication: a username or an email. */
  identity?: string;
  /** Authenticated user or API key id. */
  user?: string;
}

export interface Rule {
  name: string;
  limit: number;
  windowMs: number;
  /** Returns what to count, or null when the rule does not apply to this request. */
  key(context: RequestContext): string | null | undefined;
}

export interface RuleResult {
  rule: string;
  limit: number;
  windowMs: number;
  allowed: boolean;
  remaining: number;
  retryAfterMs: number;
  resetAfterMs: number;
}

export interface Decision {
  allowed: boolean;
  /** The rule that denied, or the allowed rule with the least room left. Null when no rule applied. */
  binding: RuleResult | null;
  results: RuleResult[];
  /** Set when the store failed and `onStoreError` decided the outcome. */
  storeError?: unknown;
}

export interface ShieldOptions {
  rules: Rule[];
  /** Default: a MemoryStore, for a single process only. */
  store?: Store;
  /** Prefix of every store key. Default "rs". */
  prefix?: string;
  /**
   * Outcome when the store throws. "deny" (default) keeps the endpoint
   * protected during an outage; "allow" keeps it available.
   */
  onStoreError?: "deny" | "allow";
}

export interface Shield {
  /** Counts one request (or `cost` units) against every rule that applies. */
  check(context: RequestContext, cost?: number): Promise<Decision>;
  /** Same answer as check, without spending anything. */
  peek(context: RequestContext, cost?: number): Promise<Decision>;
  /** Spends `cost` on one rule even if it is exhausted, for costs known after the work. */
  charge(context: RequestContext, rule: string, cost: number): Promise<void>;
  /** Clears the counters of this context, for all rules or the named ones. */
  reset(context: RequestContext, rules?: string[]): Promise<void>;
  readonly rules: readonly Rule[];
}

export function createShield(options: ShieldOptions): Shield {
  const rules = [...options.rules];
  const store = options.store ?? new MemoryStore();
  const prefix = options.prefix ?? "rs";
  const onStoreError = options.onStoreError ?? "deny";

  const names = new Set<string>();
  for (const rule of rules) {
    assertQuota(rule);
    if (names.has(rule.name)) throw new Error(`duplicate rule name: ${rule.name}`);
    names.add(rule.name);
  }

  const applicable = (context: RequestContext): { rule: Rule; key: string }[] =>
    rules.flatMap((rule) => {
      const value = rule.key(context);
      return value === null || value === undefined || value === ""
        ? []
        : [{ rule, key: storeKey(prefix, rule.name, value) }];
    });

  const run = async (context: RequestContext, cost: number, spend: boolean): Promise<Decision> => {
    if (!Number.isFinite(cost) || cost <= 0)
      throw new RangeError(`cost must be a positive number, got ${cost}`);
    const targets = applicable(context);
    try {
      const evaluate = (peek: boolean): Promise<RuleResult[]> =>
        Promise.all(
          targets.map(async ({ rule, key }) => ({
            rule: rule.name,
            limit: rule.limit,
            windowMs: rule.windowMs,
            ...(await store.consume(key, {
              limit: rule.limit,
              windowMs: rule.windowMs,
              cost,
              peek,
            })),
          })),
        );
      // Look first, so a request refused by one rule does not use up the others.
      let results = await evaluate(true);
      if (spend && results.every((result) => result.allowed)) results = await evaluate(false);
      return decide(results);
    } catch (error) {
      return { allowed: onStoreError === "allow", binding: null, results: [], storeError: error };
    }
  };

  return {
    rules,
    check: (context, cost = 1) => run(context, cost, true),
    peek: (context, cost = 1) => run(context, cost, false),
    async charge(context, ruleName, cost) {
      const target = applicable(context).find(({ rule }) => rule.name === ruleName);
      if (!names.has(ruleName)) throw new Error(`unknown rule: ${ruleName}`);
      if (!target || cost <= 0) return;
      await store.consume(target.key, {
        limit: target.rule.limit,
        windowMs: target.rule.windowMs,
        cost,
        force: true,
      });
    },
    async reset(context, only) {
      const targets = applicable(context).filter(({ rule }) => !only || only.includes(rule.name));
      await Promise.all(targets.map(({ key }) => store.reset(key)));
    },
  };
}

function decide(results: RuleResult[]): Decision {
  const denied = results.filter((result) => !result.allowed);
  if (denied.length > 0) {
    const binding = denied.reduce((a, b) => (b.retryAfterMs > a.retryAfterMs ? b : a));
    return { allowed: false, binding, results };
  }
  const binding = results.reduce<RuleResult | null>(
    (a, b) => (a === null || b.remaining / b.limit < a.remaining / a.limit ? b : a),
    null,
  );
  return { allowed: true, binding, results };
}

/** Store keys never contain the raw value: an email or an address is hashed first. */
function storeKey(prefix: string, rule: string, value: string): string {
  return `${prefix}:${rule}:${createHash("sha256").update(value).digest("hex").slice(0, 32)}`;
}

/** Helpers to build rule keys. */
export const by = {
  ip: (context: RequestContext): string | null => (context.ip ? ipKey(context.ip) : null),
  identity: (context: RequestContext): string | null => normalise(context.identity),
  user: (context: RequestContext): string | null => normalise(context.user),
  ipAndIdentity: (context: RequestContext): string | null => {
    const identity = normalise(context.identity);
    return identity && context.ip ? `${ipKey(context.ip)}|${identity}` : null;
  },
  userOrIp: (context: RequestContext): string | null => {
    const user = normalise(context.user);
    if (user) return `user:${user}`;
    return context.ip ? `ip:${ipKey(context.ip)}` : null;
  },
};

function normalise(value: string | undefined): string | null {
  const text = value?.normalize("NFKC").trim().toLowerCase();
  return text ? text : null;
}
