import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { assertQuota, gcra } from "../src/gcra.ts";

const quota = { limit: 5, windowMs: 10_000 };

describe("gcra", () => {
  it("allows a burst of `limit` requests, then refuses", () => {
    let tat: number | null = null;
    const seen: number[] = [];
    for (let i = 0; i < 5; i++) {
      const result = gcra({ ...quota, tat, now: 0, cost: 1 });
      assert.equal(result.allowed, true);
      seen.push(result.remaining);
      tat = result.tat;
    }
    assert.deepEqual(seen, [4, 3, 2, 1, 0]);
    const refused = gcra({ ...quota, tat, now: 0, cost: 1 });
    assert.deepEqual(refused, {
      allowed: false,
      remaining: 0,
      retryAfterMs: 2_000,
      resetAfterMs: 10_000,
      tat: null,
    });
  });

  it("gives back one request every windowMs / limit", () => {
    const full = gcra({ ...quota, tat: null, now: 0, cost: 5 });
    assert.equal(gcra({ ...quota, tat: full.tat, now: 1_999, cost: 1 }).allowed, false);
    const later = gcra({ ...quota, tat: full.tat, now: 2_000, cost: 1 });
    assert.equal(later.allowed, true);
    assert.equal(later.remaining, 0);
    assert.equal(gcra({ ...quota, tat: full.tat, now: 6_000, cost: 1, peek: true }).remaining, 3);
  });

  it("forgets everything after a full window", () => {
    const full = gcra({ ...quota, tat: null, now: 0, cost: 5 });
    const fresh = gcra({ ...quota, tat: full.tat, now: 10_000, cost: 1 });
    assert.deepEqual([fresh.allowed, fresh.remaining, fresh.resetAfterMs], [true, 4, 2_000]);
  });

  it("peeks without spending", () => {
    const peeked = gcra({ ...quota, tat: null, now: 0, cost: 1, peek: true });
    assert.deepEqual(peeked, {
      allowed: true,
      remaining: 5,
      retryAfterMs: 0,
      resetAfterMs: 0,
      tat: null,
    });
  });

  it("counts a cost above one and refuses a cost above the limit for a whole window", () => {
    const three = gcra({ ...quota, tat: null, now: 0, cost: 3 });
    assert.equal(three.remaining, 2);
    const tooMuch = gcra({ ...quota, tat: three.tat, now: 0, cost: 3 });
    assert.deepEqual([tooMuch.allowed, tooMuch.retryAfterMs], [false, 2_000]);
    const never = gcra({ ...quota, tat: null, now: 0, cost: 6 });
    assert.deepEqual([never.allowed, never.retryAfterMs, never.tat], [false, 10_000, null]);
  });

  it("forces a charge past the limit, which delays the next request", () => {
    const forced = gcra({ ...quota, tat: null, now: 0, cost: 8, force: true });
    assert.deepEqual([forced.allowed, forced.remaining, forced.tat], [false, 0, 16_000]);
    const next = gcra({ ...quota, tat: forced.tat, now: 0, cost: 1 });
    assert.deepEqual([next.allowed, next.retryAfterMs], [false, 8_000]);
  });

  it("validates a quota", () => {
    assert.throws(() => assertQuota({ limit: 0, windowMs: 1_000 }), RangeError);
    assert.throws(() => assertQuota({ limit: 1.5, windowMs: 1_000 }), RangeError);
    assert.throws(() => assertQuota({ limit: 1, windowMs: 0 }), RangeError);
  });
});
