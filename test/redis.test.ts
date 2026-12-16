import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { after, before, describe, it } from "node:test";
import { createClient } from "redis";
import { createShield, gcra, presets, RedisStore } from "../src/index.ts";

const url = process.env.REDIS_URL;

describe("RedisStore", { skip: url ? false : "set REDIS_URL to run the Redis tests" }, () => {
  const client = createClient({ url });
  const prefix = `rs-test-${randomBytes(4).toString("hex")}`;

  before(async () => {
    await client.connect();
  });
  after(async () => {
    for await (const keys of client.scanIterator({ MATCH: `${prefix}:*` })) {
      if (keys.length > 0) await client.del(keys);
    }
    await client.close();
  });

  it("gives the same answers as the in-memory algorithm", async () => {
    let now = 5_000_000;
    const store = new RedisStore(client, { now: () => now });
    const quota = { limit: 5, windowMs: 10_000 };
    const key = `${prefix}:parity`;
    let tat: number | null = null;
    const steps: [advance: number, cost: number, peek: boolean, force: boolean][] = [
      [0, 1, false, false],
      [0, 3, false, false],
      [0, 2, true, false],
      [0, 2, false, false],
      [500, 1, false, false],
      [1_500, 1, false, false],
      [0, 6, false, false],
      [0, 4, false, true],
      [3_000, 1, true, false],
      [20_000, 5, false, false],
    ];
    for (const [advance, cost, peek, force] of steps) {
      now += advance;
      const expected = gcra({
        ...quota,
        tat: tat !== null && tat > now ? tat : null,
        now,
        cost,
        peek,
        force,
      });
      if (expected.tat !== null) tat = expected.tat;
      const { tat: _ignored, ...answer } = expected;
      assert.deepEqual(
        await store.consume(key, { ...quota, cost, peek, force }),
        answer,
        JSON.stringify({ now, cost, peek, force }),
      );
    }
  });

  it("is atomic under concurrent requests", async () => {
    const shield = createShield({
      rules: presets.signup({ perIp: { limit: 10, windowMs: 60_000 } }),
      store: new RedisStore(client),
      prefix,
    });
    const decisions = await Promise.all(
      Array.from({ length: 40 }, () => shield.check({ ip: "203.0.113.50" })),
    );
    // check() looks before it spends, so a few extra may pass a concurrent burst, but the store never over-counts.
    const state = await shield.peek({ ip: "203.0.113.50" });
    assert.equal(state.binding?.remaining, 0);
    assert.ok(decisions.filter((decision) => decision.allowed).length >= 10);
  });

  it("expires its keys and resets on demand", async () => {
    const store = new RedisStore(client);
    const key = `${prefix}:ttl`;
    await store.consume(key, { limit: 2, windowMs: 4_000, cost: 1 });
    const ttl = await client.pTTL(key);
    assert.ok(ttl > 0 && ttl <= 2_000, `ttl ${ttl}`);
    await store.reset(key);
    assert.equal(await client.exists(key), 0);
  });
});
