import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { by, createShield, MemoryStore, presets, type Store } from "../src/index.ts";

function clock(start = 1_000_000) {
  let now = start;
  return {
    now: () => now,
    advance: (ms: number) => {
      now += ms;
    },
  };
}

const MINUTE = 60_000;

describe("login preset", () => {
  it("stops one address guessing one account after 5 attempts", async () => {
    const time = clock();
    const shield = createShield({
      rules: presets.login(),
      store: new MemoryStore({ now: time.now }),
    });
    const attempt = { ip: "203.0.113.7", identity: "ada@example.com" };
    for (let i = 0; i < 5; i++) assert.equal((await shield.check(attempt)).allowed, true);

    const refused = await shield.check(attempt);
    assert.equal(refused.allowed, false);
    assert.equal(refused.binding?.rule, "login:ip+identity");
    assert.equal(refused.binding?.retryAfterMs, 3 * MINUTE);

    time.advance(3 * MINUTE);
    assert.equal((await shield.check(attempt)).allowed, true);
  });

  it("treats the identity without case, spaces or Unicode variants", async () => {
    const shield = createShield({ rules: presets.login() });
    for (let i = 0; i < 5; i++)
      await shield.check({ ip: "203.0.113.7", identity: "ada@example.com" });
    assert.equal(
      (await shield.check({ ip: "203.0.113.7", identity: "  ADA@Example.com " })).allowed,
      false,
    );
    assert.equal(
      (await shield.check({ ip: "203.0.113.7", identity: "ａｄａ@example.com" })).allowed,
      false,
    );
  });

  it("stops one address walking through many accounts", async () => {
    const shield = createShield({ rules: presets.login() });
    for (let i = 0; i < 20; i++) {
      assert.equal(
        (await shield.check({ ip: "203.0.113.7", identity: `user${i}@example.com` })).allowed,
        true,
      );
    }
    const refused = await shield.check({ ip: "203.0.113.7", identity: "user20@example.com" });
    assert.equal(refused.binding?.rule, "login:ip");
    assert.equal(
      (await shield.check({ ip: "203.0.113.8", identity: "user20@example.com" })).allowed,
      true,
    );
  });

  it("stops many addresses guessing one account", async () => {
    const shield = createShield({ rules: presets.login() });
    for (let i = 0; i < 50; i++) {
      assert.equal(
        (await shield.check({ ip: `198.51.100.${i}`, identity: "ada@example.com" })).allowed,
        true,
      );
    }
    const refused = await shield.check({ ip: "198.51.100.200", identity: "ada@example.com" });
    assert.equal(refused.binding?.rule, "login:identity");
  });

  it("does not spend the other rules when one refuses", async () => {
    const shield = createShield({ rules: presets.login() });
    const attempt = { ip: "203.0.113.7", identity: "ada@example.com" };
    for (let i = 0; i < 5; i++) await shield.check(attempt);
    for (let i = 0; i < 30; i++) await shield.check(attempt);
    const state = await shield.peek({ ip: "203.0.113.7", identity: "someone-else@example.com" });
    assert.equal(state.results.find((result) => result.rule === "login:ip")?.remaining, 15);
  });

  it("clears the attempts of a user who finally signs in", async () => {
    const shield = createShield({ rules: presets.login() });
    const attempt = { ip: "203.0.113.7", identity: "ada@example.com" };
    for (let i = 0; i < 5; i++) await shield.check(attempt);
    await shield.reset(attempt, ["login:ip+identity"]);
    const state = await shield.peek(attempt);
    assert.equal(state.results.find((result) => result.rule === "login:ip+identity")?.remaining, 5);
    assert.equal(state.results.find((result) => result.rule === "login:ip")?.remaining, 15);
  });

  it("counts an IPv6 client by its /64 prefix", async () => {
    const shield = createShield({ rules: presets.signup() });
    for (let i = 0; i < 5; i++) await shield.check({ ip: `2001:db8:1:2::${i + 1}` });
    assert.equal((await shield.check({ ip: "2001:db8:1:2:aaaa:bbbb:cccc:dddd" })).allowed, false);
    assert.equal((await shield.check({ ip: "2001:db8:1:3::1" })).allowed, true);
  });
});

describe("other presets", () => {
  it("limits password reset emails per account", async () => {
    const shield = createShield({ rules: presets.passwordReset() });
    for (let i = 0; i < 3; i++) {
      assert.equal(
        (await shield.check({ ip: `198.51.100.${i}`, identity: "ada@example.com" })).allowed,
        true,
      );
    }
    assert.equal(
      (await shield.check({ ip: "198.51.100.9", identity: "ada@example.com" })).binding?.rule,
      "password-reset:identity",
    );
  });

  it("limits one-time code guesses", async () => {
    const shield = createShield({ rules: presets.oneTimeCode() });
    for (let i = 0; i < 5; i++) await shield.check({ ip: "203.0.113.7", identity: "user-42" });
    assert.equal((await shield.check({ ip: "203.0.113.99", identity: "user-42" })).allowed, false);
  });

  it("lets a webhook source burst, then caps it", async () => {
    const shield = createShield({
      rules: presets.webhook({ perSource: { limit: 3, windowMs: 1_000 } }),
    });
    const results = [];
    for (let i = 0; i < 4; i++) results.push((await shield.check({ ip: "192.0.2.10" })).allowed);
    assert.deepEqual(results, [true, true, true, false]);
  });

  it("counts AI calls per user, and per address for anonymous callers", async () => {
    const shield = createShield({
      rules: presets.ai({ perMinute: { limit: 2, windowMs: MINUTE } }),
    });
    await shield.check({ ip: "203.0.113.7", user: "u1" });
    await shield.check({ ip: "203.0.113.8", user: "u1" });
    assert.equal((await shield.check({ ip: "203.0.113.9", user: "u1" })).allowed, false);
    assert.equal((await shield.check({ ip: "203.0.113.7", user: "u2" })).allowed, true);
    assert.equal((await shield.check({ ip: "203.0.113.7" })).allowed, true);
  });

  it("charges model tokens after the call and blocks the next one", async () => {
    const time = clock();
    const shield = createShield({
      rules: presets.ai({ tokens: { limit: 10_000, windowMs: MINUTE } }),
      store: new MemoryStore({ now: time.now }),
    });
    const caller = { ip: "203.0.113.7", user: "u1" };
    assert.equal((await shield.check(caller)).allowed, true);
    await shield.charge(caller, "ai:tokens", 12_500);

    const refused = await shield.check(caller);
    assert.equal(refused.binding?.rule, "ai:tokens");
    assert.equal(refused.binding?.retryAfterMs, 15_012);
    time.advance(15_012);
    assert.equal((await shield.check(caller)).allowed, true);
    await assert.rejects(shield.charge(caller, "ai:nope", 1), /unknown rule/);
  });
});

describe("shield", () => {
  it("skips a rule whose key is missing", async () => {
    const shield = createShield({ rules: presets.login() });
    const decision = await shield.check({ ip: "203.0.113.7" });
    assert.deepEqual(
      decision.results.map((result) => result.rule),
      ["login:ip"],
    );
  });

  it("allows a request no rule applies to", async () => {
    const shield = createShield({
      rules: [{ name: "user", limit: 1, windowMs: 1_000, key: by.user }],
    });
    assert.deepEqual(await shield.check({ ip: "203.0.113.7" }), {
      allowed: true,
      binding: null,
      results: [],
    });
  });

  it("hashes what it stores", async () => {
    const keys: string[] = [];
    const store: Store = {
      consume: (key) => {
        keys.push(key);
        return Promise.resolve({ allowed: true, remaining: 1, retryAfterMs: 0, resetAfterMs: 0 });
      },
      reset: () => Promise.resolve(),
    };
    await createShield({ rules: presets.passwordReset(), store, prefix: "app" }).check({
      ip: "203.0.113.7",
      identity: "ada@example.com",
    });
    assert.ok(keys.length > 0);
    for (const key of keys) {
      assert.match(key, /^app:password-reset:(identity|ip):[0-9a-f]{32}$/);
      assert.doesNotMatch(key, /ada|203\.0/);
    }
  });

  it("fails closed by default when the store is down, and open on request", async () => {
    const down: Store = {
      consume: () => Promise.reject(new Error("ECONNREFUSED")),
      reset: () => Promise.resolve(),
    };
    const closed = await createShield({ rules: presets.login(), store: down }).check({
      ip: "203.0.113.7",
    });
    assert.equal(closed.allowed, false);
    assert.match(String(closed.storeError), /ECONNREFUSED/);
    const open = await createShield({
      rules: presets.webhook(),
      store: down,
      onStoreError: "allow",
    }).check({
      ip: "203.0.113.7",
    });
    assert.equal(open.allowed, true);
  });

  it("rejects duplicate rule names and invalid quotas", () => {
    assert.throws(
      () => createShield({ rules: [...presets.login(), ...presets.login()] }),
      /duplicate rule name/,
    );
    assert.throws(
      () => createShield({ rules: [{ name: "x", limit: 0, windowMs: 1, key: by.ip }] }),
      RangeError,
    );
  });

  it("keeps the memory store within its size", async () => {
    const time = clock();
    const store = new MemoryStore({ maxKeys: 100, now: time.now });
    const shield = createShield({ rules: presets.signup(), store });
    for (let i = 0; i < 250; i++)
      await shield.check({ ip: `10.0.${Math.floor(i / 250)}.${i % 250}` });
    assert.equal(store.size, 100);
    time.advance(60 * MINUTE);
    await shield.check({ ip: "10.9.9.9" });
    assert.equal(store.size, 1);
  });
});
