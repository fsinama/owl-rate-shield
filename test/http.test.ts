import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";
import { clientIp, createShield, fetchGuard, ipKey, nodeGuard, presets } from "../src/index.ts";

describe("clientIp and ipKey", () => {
  it("ignores X-Forwarded-For unless proxies are trusted", () => {
    assert.equal(clientIp("10.0.0.1", "203.0.113.7", 0), "10.0.0.1");
    assert.equal(clientIp("10.0.0.1", "203.0.113.7", 1), "203.0.113.7");
  });

  it("takes the entry added by the outermost trusted proxy, not what the client sent", () => {
    assert.equal(clientIp("10.0.0.1", "1.2.3.4, 203.0.113.7", 1), "203.0.113.7");
    assert.equal(clientIp("10.0.0.1", "1.2.3.4, 203.0.113.7, 10.0.0.2", 2), "203.0.113.7");
  });

  it("falls back to the socket address on a short or invalid header", () => {
    assert.equal(clientIp("10.0.0.1", "203.0.113.7", 3), "10.0.0.1");
    assert.equal(clientIp("10.0.0.1", "not-an-ip", 1), "10.0.0.1");
    assert.equal(clientIp("10.0.0.1", "[2001:db8::1]:443", 1), "2001:db8::1");
  });

  it("normalises addresses", () => {
    assert.equal(ipKey("::ffff:203.0.113.7"), "203.0.113.7");
    assert.equal(ipKey("2001:DB8:0:12:aaaa::1"), "2001:db8:0:12::/64");
    assert.equal(ipKey("::1"), "0:0:0:0::/64");
    assert.equal(ipKey("203.0.113.7"), "203.0.113.7");
  });
});

describe("nodeGuard", () => {
  let server: Server;
  let url: string;

  before(async () => {
    const shield = createShield({
      rules: presets.signup({ perIp: { limit: 2, windowMs: 60_000 } }),
    });
    const guard = nodeGuard(shield, { trustedProxies: 1 });
    server = createServer((request, response) => {
      guard(request, response, (error) => {
        response.statusCode = error ? 500 : 201;
        response.end(error ? "error" : "created");
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/signup`;
  });
  after(() => new Promise((resolve) => server.close(resolve)));

  it("lets requests through with their quota, then answers 429", async () => {
    const send = (ip: string) => fetch(url, { method: "POST", headers: { "X-Forwarded-For": ip } });
    const first = await send("203.0.113.7");
    assert.equal(first.status, 201);
    assert.equal(first.headers.get("ratelimit-limit"), "2");
    assert.equal(first.headers.get("ratelimit-remaining"), "1");
    assert.equal(first.headers.get("ratelimit-policy"), '2;w=60;name="signup:ip"');
    assert.equal((await send("203.0.113.7")).status, 201);

    const refused = await send("203.0.113.7");
    assert.equal(refused.status, 429);
    assert.equal(refused.headers.get("retry-after"), "30");
    assert.equal(refused.headers.get("cache-control"), "no-store");
    assert.deepEqual(await refused.json(), { error: "rate_limited", retry_after: 30 });

    assert.equal((await send("203.0.113.8")).status, 201);
  });
});

describe("fetchGuard", () => {
  it("returns a 429 response or the headers to copy", async () => {
    const shield = createShield({
      rules: presets.login({ perIpAndIdentity: { limit: 1, windowMs: 60_000 } }),
    });
    const guard = fetchGuard(shield, {
      ip: (request) => request.headers.get("cf-connecting-ip") ?? "",
      identity: async (request) => ((await request.clone().json()) as { email?: string }).email,
    });
    const request = () =>
      new Request("https://app.example/login", {
        method: "POST",
        headers: { "cf-connecting-ip": "203.0.113.7" },
        body: JSON.stringify({ email: "ada@example.com" }),
      });

    const allowed = await guard(request());
    assert.equal(allowed.response, null);
    assert.equal(allowed.headers["RateLimit-Remaining"], "0");

    const refused = await guard(request());
    assert.equal(refused.response?.status, 429);
    assert.equal(refused.response?.headers.get("retry-after"), "60");
    assert.equal(refused.decision.binding?.rule, "login:ip+identity");
  });
});
