<p align="center"><img src="docs/banner.svg" alt="owl-rate-shield" width="100%"></p>

# owl-rate-shield

[![CI](https://github.com/fsinama/owl-rate-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/fsinama/owl-rate-shield/actions/workflows/ci.yml)

Drop-in rate-limiting presets and middlewares for sensitive auth, webhook and AI endpoints, with no runtime dependency.

## Problem

A generic "100 requests per minute per IP" limiter does not protect a login form: an attacker needs only a handful of tries per account, spreads them over many addresses, or walks through many accounts from one. Password reset, one-time codes, webhooks and paid model calls each fail in their own way. owl-rate-shield ships one preset per endpoint, each made of several rules keyed on the right thing (address, account, both, user), so the safe configuration is the default one.

## Quick start

```bash
npm install github:fsinama/owl-rate-shield
```

Express, Connect or plain `node:http`:

```ts
import { clientIp, createShield, nodeGuard, presets } from "owl-rate-shield";

const loginShield = createShield({ rules: presets.login() });

app.post(
  "/login",
  express.json(),
  nodeGuard(loginShield, { trustedProxies: 1, identity: (req) => req.body?.email }),
  async (req, res) => {
    const user = await signIn(req.body.email, req.body.password);
    if (!user) return res.status(401).end();
    // A user who mistyped twice should not stay penalised after signing in.
    const ip = clientIp(req.socket.remoteAddress, req.get("x-forwarded-for"), 1);
    await loginShield.reset({ ip, identity: req.body.email }, ["login:ip+identity"]);
    res.json({ ok: true });
  },
);
```

Fetch API handlers (Hono, Next.js route handlers, Workers, Bun, Deno):

```ts
import { createShield, fetchGuard, presets } from "owl-rate-shield";

const guard = fetchGuard(createShield({ rules: presets.ai() }), {
  ip: (request) => request.headers.get("cf-connecting-ip") ?? "",
  user: (request) => sessionUserId(request),
});

export async function POST(request: Request) {
  const { response, headers } = await guard(request);
  if (response) return response; // 429 with Retry-After
  return Response.json(await callModel(request), { headers });
}
```

## Example

The sixth sign-in attempt on one account from one address, with `presets.login()`:

```text
HTTP/1.1 429 Too Many Requests
RateLimit-Limit: 5
RateLimit-Remaining: 0
RateLimit-Reset: 900
RateLimit-Policy: 5;w=900;name="login:ip+identity"
Retry-After: 180
Content-Type: application/json; charset=utf-8
Cache-Control: no-store

{"error":"rate_limited","retry_after":180}
```

The same decision through the API, without HTTP:

```ts
const decision = await loginShield.check({ ip: "203.0.113.7", identity: "ada@example.com" });
// {
//   allowed: false,
//   binding: { rule: "login:ip+identity", limit: 5, windowMs: 900000, allowed: false,
//              remaining: 0, retryAfterMs: 180000, resetAfterMs: 900000 },
//   results: [ ...one entry per rule that applied ]
// }
```

## Architecture and configuration

### Presets

Each preset returns a list of rules. A request passes when every rule allows it. Every rate can be overridden, for instance `presets.login({ perIp: { limit: 50, windowMs: 15 * 60_000 } })`.

| Preset | Rule | Counted per | Default |
| --- | --- | --- | --- |
| `login()` | `login:ip+identity` | address and account | 5 per 15 min |
| | `login:ip` | address (credential stuffing) | 20 per 15 min |
| | `login:identity` | account (distributed guessing) | 50 per hour |
| `passwordReset()` | `password-reset:identity` | account | 3 per hour |
| | `password-reset:ip` | address | 10 per hour |
| `oneTimeCode()` | `otp:identity` | account | 5 per 10 min |
| | `otp:ip` | address | 30 per 10 min |
| `signup()` | `signup:ip` | address | 5 per hour |
| `webhook()` | `webhook:source` | address | 600 per minute |
| `ai()` | `ai:minute` | user, or address when anonymous | 20 per minute |
| | `ai:day` | user, or address when anonymous | 500 per day |
| | `ai:tokens` | user, or address when anonymous | off unless `tokens` is set |
| `api()` | `api:client` | user, or address when anonymous | 120 per minute |

Your own rules use the same shape and the `by` helpers:

```ts
import { by, createShield } from "owl-rate-shield";

const exportShield = createShield({
  rules: [{ name: "export:user", limit: 3, windowMs: 60 * 60_000, key: by.user }],
});
```

### Algorithm

Every rule is a GCRA limiter (generic cell rate algorithm): a burst of `limit` requests is allowed, then one request every `windowMs / limit`. It stores one number per key, has no boundary effect at the turn of a window, and answers with an exact `Retry-After`. With "5 per 15 minutes", five tries pass at once and the sixth is allowed three minutes later.

`shield.check()` first looks at every rule without spending, and spends only when all of them allow the request. A request refused by one rule therefore does not use up the others.

### Model tokens

The cost of a model call is known after the call. Check with a cost of 1, then charge the real usage; the charge is applied even past the limit, which delays the next call accordingly:

```ts
const shield = createShield({ rules: presets.ai({ tokens: { limit: 100_000, windowMs: 60_000 } }) });
const caller = { ip, user: userId };
if (!(await shield.check(caller)).allowed) return tooManyRequests();
const completion = await callModel(prompt);
await shield.charge(caller, "ai:tokens", completion.usage.total_tokens);
```

### Stores

| Store | Use |
| --- | --- |
| `MemoryStore` (default) | One process. Counters are lost on restart and not shared. Holds at most `maxKeys` keys (default 100000), dropping expired then oldest. |
| `RedisStore` | Several instances. One Lua script per call, atomic in Redis, timed with the Redis clock so instances cannot disagree. Keys expire by themselves. |

```ts
import { createClient } from "redis";
import { createShield, presets, RedisStore } from "owl-rate-shield";

const redis = await createClient({ url: process.env.REDIS_URL }).connect();
const shield = createShield({ rules: presets.login(), store: new RedisStore(redis) });
```

`RedisStore` accepts any client with `eval(script, { keys, arguments })` and `del(key)`, the shape of node-redis. For another client, wrap it in an object with those two methods, or implement the two-method `Store` interface.

### Options

| Option | Default | Meaning |
| --- | --- | --- |
| `createShield({ store })` | `new MemoryStore()` | Where the counters live |
| `createShield({ prefix })` | `"rs"` | Prefix of the store keys |
| `createShield({ onStoreError })` | `"deny"` | `"deny"` keeps the endpoint protected when the store is down, `"allow"` keeps it available. The decision carries `storeError`. |
| `nodeGuard(shield, { trustedProxies })` | `0` | Number of reverse proxies you run. With 0, `X-Forwarded-For` is ignored, because any client can send it. |
| `nodeGuard(shield, { identity, user, cost, onLimited })` | | Who is counted, how much, and a custom refusal |

### Privacy and addresses

- Store keys never contain an email or an address: the value is hashed with SHA-256 first.
- Identities are compared after Unicode normalisation, trimming and lowercasing, so `ADA@Example.com` and `ada@example.com` share a counter.
- An IPv6 client is counted by its /64 prefix, since one subscriber usually owns the whole prefix.

### Limits

- Rate limiting slows guessing down; it does not replace password hashing, signature verification of webhooks, or multi-factor authentication.
- Under a concurrent burst, `check()` may let a few extra requests through, because it looks at all the rules before spending. Each store operation itself is atomic.
- `login:identity` lets an attacker who knows an account name slow down sign-ins to that account. That is the usual trade-off of per-account limits; raise it or remove the rule if it does not suit you.
- `presets.webhook()` counts by source address. Providers that deliver from many addresses are limited per address.

### Development

```bash
npm ci
npm run lint
npm test           # the Redis tests are skipped unless REDIS_URL is set
REDIS_URL=redis://127.0.0.1:6379 npm test
npm run build
```

CI runs everything, Redis tests included, on Node.js 22 and 24.

## License

MIT. See [LICENSE](LICENSE).
