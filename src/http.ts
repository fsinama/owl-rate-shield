import type { IncomingMessage, ServerResponse } from "node:http";
import { clientIp } from "./ip.ts";
import type { Decision, RequestContext, Shield } from "./shield.ts";

/**
 * Response headers of a decision: the RateLimit-* fields of the IETF
 * httpapi draft (delta seconds), plus Retry-After on a refusal.
 */
export function rateLimitHeaders(decision: Decision): Record<string, string> {
  const headers: Record<string, string> = {};
  const binding = decision.binding;
  if (binding) {
    headers["RateLimit-Limit"] = String(binding.limit);
    headers["RateLimit-Remaining"] = String(binding.remaining);
    headers["RateLimit-Reset"] = String(Math.ceil(binding.resetAfterMs / 1000));
    headers["RateLimit-Policy"] =
      `${binding.limit};w=${Math.ceil(binding.windowMs / 1000)};name="${binding.rule}"`;
  }
  if (!decision.allowed) headers["Retry-After"] = String(retryAfterSeconds(decision));
  return headers;
}

function retryAfterSeconds(decision: Decision): number {
  // A store outage has no known end: ask the client to come back shortly.
  return decision.binding ? Math.max(1, Math.ceil(decision.binding.retryAfterMs / 1000)) : 5;
}

function refusalBody(decision: Decision): string {
  return JSON.stringify({ error: "rate_limited", retry_after: retryAfterSeconds(decision) });
}

export interface NodeGuardOptions<Req extends IncomingMessage = IncomingMessage> {
  /** Number of reverse proxies in front of the application. Default 0: X-Forwarded-For is ignored. */
  trustedProxies?: number;
  /** Username or email of the attempt, for presets keyed by identity. */
  identity?(request: Req): string | undefined;
  /** Authenticated user id, for presets keyed by user. */
  user?(request: Req): string | undefined;
  /** Units to spend. Default 1. */
  cost?(request: Req): number;
  /** Replaces the default 429 JSON response. */
  onLimited?(request: Req, response: ServerResponse, decision: Decision): void;
}

export type NodeMiddleware<Req extends IncomingMessage = IncomingMessage> = (
  request: Req,
  response: ServerResponse,
  next: (error?: unknown) => void,
) => void;

/** Express, Connect and plain node:http middleware. */
export function nodeGuard<Req extends IncomingMessage = IncomingMessage>(
  shield: Shield,
  options: NodeGuardOptions<Req> = {},
): NodeMiddleware<Req> {
  return (request, response, next) => {
    const forwarded = request.headers["x-forwarded-for"];
    const context: RequestContext = {
      ip: clientIp(
        request.socket.remoteAddress,
        Array.isArray(forwarded) ? forwarded.join(",") : forwarded,
        options.trustedProxies,
      ),
      identity: options.identity?.(request),
      user: options.user?.(request),
    };
    shield
      .check(context, options.cost?.(request) ?? 1)
      .then((decision) => {
        for (const [name, value] of Object.entries(rateLimitHeaders(decision)))
          response.setHeader(name, value);
        if (decision.allowed) return next();
        if (options.onLimited) return options.onLimited(request, response, decision);
        response.statusCode = 429;
        response.setHeader("Content-Type", "application/json; charset=utf-8");
        response.setHeader("Cache-Control", "no-store");
        response.end(refusalBody(decision));
      })
      .catch(next);
  };
}

export interface FetchGuardOptions {
  /** Client address. A Fetch Request does not carry it: read it from your runtime. */
  ip(request: Request): string;
  identity?(request: Request): string | undefined | Promise<string | undefined>;
  user?(request: Request): string | undefined | Promise<string | undefined>;
  cost?(request: Request): number;
}

export interface FetchGuardResult {
  decision: Decision;
  /** A ready 429 response when the request is refused, otherwise null. */
  response: Response | null;
  /** Headers to copy onto your own response when the request is allowed. */
  headers: Record<string, string>;
}

/** Guard for Fetch API handlers (Hono, Next.js route handlers, Workers, Bun, Deno). */
export function fetchGuard(
  shield: Shield,
  options: FetchGuardOptions,
): (request: Request) => Promise<FetchGuardResult> {
  return async (request) => {
    const context: RequestContext = {
      ip: options.ip(request),
      identity: await options.identity?.(request),
      user: await options.user?.(request),
    };
    const decision = await shield.check(context, options.cost?.(request) ?? 1);
    const headers = rateLimitHeaders(decision);
    const response = decision.allowed
      ? null
      : new Response(refusalBody(decision), {
          status: 429,
          headers: {
            ...headers,
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
          },
        });
    return { decision, response, headers };
  };
}
