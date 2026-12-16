import { by, type Rule } from "./shield.ts";

const SECOND = 1_000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export interface Rate {
  limit: number;
  windowMs: number;
}

const rate = (value: Rate | undefined, fallback: Rate): Rate => value ?? fallback;

export interface LoginOptions {
  /** One address trying one account. Default 5 per 15 minutes. */
  perIpAndIdentity?: Rate;
  /** One address trying many accounts (credential stuffing). Default 20 per 15 minutes. */
  perIp?: Rate;
  /** Many addresses trying one account (distributed guessing). Default 50 per hour. */
  perIdentity?: Rate;
}

/**
 * Sign-in attempts. Call `shield.reset(context, ["login:ip+identity"])` after
 * a successful sign-in so a user who mistyped a few times is not held back.
 */
export function login(options: LoginOptions = {}): Rule[] {
  return [
    {
      name: "login:ip+identity",
      ...rate(options.perIpAndIdentity, { limit: 5, windowMs: 15 * MINUTE }),
      key: by.ipAndIdentity,
    },
    { name: "login:ip", ...rate(options.perIp, { limit: 20, windowMs: 15 * MINUTE }), key: by.ip },
    {
      name: "login:identity",
      ...rate(options.perIdentity, { limit: 50, windowMs: HOUR }),
      key: by.identity,
    },
  ];
}

export interface PerIdentityAndIpOptions {
  perIdentity?: Rate;
  perIp?: Rate;
}

/** Password reset and magic link requests: each one sends an email. */
export function passwordReset(options: PerIdentityAndIpOptions = {}): Rule[] {
  return [
    {
      name: "password-reset:identity",
      ...rate(options.perIdentity, { limit: 3, windowMs: HOUR }),
      key: by.identity,
    },
    {
      name: "password-reset:ip",
      ...rate(options.perIp, { limit: 10, windowMs: HOUR }),
      key: by.ip,
    },
  ];
}

/** One-time code verification (TOTP, SMS, email): a 6-digit code must not be guessable. */
export function oneTimeCode(options: PerIdentityAndIpOptions = {}): Rule[] {
  return [
    {
      name: "otp:identity",
      ...rate(options.perIdentity, { limit: 5, windowMs: 10 * MINUTE }),
      key: by.identity,
    },
    { name: "otp:ip", ...rate(options.perIp, { limit: 30, windowMs: 10 * MINUTE }), key: by.ip },
  ];
}

/** Account creation. */
export function signup(options: { perIp?: Rate } = {}): Rule[] {
  return [{ name: "signup:ip", ...rate(options.perIp, { limit: 5, windowMs: HOUR }), key: by.ip }];
}

/**
 * Incoming webhooks. Generous, because a provider delivers in bursts and
 * retries a 429 later; the point is to cap an abusive or misconfigured source.
 * Verify the signature before trusting the payload: this does not replace it.
 */
export function webhook(options: { perSource?: Rate } = {}): Rule[] {
  return [
    {
      name: "webhook:source",
      ...rate(options.perSource, { limit: 600, windowMs: MINUTE }),
      key: by.ip,
    },
  ];
}

export interface AiOptions {
  /** Requests per user, or per address when anonymous. Default 20 per minute. */
  perMinute?: Rate;
  /** Default 500 per day. */
  perDay?: Rate;
  /**
   * Model tokens per user. Checked with cost 1, then charged with the real
   * usage through `shield.charge(context, "ai:tokens", tokens)`. Off by default.
   */
  tokens?: Rate;
}

/** Endpoints that call a paid model: every request has a direct cost. */
export function ai(options: AiOptions = {}): Rule[] {
  const rules: Rule[] = [
    {
      name: "ai:minute",
      ...rate(options.perMinute, { limit: 20, windowMs: MINUTE }),
      key: by.userOrIp,
    },
    { name: "ai:day", ...rate(options.perDay, { limit: 500, windowMs: DAY }), key: by.userOrIp },
  ];
  if (options.tokens) rules.push({ name: "ai:tokens", ...options.tokens, key: by.userOrIp });
  return rules;
}

/** General API traffic. */
export function api(options: { perClient?: Rate } = {}): Rule[] {
  return [
    {
      name: "api:client",
      ...rate(options.perClient, { limit: 120, windowMs: MINUTE }),
      key: by.userOrIp,
    },
  ];
}
