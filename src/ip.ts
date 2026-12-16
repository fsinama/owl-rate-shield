import { isIP } from "node:net";

/**
 * Picks the client address. `trustedProxies` is the number of reverse proxies
 * you run in front of the application: with 1, the address is the last entry
 * of X-Forwarded-For; with 0 the header is ignored, because any client can
 * send it.
 */
export function clientIp(
  remoteAddress: string | undefined,
  forwardedFor: string | undefined,
  trustedProxies = 0,
): string {
  const direct = remoteAddress ?? "";
  if (trustedProxies <= 0 || !forwardedFor) return direct;
  const chain = forwardedFor
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part !== "");
  const candidate = chain[chain.length - trustedProxies];
  return candidate !== undefined && isIP(stripBrackets(candidate)) !== 0
    ? stripBrackets(candidate)
    : direct;
}

/**
 * Key used to count an address. An IPv6 client usually owns a whole /64, so
 * counting single addresses would let it rotate freely.
 */
export function ipKey(address: string): string {
  const ip = stripBrackets(address.trim()).toLowerCase();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(ip);
  if (mapped?.[1]) return mapped[1];
  if (isIP(ip) !== 6) return ip;
  return `${expandIpv6(ip).slice(0, 4).join(":")}::/64`;
}

function stripBrackets(value: string): string {
  const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(value);
  return (bracketed?.[1] ?? value).replace(/%.*$/, "");
}

function expandIpv6(ip: string): string[] {
  const [head = "", tail] = ip.split("::");
  const left = head === "" ? [] : head.split(":");
  const right = tail === undefined || tail === "" ? [] : tail.split(":");
  const missing = tail === undefined ? 0 : Math.max(0, 8 - left.length - right.length);
  return [...left, ...Array.from({ length: missing }, () => "0"), ...right].map((group) =>
    (Number.parseInt(group, 16) || 0).toString(16),
  );
}
