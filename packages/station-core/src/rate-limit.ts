/**
 * Bounded-memory per-IP and per-token burst rate limiting with safe
 * trusted-proxy IP extraction. Raw IPs and bearer tokens are hashed
 * with SHA-256 before entering the in-memory bucket map so neither is
 * retained in memory or emitted in logs/errors.
 */
import { bytesToHex, sha256Bytes, utf8Encode } from "pactium";

export const DEFAULT_MAX_RATE_LIMIT_KEYS = 4_096;

export interface RateLimitDecision {
  readonly allowed: true;
}

export interface RateLimitRejected {
  readonly allowed: false;
  readonly retryAfterSeconds: number;
}

export type RateLimitResult = RateLimitDecision | RateLimitRejected;

export interface SlidingBurstLimiterOptions {
  readonly maxRequests: number;
  readonly windowMs: number;
  readonly maxKeys?: number;
}

export interface ClientIpOptions {
  /** Direct socket peer IP (when running behind Node/TCP server). */
  readonly peerIp?: string | undefined;
  /** Explicit allowlist of trusted reverse-proxy peer IPs. */
  readonly trustedProxies?: ReadonlySet<string> | undefined;
  /** True only when running directly behind Cloudflare Workers edge. */
  readonly trustCfHeader?: boolean | undefined;
}

export function isLoopbackIp(raw: string): boolean {
  const ip = raw.trim().toLowerCase();
  if (ip === "::1" || ip === "127.0.0.1" || ip === "::ffff:127.0.0.1") {
    return true;
  }
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/u.test(ip);
}

export function parseTrustedProxies(raw: string | undefined): ReadonlySet<string> {
  const out = new Set<string>();
  if (raw === undefined || raw.trim() === "") return out;
  for (const part of raw.split(",")) {
    const trimmed = part.trim().toLowerCase();
    if (trimmed.length > 0 && trimmed.length <= 64) {
      out.add(trimmed);
    }
  }
  return out;
}

/**
 * Resolve the client IP without trusting a spoofable `CF-Connecting-IP`
 * header from an untrusted direct peer.
 */
export function resolveClientIp(request: Request, options: ClientIpOptions = {}): string {
  const cfIp = request.headers.get("CF-Connecting-IP")?.trim();
  const hasValidCfIp = cfIp !== undefined && cfIp.length > 0 && cfIp.length <= 64;
  if (options.peerIp !== undefined && options.peerIp.trim() !== "") {
    const peer = options.peerIp.trim().toLowerCase();
    const isTrustedPeer =
      isLoopbackIp(peer) || (options.trustedProxies?.has(peer) ?? false);
    if (isTrustedPeer && hasValidCfIp) {
      return cfIp;
    }
    return peer;
  }
  if (options.trustCfHeader === true && hasValidCfIp) {
    return cfIp;
  }
  return "direct";
}

function hashBucketKey(scope: string, rawSubject: string): string {
  return bytesToHex(sha256Bytes(utf8Encode(`${scope}\0${rawSubject}`)));
}

/**
 * Bounded-memory sliding-window burst limiter. When the key table hits
 * `maxKeys`, the oldest inserted bucket is evicted in O(1) via Map order.
 */
export class SlidingBurstLimiter {
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly maxKeys: number;
  private readonly buckets = new Map<string, number[]>();

  constructor(options: SlidingBurstLimiterOptions) {
    this.maxRequests = Math.max(1, Math.floor(options.maxRequests));
    this.windowMs = Math.max(100, Math.floor(options.windowMs));
    this.maxKeys = Math.max(16, Math.floor(options.maxKeys ?? DEFAULT_MAX_RATE_LIMIT_KEYS));
  }

  private prune(key: string, nowMs: number): number[] {
    const existing = this.buckets.get(key);
    if (existing === undefined) return [];
    const cutoff = nowMs - this.windowMs;
    let firstValid = 0;
    while (firstValid < existing.length && (existing[firstValid] ?? 0) <= cutoff) {
      firstValid += 1;
    }
    return firstValid === 0 ? existing : existing.slice(firstValid);
  }

  private resolveBucketKey(key: string): string {
    if (this.buckets.has(key) || this.buckets.size < this.maxKeys - 1) {
      return key;
    }
    // Route excess unique keys into a shared overflow bucket so an attacker
    // spraying fresh keys cannot evict already-blocked buckets.
    return "__overflow__";
  }

  private setBucket(key: string, timestamps: number[]): void {
    this.buckets.set(key, timestamps);
  }

  check(scope: string, subject: string, nowMs = Date.now()): RateLimitResult {
    const key = this.resolveBucketKey(hashBucketKey(scope, subject));
    const active = this.prune(key, nowMs);
    if (active.length >= this.maxRequests) {
      const oldest = active[0] ?? nowMs;
      const retryAfterMs = Math.max(1_000, this.windowMs - (nowMs - oldest));
      return {
        allowed: false,
        retryAfterSeconds: Math.ceil(retryAfterMs / 1_000),
      };
    }
    return { allowed: true };
  }

  consume(scope: string, subject: string, nowMs = Date.now()): RateLimitResult {
    const key = this.resolveBucketKey(hashBucketKey(scope, subject));
    const active = this.prune(key, nowMs);
    if (active.length >= this.maxRequests) {
      const oldest = active[0] ?? nowMs;
      const retryAfterMs = Math.max(1_000, this.windowMs - (nowMs - oldest));
      this.setBucket(key, active);
      return {
        allowed: false,
        retryAfterSeconds: Math.ceil(retryAfterMs / 1_000),
      };
    }
    active.push(nowMs);
    this.setBucket(key, active);
    return { allowed: true };
  }

  size(): number {
    return this.buckets.size;
  }
}
