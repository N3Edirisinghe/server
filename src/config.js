import dotenv from 'dotenv';

dotenv.config();

export function loadConfig(overrides = {}) {
  const stunRaw = overrides.STUN_URLS ?? process.env.STUN_URLS ?? 'stun:stun.l.google.com:19302';
  const turnRaw = overrides.TURN_URLS ?? process.env.TURN_URLS ?? '';

  return {
    port: Number(overrides.PORT ?? process.env.PORT ?? 8443),
    host: overrides.HOST ?? process.env.HOST ?? '0.0.0.0',
    pairingCodeTtlMs: Number(overrides.PAIRING_CODE_TTL_MS ?? process.env.PAIRING_CODE_TTL_MS ?? 180_000),
    defaultSessionTimeoutMin: Number(overrides.DEFAULT_SESSION_TIMEOUT_MIN ?? process.env.DEFAULT_SESSION_TIMEOUT_MIN ?? 15),
    maxSessionTimeoutMin: Number(overrides.MAX_SESSION_TIMEOUT_MIN ?? process.env.MAX_SESSION_TIMEOUT_MIN ?? 60),
    rateLimitWindowMs: Number(overrides.RATE_LIMIT_WINDOW_MS ?? process.env.RATE_LIMIT_WINDOW_MS ?? 10_000),
    rateLimitMaxEvents: Number(overrides.RATE_LIMIT_MAX_EVENTS ?? process.env.RATE_LIMIT_MAX_EVENTS ?? 60),
    maxFailedPairingAttempts: Number(overrides.MAX_FAILED_PAIRING_ATTEMPTS ?? process.env.MAX_FAILED_PAIRING_ATTEMPTS ?? 5),
    stunUrls: stunRaw.split(',').map((s) => s.trim()).filter(Boolean),
    turnUrls: turnRaw.split(',').map((s) => s.trim()).filter(Boolean),
    turnSharedSecret: overrides.TURN_SHARED_SECRET ?? process.env.TURN_SHARED_SECRET ?? '',
    turnCredentialTtlSec: Number(overrides.TURN_CREDENTIAL_TTL_SEC ?? process.env.TURN_CREDENTIAL_TTL_SEC ?? 3600),
  };
}
