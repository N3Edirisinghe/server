import crypto from 'node:crypto';

const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export function generatePairingCode(length = 6) {
  let result = '';
  for (let i = 0; i < length; i++) {
    const idx = crypto.randomInt(0, CODE_ALPHABET.length);
    result += CODE_ALPHABET[idx];
  }
  return result;
}

export function generateSecureId(prefix = '', bytes = 16) {
  const token = crypto.randomBytes(bytes).toString('base64url');
  return prefix ? `${prefix}_${token}` : token;
}

export function generateVerificationFingerprint(sessionId, hostDeviceId, controllerDeviceId) {
  const hash = crypto
    .createHash('sha256')
    .update(`${sessionId}:${hostDeviceId}:${controllerDeviceId}`)
    .digest();
  return hash.subarray(0, 4).toString('hex').toUpperCase();
}

export function verifyDeviceSignature(publicKeyBase64, nonce, signatureBase64) {
  try {
    const keyDer = Buffer.from(publicKeyBase64, 'base64');
    const publicKey = crypto.createPublicKey({
      key: keyDer,
      format: 'der',
      type: 'spki',
    });
    const sigBuf = Buffer.from(signatureBase64, 'base64');
    return crypto.verify('sha256', Buffer.from(nonce, 'utf8'), publicKey, sigBuf);
  } catch {
    return false;
  }
}

export function buildIceServers(config, deviceId) {
  const servers = [];
  if (config.stunUrls.length > 0) {
    servers.push({ urls: config.stunUrls });
  }
  if (config.turnUrls.length > 0 && config.turnSharedSecret) {
    const expiry = Math.floor(Date.now() / 1000) + config.turnCredentialTtlSec;
    const username = `${expiry}:${deviceId}`;
    const credential = crypto
      .createHmac('sha1', config.turnSharedSecret)
      .update(username)
      .digest('base64');
    servers.push({
      urls: config.turnUrls,
      username,
      credential,
    });
  }
  return servers;
}
