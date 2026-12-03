import http from 'node:http';
import express from 'express';
import { WebSocketServer } from 'ws';
import {
  buildIceServers,
  generatePairingCode,
  generateSecureId,
  generateVerificationFingerprint,
  verifyDeviceSignature,
} from './cryptoUtils.js';
import { SlidingWindowRateLimiter } from './rateLimiter.js';

function safeSend(ws, payload) {
  if (ws && ws.readyState === 1) {
    ws.send(JSON.stringify(payload));
  }
}

function logEvent(level, event, meta = {}) {
  const entry = {
    ts: new Date().toISOString(),
    level,
    event,
    ...meta,
  };
  console.log(JSON.stringify(entry));
}

export function createSignalingServer(config) {
  const app = express();
  app.disable('x-powered-by');

  const socketsByDeviceId = new Map();
  const deviceAuthTokens = new Map(); // deviceId -> authToken
  const pairingCodes = new Map(); // code -> { sessionId, hostDeviceId, hostName, expiresAtEpochMs, timeoutMin }
  const sessions = new Map(); // sessionId -> session object

  const eventLimiter = new SlidingWindowRateLimiter(config.rateLimitWindowMs, config.rateLimitMaxEvents);
  const pairingJoinLimiter = new SlidingWindowRateLimiter(60_000, config.maxFailedPairingAttempts);

  app.get('/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'remotelink-signaling',
      uptimeSeconds: Math.floor(process.uptime()),
      connectedDevices: socketsByDeviceId.size,
      activeSessions: sessions.size,
    });
  });

  const server = http.createServer(app);
  const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 64 * 1024 });

  function terminateSession(sessionId, reason, initiatedByDeviceId = null) {
    const session = sessions.get(sessionId);
    if (!session) return;
    sessions.delete(sessionId);

    const hostWs = socketsByDeviceId.get(session.hostDeviceId);
    const ctrlWs = session.controllerDeviceId ? socketsByDeviceId.get(session.controllerDeviceId) : null;

    if (hostWs && session.hostDeviceId !== initiatedByDeviceId) {
      safeSend(hostWs, { type: 'session_ended', sessionId, reason });
    }
    if (ctrlWs && session.controllerDeviceId !== initiatedByDeviceId) {
      safeSend(ctrlWs, { type: 'session_ended', sessionId, reason });
    }

    logEvent('info', 'session_terminated', { sessionId, reason });
  }

  const cleanupInterval = setInterval(() => {
    const now = Date.now();
    for (const [code, entry] of pairingCodes.entries()) {
      if (entry.expiresAtEpochMs <= now) {
        pairingCodes.delete(code);
      }
    }
    for (const [sessionId, session] of sessions.entries()) {
      if (session.expiresAtEpochMs > 0 && session.expiresAtEpochMs <= now) {
        terminateSession(sessionId, 'Session timed out');
      }
    }
    eventLimiter.cleanup(now);
    pairingJoinLimiter.cleanup(now);
  }, 15_000);
  cleanupInterval.unref();

  wss.on('connection', (ws, req) => {
    const remoteIp = req.socket?.remoteAddress || 'unknown';
    const challengeNonce = generateSecureId('nonce', 24);
    let authenticatedDeviceId = null;
    let authenticatedDeviceName = 'Android Device';
    let challengeConsumed = false;

    safeSend(ws, { type: 'auth_challenge', nonce: challengeNonce });

    ws.on('message', (raw) => {
      const rateKey = authenticatedDeviceId || remoteIp;
      if (!eventLimiter.allow(rateKey)) {
        safeSend(ws, { type: 'error', code: 'RATE_LIMITED', message: 'Too many requests. Please slow down.' });
        return;
      }

      let msg;
      try {
        msg = JSON.parse(raw.toString('utf8'));
      } catch {
        safeSend(ws, { type: 'error', code: 'INVALID_JSON', message: 'Malformed JSON payload.' });
        return;
      }

      if (!msg || typeof msg.type !== 'string') {
        safeSend(ws, { type: 'error', code: 'INVALID_TYPE', message: 'Missing message type.' });
        return;
      }

      if (msg.type === 'register_device') {
        if (challengeConsumed) {
          safeSend(ws, { type: 'error', code: 'REPLAY_DETECTED', message: 'Challenge already consumed.' });
          return;
        }
        const { deviceId, deviceName, publicKeyBase64, nonce, signatureBase64 } = msg;
        if (
          typeof deviceId !== 'string' || deviceId.length < 4 || deviceId.length > 128 ||
          typeof publicKeyBase64 !== 'string' ||
          typeof signatureBase64 !== 'string' ||
          nonce !== challengeNonce
        ) {
          safeSend(ws, { type: 'error', code: 'AUTH_INVALID', message: 'Invalid device registration parameters.' });
          return;
        }

        const verified = verifyDeviceSignature(publicKeyBase64, challengeNonce, signatureBase64);
        if (!verified) {
          logEvent('warn', 'auth_failed', { deviceId, remoteIp });
          safeSend(ws, { type: 'error', code: 'AUTH_FAILED', message: 'Device signature verification failed.' });
          return;
        }

        challengeConsumed = true;
        authenticatedDeviceId = deviceId;
        authenticatedDeviceName = typeof deviceName === 'string' && deviceName.trim()
          ? deviceName.trim().slice(0, 64)
          : 'Android Device';

        const prevWs = socketsByDeviceId.get(deviceId);
        if (prevWs && prevWs !== ws) {
          prevWs.close(1000, 'Replaced by new connection');
        }
        socketsByDeviceId.set(deviceId, ws);

        const authToken = generateSecureId('tok', 24);
        deviceAuthTokens.set(deviceId, authToken);

        logEvent('info', 'device_registered', { deviceId });
        safeSend(ws, {
          type: 'registered',
          deviceId,
          authToken,
          iceServers: buildIceServers(config, deviceId),
        });
        return;
      }

      if (!authenticatedDeviceId) {
        safeSend(ws, { type: 'error', code: 'UNAUTHORIZED', message: 'Device must authenticate first.' });
        return;
      }

      switch (msg.type) {
        case 'create_pairing': {
          const requestedMin = Number(msg.sessionTimeoutMinutes ?? config.defaultSessionTimeoutMin);
          const isUnlimited = requestedMin === 0;
          const timeoutMin = isUnlimited
            ? 0
            : Math.min(Math.max(Number.isFinite(requestedMin) ? requestedMin : 15, 5), config.maxSessionTimeoutMin);
          const sessionId = generateSecureId('sess', 12);
          let code = generatePairingCode(6);
          while (pairingCodes.has(code)) {
            code = generatePairingCode(6);
          }
          const expiresAtEpochMs = Date.now() + config.pairingCodeTtlMs;

          pairingCodes.set(code, {
            sessionId,
            hostDeviceId: authenticatedDeviceId,
            hostName: authenticatedDeviceName,
            expiresAtEpochMs,
            timeoutMin,
          });

          logEvent('info', 'pairing_created', { sessionId, hostDeviceId: authenticatedDeviceId });
          safeSend(ws, {
            type: 'pairing_created',
            sessionId,
            pairingCode: code,
            expiresAtEpochMs,
          });
          break;
        }

        case 'join_by_code': {
          if (!pairingJoinLimiter.allow(authenticatedDeviceId)) {
            safeSend(ws, { type: 'error', code: 'PAIRING_RATE_LIMIT', message: 'Too many pairing attempts. Wait 1 minute.' });
            return;
          }
          const code = typeof msg.pairingCode === 'string' ? msg.pairingCode.trim().toUpperCase() : '';
          const entry = pairingCodes.get(code);
          if (!entry || entry.expiresAtEpochMs <= Date.now()) {
            if (entry) pairingCodes.delete(code);
            safeSend(ws, { type: 'error', code: 'INVALID_PAIRING_CODE', message: 'Pairing code is invalid or expired.' });
            return;
          }
          if (entry.hostDeviceId === authenticatedDeviceId) {
            safeSend(ws, { type: 'error', code: 'SELF_PAIRING', message: 'Cannot pair a device with itself.' });
            return;
          }

          const hostWs = socketsByDeviceId.get(entry.hostDeviceId);
          if (!hostWs || hostWs.readyState !== 1) {
            safeSend(ws, { type: 'error', code: 'HOST_OFFLINE', message: 'Host device is currently offline.' });
            return;
          }

          const controllerName = typeof msg.controllerName === 'string' && msg.controllerName.trim()
            ? msg.controllerName.trim().slice(0, 64)
            : authenticatedDeviceName;
          const requestId = generateSecureId('req', 10);
          const fingerprint = generateVerificationFingerprint(entry.sessionId, entry.hostDeviceId, authenticatedDeviceId);

          sessions.set(entry.sessionId, {
            sessionId: entry.sessionId,
            pairingCode: code,
            hostDeviceId: entry.hostDeviceId,
            hostName: entry.hostName,
            controllerDeviceId: authenticatedDeviceId,
            controllerName,
            requestId,
            verificationFingerprint: fingerprint,
            status: 'PENDING_APPROVAL',
            timeoutMin: entry.timeoutMin,
            expiresAtEpochMs: entry.timeoutMin === 0 ? 0 : Date.now() + entry.timeoutMin * 60_000,
          });

          safeSend(hostWs, {
            type: 'join_request',
            requestId,
            sessionId: entry.sessionId,
            controllerDeviceId: authenticatedDeviceId,
            controllerName,
            verificationFingerprint: fingerprint,
          });
          break;
        }

        case 'approve_join': {
          const { requestId, sessionId, approved } = msg;
          const session = sessions.get(sessionId);
          if (!session || session.hostDeviceId !== authenticatedDeviceId || session.requestId !== requestId) {
            safeSend(ws, { type: 'error', code: 'INVALID_REQUEST', message: 'Approval request not found or unauthorized.' });
            return;
          }

          pairingCodes.delete(session.pairingCode);
          const ctrlWs = socketsByDeviceId.get(session.controllerDeviceId);

          if (!approved) {
            sessions.delete(sessionId);
            if (ctrlWs) {
              safeSend(ctrlWs, { type: 'session_rejected', reason: 'Host declined the connection request.' });
            }
            logEvent('info', 'session_rejected', { sessionId });
            return;
          }

          session.status = 'ACTIVE';
          session.expiresAtEpochMs = session.timeoutMin === 0 ? 0 : Date.now() + session.timeoutMin * 60_000;

          safeSend(ws, {
            type: 'session_approved',
            sessionId,
            peerDeviceId: session.controllerDeviceId,
            peerName: session.controllerName,
            verificationFingerprint: session.verificationFingerprint,
            expiresAtEpochMs: session.expiresAtEpochMs,
            iceServers: buildIceServers(config, session.hostDeviceId),
          });
          if (ctrlWs) {
            safeSend(ctrlWs, {
              type: 'session_approved',
              sessionId,
              peerDeviceId: session.hostDeviceId,
              peerName: session.hostName,
              verificationFingerprint: session.verificationFingerprint,
              expiresAtEpochMs: session.expiresAtEpochMs,
              iceServers: buildIceServers(config, session.controllerDeviceId),
            });
          }
          logEvent('info', 'session_approved', { sessionId });
          break;
        }

        case 'rtc_offer':
        case 'rtc_answer':
        case 'rtc_ice_candidate': {
          const session = sessions.get(msg.sessionId);
          if (!session || session.status !== 'ACTIVE' || (session.expiresAtEpochMs > 0 && session.expiresAtEpochMs <= Date.now())) {
            safeSend(ws, { type: 'error', code: 'SESSION_UNAUTHORIZED', message: 'No active authorized session.' });
            return;
          }
          if (authenticatedDeviceId !== session.hostDeviceId && authenticatedDeviceId !== session.controllerDeviceId) {
            safeSend(ws, { type: 'error', code: 'FORBIDDEN', message: 'Device is not a participant in this session.' });
            return;
          }
          const targetDeviceId = authenticatedDeviceId === session.hostDeviceId
            ? session.controllerDeviceId
            : session.hostDeviceId;
          const targetWs = socketsByDeviceId.get(targetDeviceId);
          if (targetWs) {
            safeSend(targetWs, msg);
          }
          break;
        }

        case 'permissions_update': {
          const session = sessions.get(msg.sessionId);
          if (!session || session.status !== 'ACTIVE' || session.hostDeviceId !== authenticatedDeviceId) {
            safeSend(ws, { type: 'error', code: 'FORBIDDEN', message: 'Only the host can update session permissions.' });
            return;
          }
          const ctrlWs = socketsByDeviceId.get(session.controllerDeviceId);
          if (ctrlWs) {
            safeSend(ctrlWs, {
              type: 'permissions_update',
              sessionId: session.sessionId,
              allowScreenView: Boolean(msg.allowScreenView),
              allowAssistancePointer: Boolean(msg.allowAssistancePointer),
              allowAnnotations: Boolean(msg.allowAnnotations),
              allowRemoteTouch: Boolean(msg.allowRemoteTouch),
            });
          }
          break;
        }

        case 'reconnect_session': {
          const session = sessions.get(msg.sessionId);
          const expectedToken = deviceAuthTokens.get(authenticatedDeviceId);
          if (
            !session ||
            session.status !== 'ACTIVE' ||
            (session.expiresAtEpochMs > 0 && session.expiresAtEpochMs <= Date.now()) ||
            (authenticatedDeviceId !== session.hostDeviceId && authenticatedDeviceId !== session.controllerDeviceId) ||
            (msg.authToken && msg.authToken !== expectedToken)
          ) {
            safeSend(ws, { type: 'error', code: 'RECONNECT_DENIED', message: 'Session expired or unauthorized.' });
            return;
          }
          const isHost = authenticatedDeviceId === session.hostDeviceId;
          safeSend(ws, {
            type: 'session_approved',
            sessionId: session.sessionId,
            peerDeviceId: isHost ? session.controllerDeviceId : session.hostDeviceId,
            peerName: isHost ? session.controllerName : session.hostName,
            verificationFingerprint: session.verificationFingerprint,
            expiresAtEpochMs: session.expiresAtEpochMs,
            iceServers: buildIceServers(config, authenticatedDeviceId),
          });
          break;
        }

        case 'end_session': {
          const session = sessions.get(msg.sessionId);
          if (!session) return;
          if (authenticatedDeviceId !== session.hostDeviceId && authenticatedDeviceId !== session.controllerDeviceId) {
            safeSend(ws, { type: 'error', code: 'FORBIDDEN', message: 'Not a session participant.' });
            return;
          }
          const reason = typeof msg.reason === 'string' && msg.reason.trim()
            ? msg.reason.trim().slice(0, 100)
            : 'Ended by participant';
          terminateSession(session.sessionId, reason, authenticatedDeviceId);
          break;
        }

        default:
          safeSend(ws, { type: 'error', code: 'UNKNOWN_TYPE', message: `Unsupported message type: ${msg.type}` });
      }
    });

    ws.on('close', () => {
      if (authenticatedDeviceId && socketsByDeviceId.get(authenticatedDeviceId) === ws) {
        socketsByDeviceId.delete(authenticatedDeviceId);
        for (const [code, entry] of pairingCodes.entries()) {
          if (entry.hostDeviceId === authenticatedDeviceId) {
            pairingCodes.delete(code);
          }
        }
        logEvent('info', 'device_disconnected', { deviceId: authenticatedDeviceId });
      }
    });
  });

  return {
    app,
    server,
    wss,
    getStats: () => ({
      connectedDevices: socketsByDeviceId.size,
      activePairingCodes: pairingCodes.size,
      activeSessions: sessions.size,
    }),
    close: () => new Promise((resolve) => {
      clearInterval(cleanupInterval);
      wss.close(() => {
        server.close(() => resolve());
      });
    }),
  };
}
