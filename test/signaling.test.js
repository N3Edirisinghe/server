import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import WebSocket from 'ws';
import { loadConfig } from '../src/config.js';
import { createSignalingServer } from '../src/signalingServer.js';

function createDeviceIdentity(deviceId) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicKeyBase64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  return {
    deviceId,
    publicKeyBase64,
    sign(nonce) {
      return crypto.sign('sha256', Buffer.from(nonce, 'utf8'), privateKey).toString('base64');
    },
  };
}

function connectClient(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const queue = [];
    const waiters = [];

    ws.on('message', (data) => {
      const msg = JSON.parse(data.toString('utf8'));
      if (waiters.length > 0) {
        waiters.shift()(msg);
      } else {
        queue.push(msg);
      }
    });

    ws.nextMessage = () => {
      if (queue.length > 0) return Promise.resolve(queue.shift());
      return new Promise((res) => waiters.push(res));
    };

    ws.sendJson = (obj) => ws.send(JSON.stringify(obj));

    ws.on('open', () => resolve(ws));
    ws.on('error', reject);
  });
}

async function registerClient(ws, identity, deviceName) {
  const challenge = await ws.nextMessage();
  assert.equal(challenge.type, 'auth_challenge');
  ws.sendJson({
    type: 'register_device',
    deviceId: identity.deviceId,
    deviceName,
    publicKeyBase64: identity.publicKeyBase64,
    nonce: challenge.nonce,
    signatureBase64: identity.sign(challenge.nonce),
  });
  const reg = await ws.nextMessage();
  assert.equal(reg.type, 'registered');
  return reg;
}

describe('RemoteLink Signaling Server', () => {
  let instance;
  let baseUrl;
  let wsUrl;

  beforeEach(async () => {
    const config = loadConfig({
      PORT: 0,
      TURN_URLS: 'turn:turn.example.com:3478?transport=udp',
      TURN_SHARED_SECRET: 'test-secret-key',
      MAX_FAILED_PAIRING_ATTEMPTS: 3,
    });
    instance = createSignalingServer(config);
    await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
    const addr = instance.server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
    wsUrl = `ws://127.0.0.1:${addr.port}/ws`;
  });

  afterEach(async () => {
    await instance.close();
  });

  it('exposes /health endpoint without sensitive data', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, 'ok');
    assert.equal(body.service, 'remotelink-signaling');
  });

  it('rejects invalid ECDSA signature during registration', async () => {
    const ws = await connectClient(wsUrl);
    const challenge = await ws.nextMessage();
    const id = createDeviceIdentity('bad-dev');
    ws.sendJson({
      type: 'register_device',
      deviceId: id.deviceId,
      deviceName: 'Bad Device',
      publicKeyBase64: id.publicKeyBase64,
      nonce: challenge.nonce,
      signatureBase64: Buffer.from('invalid-sig').toString('base64'),
    });
    const err = await ws.nextMessage();
    assert.equal(err.type, 'error');
    assert.equal(err.code, 'AUTH_FAILED');
    ws.close();
  });

  it('completes pairing, host approval, WebRTC relay, and termination', async () => {
    const hostWs = await connectClient(wsUrl);
    const ctrlWs = await connectClient(wsUrl);
    const hostId = createDeviceIdentity('host-honor-x8b');
    const ctrlId = createDeviceIdentity('ctrl-redmi-note12');

    const hostReg = await registerClient(hostWs, hostId, 'Honor X8b');
    await registerClient(ctrlWs, ctrlId, 'Redmi Note 12');
    assert.ok(hostReg.iceServers.some((s) => s.username && s.credential));

    hostWs.sendJson({ type: 'create_pairing', sessionTimeoutMinutes: 15 });
    const pairing = await hostWs.nextMessage();
    assert.equal(pairing.type, 'pairing_created');
    assert.equal(pairing.pairingCode.length, 6);

    ctrlWs.sendJson({ type: 'join_by_code', pairingCode: pairing.pairingCode, controllerName: 'Redmi Note 12' });
    const joinReq = await hostWs.nextMessage();
    assert.equal(joinReq.type, 'join_request');
    assert.equal(joinReq.controllerName, 'Redmi Note 12');

    hostWs.sendJson({
      type: 'approve_join',
      requestId: joinReq.requestId,
      sessionId: joinReq.sessionId,
      approved: true,
    });

    const hostApproved = await hostWs.nextMessage();
    const ctrlApproved = await ctrlWs.nextMessage();
    assert.equal(hostApproved.type, 'session_approved');
    assert.equal(ctrlApproved.type, 'session_approved');
    assert.equal(hostApproved.verificationFingerprint, ctrlApproved.verificationFingerprint);

    // Relay SDP offer
    hostWs.sendJson({ type: 'rtc_offer', sessionId: pairing.sessionId, sdp: 'v=0...' });
    const relayedOffer = await ctrlWs.nextMessage();
    assert.equal(relayedOffer.type, 'rtc_offer');
    assert.equal(relayedOffer.sdp, 'v=0...');

    // End session by host
    hostWs.sendJson({ type: 'end_session', sessionId: pairing.sessionId, reason: 'Host emergency stop' });
    const ended = await ctrlWs.nextMessage();
    assert.equal(ended.type, 'session_ended');
    assert.equal(ended.reason, 'Host emergency stop');

    hostWs.close();
    ctrlWs.close();
  });

  it('enforces pairing rate limiting on repeated invalid codes', async () => {
    const ctrlWs = await connectClient(wsUrl);
    const ctrlId = createDeviceIdentity('ctrl-brute');
    await registerClient(ctrlWs, ctrlId, 'Redmi Note 12');

    for (let i = 0; i < 3; i++) {
      ctrlWs.sendJson({ type: 'join_by_code', pairingCode: 'ZZZZZZ', controllerName: 'Redmi' });
      const res = await ctrlWs.nextMessage();
      assert.equal(res.code, 'INVALID_PAIRING_CODE');
    }

    ctrlWs.sendJson({ type: 'join_by_code', pairingCode: 'ZZZZZZ', controllerName: 'Redmi' });
    const blocked = await ctrlWs.nextMessage();
    assert.equal(blocked.code, 'PAIRING_RATE_LIMIT');
    ctrlWs.close();
  });
});
