import crypto from 'node:crypto';
import { createRemoteJWKSet, jwtVerify } from 'jose';

export class VoxiraError extends Error {
  constructor(message, { statusCode = 0, payload = null } = {}) {
    super(message);
    this.name = 'VoxiraError';
    this.statusCode = statusCode;
    this.payload = payload;
  }
}

function stableStringify(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return '[' + obj.map(stableStringify).join(',') + ']';
  const keys = Object.keys(obj).sort();
  return '{' + keys.map(k => JSON.stringify(k) + ':' + stableStringify(obj[k])).join(',') + '}';
}

export function canonicalArgsSha256(argumentsObj = {}) {
  return crypto.createHash('sha256').update(stableStringify(argumentsObj || {}), 'utf8').digest('hex');
}

async function parseResponse(res) {
  const raw = await res.text();
  let data = {};
  try { data = raw ? JSON.parse(raw) : {}; }
  catch { data = { detail: raw.slice(0, 300) || `HTTP ${res.status}` }; }

  if (res.ok) return data;
  const det = data?.detail;
  const msg = (det && typeof det === 'object' ? det.message || det.error : det) || `HTTP ${res.status}`;
  throw new VoxiraError(String(msg), { statusCode: res.status, payload: data });
}

function toAudioBlob(input, mimeType = 'audio/wav') {
  if (input instanceof Blob) return input;
  if (input instanceof Uint8Array || Buffer.isBuffer(input)) return new Blob([input], { type: mimeType });
  if (input instanceof ArrayBuffer) return new Blob([new Uint8Array(input)], { type: mimeType });
  throw new TypeError('Audio input must be a Buffer, Uint8Array, ArrayBuffer, or Blob.');
}

function encodeCaptureMeta(captureMeta) {
  if (!captureMeta) return '';
  return typeof captureMeta === 'string' ? captureMeta : JSON.stringify(captureMeta);
}

export class VoxiraClient {
  constructor({
    apiKey = process.env.VOXIRA_API_KEY,
    baseUrl = 'https://voxira-ai.com',
    tenantId = process.env.VOXIRA_TENANT_ID || undefined,
    timeoutMs = 90000,
  } = {}) {
    if (!apiKey || !String(apiKey).trim()) {
      throw new Error('Voxira apiKey is required. Pass { apiKey } or set VOXIRA_API_KEY.');
    }
    this.apiKey = String(apiKey).trim();
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.tenantId = tenantId ? String(tenantId).trim() : undefined;
    this.timeoutMs = timeoutMs;
    this._jwks = createRemoteJWKSet(new URL(`${this.baseUrl}/api/v1/auth/.well-known/jwks.json`));
  }

  async _request(path, { method = 'GET', body, headers = {} } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers: { 'X-API-Key': this.apiKey, 'User-Agent': 'voxira-js/1.1.0', ...headers },
        body,
        signal: controller.signal,
      });
      return await parseResponse(res);
    } finally {
      clearTimeout(timer);
    }
  }

  // ── Voxira Verify (Biometrics) ─────────────────────────────────────────────
  getAnchorWords(userId) { return this._request(`/api/v1/auth/anchor-words?user_id=${encodeURIComponent(userId)}`); }
  checkUsername(userId) { return this._request(`/api/v1/auth/check-username?user_id=${encodeURIComponent(userId)}`); }
  getVoiceprintStatus(userId) { return this._request(`/api/v1/auth/status/${encodeURIComponent(userId)}`); }
  listVoiceprints() { return this._request('/api/v1/auth/my-voiceprints'); }

  async enroll({ userId, clips, anchorWord1, anchorWord2, consent = true, allowOverwrite = false, captureMeta }) {
    const form = new FormData();
    form.append('user_id', userId);
    form.append('anchor_word_1', String(anchorWord1).trim().toUpperCase());
    form.append('anchor_word_2', String(anchorWord2).trim().toUpperCase());
    form.append('consent', consent ? 'true' : 'false');
    form.append('allow_overwrite', allowOverwrite ? 'true' : 'false');
    clips.forEach((clip, idx) => form.append('files', toAudioBlob(clip), `clip_${idx + 1}.wav`));
    const metaStr = encodeCaptureMeta(captureMeta);
    if (metaStr) form.append('capture_meta', metaStr);
    const res = await this._request('/api/v1/auth/enroll', { method: 'POST', body: form });
    if (!this.tenantId && res?.tenant_id) this.tenantId = res.tenant_id;
    return res;
  }

  startChallenge(userId) {
    return this._request('/api/v1/auth/challenge', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ user_id: userId }),
    });
  }

  verify({ challengeId, audio, filename = 'verify.wav', captureMeta }) {
    const form = new FormData();
    form.append('challenge_id', challengeId);
    form.append('file', toAudioBlob(audio), filename);
    const metaStr = encodeCaptureMeta(captureMeta);
    if (metaStr) form.append('capture_meta', metaStr);
    return this._request('/api/v1/auth/verify', { method: 'POST', body: form });
  }

  eraseVoiceprint(userId) {
    return this._request(`/api/v1/auth/voiceprint/${encodeURIComponent(userId)}`, { method: 'DELETE' });
  }

  // ── Voxira Shield & Control (AI Agent Firewall & Execution Gate) ───────────
  screenAudio({ agentId = 'voice_agent_default', audio, transcript = '', filename = 'turn.wav', captureMeta } = {}) {
    const form = new FormData();
    form.append('agent_id', agentId);
    if (transcript) form.append('transcript', transcript);
    if (audio) form.append('file', toAudioBlob(audio), filename);
    const metaStr = encodeCaptureMeta(captureMeta);
    if (metaStr) form.append('capture_meta', metaStr);
    return this._request('/api/v1/agent/screen-audio', { method: 'POST', body: form });
  }

  authorize({
    toolName,
    arguments: toolArgs = {},
    amount = 0,
    currency = 'NGN',
    agentId = 'voice_agent_default',
    untrustedInput = true,
    sensitiveDataAccess = true,
    stateChangingAction = true,
    callerTranscript = '',
    spoofDetected = false,
    captureIntegrity = 'server_upload',
    verificationJwt = '',
    expectedApproverId = '',
  }) {
    return this._request('/api/v1/agent/authorize', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        agent_id: agentId,
        tool_name: toolName,
        arguments: toolArgs,
        amount: Number(amount || 0),
        currency: String(currency || 'NGN').toUpperCase(),
        untrusted_input: untrustedInput,
        sensitive_data_access: sensitiveDataAccess,
        state_changing_action: stateChangingAction,
        caller_transcript: callerTranscript,
        spoof_detected: spoofDetected,
        capture_integrity: captureIntegrity,
        verification_jwt: verificationJwt,
        expected_approver_id: expectedApproverId,
      }),
    });
  }

  getPolicy() { return this._request('/api/v1/agent/policy'); }
  updatePolicy(updates) {
    return this._request('/api/v1/agent/policy', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(updates),
    });
  }
  getAuditLogs(limit = 40) { return this._request(`/api/v1/agent/audit?limit=${Number(limit)}`); }
  resetCircuitBreaker(agentId) {
    return this._request('/api/v1/agent/circuit-breaker/reset', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ agent_id: agentId }),
    });
  }

  // ── Offline ES256 JWKS Token Verification ──────────────────────────────────
  async _decodeEs256(token, { audience, issuer } = {}) {
    const aud = audience || this.tenantId;
    const iss = (issuer || this.baseUrl).replace(/\/+$/, '');
    const opts = { issuer: iss, algorithms: ['ES256'] };
    if (aud) opts.audience = aud;
    try {
      const { payload } = await jwtVerify(token, this._jwks, opts);
      return payload;
    } catch (err) {
      throw new VoxiraError(`Invalid Voxira ES256 JWT: ${err.message}`, { statusCode: 401 });
    }
  }

  async verifyJwt(token, { audience, expectedUserId, issuer } = {}) {
    const payload = await this._decodeEs256(token, { audience, issuer });
    if (payload.verified !== true) {
      throw new VoxiraError('Token is not a verified Voxira PASS assertion.', { statusCode: 401 });
    }
    if (expectedUserId && String(payload.sub || '').toLowerCase() !== String(expectedUserId).trim().toLowerCase()) {
      throw new VoxiraError('Token subject does not match expectedUserId.', { statusCode: 403 });
    }
    return payload;
  }

  async verifyExecutionJwt(token, { toolName, arguments: toolArgs, audience, issuer } = {}) {
    const payload = await this._decodeEs256(token, { audience, issuer });
    if (payload.token_use !== 'voxira_agent_execution' || payload.approved !== true) {
      throw new VoxiraError('Token is not a valid Voxira agent execution token.', { statusCode: 401 });
    }
    if (toolName && String(payload.tool || '').toLowerCase() !== String(toolName).trim().toLowerCase()) {
      throw new VoxiraError(`Execution token bound to '${payload.tool}', not '${toolName}'.`, { statusCode: 403 });
    }
    if (toolArgs && payload.args_sha256 !== canonicalArgsSha256(toolArgs)) {
      throw new VoxiraError('Execution token argument hash mismatch (parameter tampering detected).', { statusCode: 403 });
    }
    return payload;
  }
}

export function voxiraJwtMiddleware(client, { audience, headerName = 'x-voxira-token' } = {}) {
  return async function voxiraGuard(req, res, next) {
    try {
      let token = String(req.headers[headerName.toLowerCase()] || '').trim();
      if (!token) {
        const auth = String(req.headers.authorization || '');
        if (auth.toLowerCase().startsWith('bearer ')) token = auth.slice(7).trim();
      }
      if (!token) return res.status(401).json({ error: `Missing ${headerName} biometric verification token.` });
      req.voxira = await client.verifyJwt(token, { audience });
      return next();
    } catch (err) {
      return res.status(err.statusCode || 401).json({ error: err.message });
    }
  };
}

export function voxiraExecMiddleware(client, { toolName, audience, headerName = 'x-voxira-exec-token' } = {}) {
  return async function voxiraExecGuard(req, res, next) {
    try {
      const token = String(req.headers[headerName.toLowerCase()] || '').trim();
      if (!token) return res.status(401).json({ error: `Missing ${headerName} execution token.` });
      req.voxiraExec = await client.verifyExecutionJwt(token, { toolName, arguments: req.body, audience });
      return next();
    } catch (err) {
      return res.status(err.statusCode || 401).json({ error: err.message });
    }
  };
}
