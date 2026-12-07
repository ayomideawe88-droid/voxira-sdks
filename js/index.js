import { createRemoteJWKSet, jwtVerify } from 'jose';

export class VoxiraError extends Error {
  constructor(message, { statusCode = 0, payload = null } = {}) {
    super(message);
    this.name = 'VoxiraError';
    this.statusCode = statusCode;
    this.payload = payload;
  }
}

async function parseResponse(res) {
  const raw = await res.text();
  let data = {};
  try {
    data = raw ? JSON.parse(raw) : {};
  } catch {
    data = { detail: raw.slice(0, 300) || `HTTP ${res.status}` };
  }

  if (res.ok) return data;

  const det = data?.detail;
  const msg =
    (det && typeof det === 'object' ? det.message || det.error : det) ||
    `HTTP ${res.status}`;
  throw new VoxiraError(String(msg), { statusCode: res.status, payload: data });
}

function toAudioBlob(input, mimeType = 'audio/wav') {
  if (input instanceof Blob) return input;
  if (input instanceof Uint8Array || Buffer.isBuffer(input)) {
    return new Blob([input], { type: mimeType });
  }
  if (input instanceof ArrayBuffer) {
    return new Blob([new Uint8Array(input)], { type: mimeType });
  }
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
    this._jwks = createRemoteJWKSet(
      new URL(`${this.baseUrl}/api/v1/auth/.well-known/jwks.json`)
    );
  }

  async _request(path, { method = 'GET', body, headers = {} } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers: {
          'X-API-Key': this.apiKey,
          'User-Agent': 'voxira-js/1.0.0',
          ...headers,
        },
        body,
        signal: controller.signal,
      });
      return await parseResponse(res);
    } finally {
      clearTimeout(timer);
    }
  }

  getAnchorWords(userId) {
    const q = encodeURIComponent(userId);
    return this._request(`/api/v1/auth/anchor-words?user_id=${q}`);
  }

  checkUsername(userId) {
    const q = encodeURIComponent(userId);
    return this._request(`/api/v1/auth/check-username?user_id=${q}`);
  }

  listVoiceprints() {
    return this._request('/api/v1/auth/my-voiceprints');
  }

  async enroll({
    userId,
    clips,
    anchorWord1,
    anchorWord2,
    consent = true,
    captureMeta,
  }) {
    const form = new FormData();
    form.append('user_id', userId);
    form.append('anchor_word_1', String(anchorWord1).trim().toUpperCase());
    form.append('anchor_word_2', String(anchorWord2).trim().toUpperCase());
    form.append('consent', consent ? 'true' : 'false');

    clips.forEach((clip, idx) => {
      form.append('files', toAudioBlob(clip), `clip_${idx + 1}.wav`);
    });

    const metaStr = encodeCaptureMeta(captureMeta);
    if (metaStr) form.append('capture_meta', metaStr);

    const res = await this._request('/api/v1/auth/enroll', { method: 'POST', body: form });
    if (!this.tenantId && res?.tenant_id) this.tenantId = res.tenant_id;
    return res;
  }

  startChallenge(userId) {
    return this._request('/api/v1/auth/challenge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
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
    const q = encodeURIComponent(userId);
    return this._request(`/api/v1/auth/voiceprint/${q}`, { method: 'DELETE' });
  }

  async verifyJwt(token, { audience, expectedUserId, issuer } = {}) {
    const aud = audience || this.tenantId;
    const iss = (issuer || this.baseUrl).replace(/\/+$/, '');
    const opts = { issuer: iss, algorithms: ['ES256'] };
    if (aud) opts.audience = aud;

    try {
      const { payload } = await jwtVerify(token, this._jwks, opts);
      if (payload.verified !== true) {
        throw new VoxiraError('Token is not a verified Voxira PASS assertion.', { statusCode: 401 });
      }
      if (
        expectedUserId &&
        String(payload.sub || '').toLowerCase() !== String(expectedUserId).trim().toLowerCase()
      ) {
        throw new VoxiraError('Token subject does not match expectedUserId.', { statusCode: 403 });
      }
      return payload;
    } catch (err) {
      if (err instanceof VoxiraError) throw err;
      throw new VoxiraError(`Invalid Voxira verification_jwt: ${err.message}`, { statusCode: 401 });
    }
  }
}

/**
 * Drop-in Express middleware verifying X-Voxira-Token (or Bearer token) offline via ES256 JWKS.
 */
export function voxiraJwtMiddleware(client, { audience, headerName = 'x-voxira-token' } = {}) {
  return async function voxiraGuard(req, res, next) {
    try {
      let token = String(req.headers[headerName.toLowerCase()] || '').trim();
      if (!token) {
        const auth = String(req.headers.authorization || '');
        if (auth.toLowerCase().startsWith('bearer ')) token = auth.slice(7).trim();
      }
      if (!token) {
        return res.status(401).json({ error: `Missing ${headerName} biometric verification token.` });
      }
      req.voxira = await client.verifyJwt(token, { audience });
      return next();
    } catch (err) {
      return res.status(err.statusCode || 401).json({ error: err.message });
    }
  };
}
