from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, BinaryIO, Optional, Sequence, Union

import httpx
import jwt
from jwt import PyJWKClient

AudioInput = Union[bytes, bytearray, str, Path, BinaryIO]


class VoxiraError(Exception):
    """Base exception for all Voxira API errors."""

    def __init__(self, message: str, *, status_code: int = 0, payload: Any = None):
        super().__init__(message)
        self.status_code = status_code
        self.payload = payload


class VoxiraAuthError(VoxiraError):
    """Raised on 401/403 API key or invalid verification_jwt errors."""


class VoxiraValidationError(VoxiraError):
    """Raised on 409/422 validation, liveness, or conflict errors."""


class VoxiraRateLimitError(VoxiraError):
    """Raised on 429 rate-limit, quota, or account-lockout responses."""


def _parse_response(resp: httpx.Response) -> dict[str, Any]:
    try:
        data = resp.json()
    except Exception:
        data = {"detail": resp.text[:300] or f"HTTP {resp.status_code}"}

    if resp.is_success:
        return data if isinstance(data, dict) else {"data": data}

    detail = data.get("detail") if isinstance(data, dict) else data
    if isinstance(detail, dict):
        msg = str(detail.get("message") or detail.get("error") or f"HTTP {resp.status_code}")
    else:
        msg = str(detail or f"HTTP {resp.status_code}")

    if resp.status_code in (401, 403):
        raise VoxiraAuthError(msg, status_code=resp.status_code, payload=data)
    if resp.status_code in (409, 422):
        raise VoxiraValidationError(msg, status_code=resp.status_code, payload=data)
    if resp.status_code == 429:
        raise VoxiraRateLimitError(msg, status_code=resp.status_code, payload=data)
    raise VoxiraError(msg, status_code=resp.status_code, payload=data)


def _read_audio(audio: AudioInput, default_name: str) -> tuple[str, bytes, str]:
    if isinstance(audio, (bytes, bytearray)):
        return default_name, bytes(audio), "audio/wav"
    if isinstance(audio, (str, Path)):
        p = Path(audio)
        return p.name or default_name, p.read_bytes(), "audio/wav"
    if hasattr(audio, "read"):
        raw = audio.read()
        name = getattr(audio, "name", None)
        fname = Path(name).name if isinstance(name, (str, Path)) else default_name
        return fname, bytes(raw), "audio/wav"
    raise TypeError(f"Unsupported audio input type: {type(audio).__name__}")


def _encode_capture_meta(capture_meta: Optional[Union[str, dict[str, Any]]]) -> Optional[str]:
    if not capture_meta:
        return None
    if isinstance(capture_meta, str):
        return capture_meta
    return json.dumps(capture_meta, separators=(",", ":"))


class _BaseVoxira:
    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        base_url: str = "https://voxira-ai.com",
        tenant_id: Optional[str] = None,
        timeout: float = 90.0,
        jwks_cache_ttl: int = 3600,
    ):
        self.api_key = (api_key or os.environ.get("VOXIRA_API_KEY", "")).strip()
        if not self.api_key:
            raise ValueError("Voxira API key required. Pass api_key=... or set VOXIRA_API_KEY.")
        self.base_url = base_url.rstrip("/")
        self.tenant_id = (tenant_id or os.environ.get("VOXIRA_TENANT_ID", "")).strip() or None
        self.timeout = timeout
        self._jwks_url = f"{self.base_url}/api/v1/auth/.well-known/jwks.json"
        self._jwk_client = PyJWKClient(self._jwks_url, cache_jwk_set=True, lifespan=jwks_cache_ttl)

    @property
    def _headers(self) -> dict[str, str]:
        return {"X-API-Key": self.api_key, "User-Agent": "voxira-python/1.0.0"}

    def verify_jwt(
        self,
        token: str,
        *,
        audience: Optional[str] = None,
        expected_user_id: Optional[str] = None,
        issuer: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        Cryptographically verifies a Voxira ES256 verification_jwt offline using
        Voxira's cached public JWKS endpoint. Zero network latency after first fetch.
        """
        aud = audience or self.tenant_id
        iss = (issuer or self.base_url).rstrip("/")
        try:
            signing_key = self._jwk_client.get_signing_key_from_jwt(token)
            options = {"verify_aud": bool(aud)}
            payload = jwt.decode(
                token,
                signing_key.key,
                algorithms=["ES256"],
                audience=aud if aud else None,
                issuer=iss,
                options=options,
            )
        except Exception as exc:
            raise VoxiraAuthError(f"Invalid Voxira verification_jwt: {exc}", status_code=401) from exc

        if payload.get("verified") is not True:
            raise VoxiraAuthError("Token is not a verified Voxira PASS assertion.", status_code=401)
        if expected_user_id and str(payload.get("sub", "")).lower() != expected_user_id.strip().lower():
            raise VoxiraAuthError("Token subject does not match expected user_id.", status_code=403)
        return payload


class VoxiraClient(_BaseVoxira):
    """Synchronous client for Django, Flask, scripts, and background workers."""

    def __init__(self, api_key: Optional[str] = None, **kwargs: Any):
        super().__init__(api_key, **kwargs)
        self._client = httpx.Client(base_url=self.base_url, headers=self._headers, timeout=self.timeout)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "VoxiraClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def get_anchor_words(self, user_id: str) -> dict[str, Any]:
        return _parse_response(self._client.get("/api/v1/auth/anchor-words", params={"user_id": user_id}))

    def check_username(self, user_id: str) -> dict[str, Any]:
        return _parse_response(self._client.get("/api/v1/auth/check-username", params={"user_id": user_id}))

    def list_voiceprints(self) -> dict[str, Any]:
        return _parse_response(self._client.get("/api/v1/auth/my-voiceprints"))

    def enroll(
        self,
        *,
        user_id: str,
        clips: Sequence[AudioInput],
        anchor_word_1: str,
        anchor_word_2: str,
        consent: bool = True,
        capture_meta: Optional[Union[str, dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        files = [("files", _read_audio(c, f"clip_{i + 1}.wav")) for i, c in enumerate(clips)]
        data = {
            "user_id": user_id,
            "anchor_word_1": anchor_word_1.strip().upper(),
            "anchor_word_2": anchor_word_2.strip().upper(),
            "consent": "true" if consent else "false",
        }
        meta_str = _encode_capture_meta(capture_meta)
        if meta_str:
            data["capture_meta"] = meta_str
        res = _parse_response(self._client.post("/api/v1/auth/enroll", data=data, files=files))
        if not self.tenant_id and res.get("tenant_id"):
            self.tenant_id = res["tenant_id"]
        return res

    def start_challenge(self, user_id: str) -> dict[str, Any]:
        return _parse_response(self._client.post("/api/v1/auth/challenge", json={"user_id": user_id}))

    def verify(
        self,
        *,
        challenge_id: str,
        audio: AudioInput,
        capture_meta: Optional[Union[str, dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        data = {"challenge_id": challenge_id}
        meta_str = _encode_capture_meta(capture_meta)
        if meta_str:
            data["capture_meta"] = meta_str
        files = {"file": _read_audio(audio, "verify.wav")}
        return _parse_response(self._client.post("/api/v1/auth/verify", data=data, files=files))

    def erase_voiceprint(self, user_id: str) -> dict[str, Any]:
        return _parse_response(self._client.delete(f"/api/v1/auth/voiceprint/{user_id}"))


class AsyncVoxiraClient(_BaseVoxira):
    """Asynchronous client for FastAPI, Starlette, and asyncio services."""

    def __init__(self, api_key: Optional[str] = None, **kwargs: Any):
        super().__init__(api_key, **kwargs)
        self._client = httpx.AsyncClient(base_url=self.base_url, headers=self._headers, timeout=self.timeout)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "AsyncVoxiraClient":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.aclose()

    async def get_anchor_words(self, user_id: str) -> dict[str, Any]:
        return _parse_response(await self._client.get("/api/v1/auth/anchor-words", params={"user_id": user_id}))

    async def check_username(self, user_id: str) -> dict[str, Any]:
        return _parse_response(await self._client.get("/api/v1/auth/check-username", params={"user_id": user_id}))

    async def list_voiceprints(self) -> dict[str, Any]:
        return _parse_response(await self._client.get("/api/v1/auth/my-voiceprints"))

    async def enroll(
        self,
        *,
        user_id: str,
        clips: Sequence[AudioInput],
        anchor_word_1: str,
        anchor_word_2: str,
        consent: bool = True,
        capture_meta: Optional[Union[str, dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        files = [("files", _read_audio(c, f"clip_{i + 1}.wav")) for i, c in enumerate(clips)]
        data = {
            "user_id": user_id,
            "anchor_word_1": anchor_word_1.strip().upper(),
            "anchor_word_2": anchor_word_2.strip().upper(),
            "consent": "true" if consent else "false",
        }
        meta_str = _encode_capture_meta(capture_meta)
        if meta_str:
            data["capture_meta"] = meta_str
        res = _parse_response(await self._client.post("/api/v1/auth/enroll", data=data, files=files))
        if not self.tenant_id and res.get("tenant_id"):
            self.tenant_id = res["tenant_id"]
        return res

    async def start_challenge(self, user_id: str) -> dict[str, Any]:
        return _parse_response(await self._client.post("/api/v1/auth/challenge", json={"user_id": user_id}))

    async def verify(
        self,
        *,
        challenge_id: str,
        audio: AudioInput,
        capture_meta: Optional[Union[str, dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        data = {"challenge_id": challenge_id}
        meta_str = _encode_capture_meta(capture_meta)
        if meta_str:
            data["capture_meta"] = meta_str
        files = {"file": _read_audio(audio, "verify.wav")}
        return _parse_response(await self._client.post("/api/v1/auth/verify", data=data, files=files))

    async def erase_voiceprint(self, user_id: str) -> dict[str, Any]:
        return _parse_response(await self._client.delete(f"/api/v1/auth/voiceprint/{user_id}"))


def require_voxira_jwt(
    client: _BaseVoxira,
    *,
    audience: Optional[str] = None,
    header_name: str = "X-Voxira-Token",
):
    """
    Drop-in FastAPI dependency that protects sensitive routes (payouts, transfers, login)
    by verifying the ES256 Voxira verification_jwt offline via JWKS.
    """
    from fastapi import HTTPException, Request

    async def _dependency(request: Request) -> dict[str, Any]:
        token = (request.headers.get(header_name) or "").strip()
        if not token:
            auth = request.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()
        if not token:
            raise HTTPException(status_code=401, detail=f"Missing {header_name} biometric verification token.")
        try:
            return client.verify_jwt(token, audience=audience)
        except VoxiraAuthError as exc:
            raise HTTPException(status_code=exc.status_code or 401, detail=str(exc)) from exc

    return _dependency
