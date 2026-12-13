from __future__ import annotations

import functools
import hashlib
import inspect
import json
import os
from pathlib import Path
from typing import Any, BinaryIO, Callable, Optional, Sequence, Union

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
    """Raised on 401/403 API key, invalid JWT, or blocked agent-policy verdicts."""


class VoxiraActionPausedError(VoxiraError):
    """
    Raised by @voxira.guard_tool when Voxira Control pauses a high-risk AI agent
    tool call with ACTION_PENDING_BIOMETRIC_PROOF until a human approves via voice.
    """

    def __init__(self, message: str, *, decision: dict[str, Any]):
        super().__init__(message, status_code=202, payload=decision)
        self.decision = decision
        self.biometric_gate = decision.get("biometric_gate") or {}


class VoxiraValidationError(VoxiraError):
    """Raised on 409/422 validation, liveness, or conflict errors."""


class VoxiraRateLimitError(VoxiraError):
    """Raised on 429 rate-limit, quota, or account-lockout responses."""


def canonical_args_sha256(arguments: dict[str, Any]) -> str:
    canon = json.dumps(arguments or {}, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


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
        return {"X-API-Key": self.api_key, "User-Agent": "voxira-python/1.1.0"}

    def _decode_es256(
        self,
        token: str,
        *,
        audience: Optional[str] = None,
        issuer: Optional[str] = None,
    ) -> dict[str, Any]:
        aud = audience or self.tenant_id
        iss = (issuer or self.base_url).rstrip("/")
        try:
            signing_key = self._jwk_client.get_signing_key_from_jwt(token)
            return jwt.decode(
                token,
                signing_key.key,
                algorithms=["ES256"],
                audience=aud if aud else None,
                issuer=iss,
                options={"verify_aud": bool(aud)},
            )
        except Exception as exc:
            raise VoxiraAuthError(f"Invalid Voxira ES256 JWT: {exc}", status_code=401) from exc

    def verify_jwt(
        self,
        token: str,
        *,
        audience: Optional[str] = None,
        expected_user_id: Optional[str] = None,
        issuer: Optional[str] = None,
    ) -> dict[str, Any]:
        """Verifies a Voxira Verify ES256 verification_jwt offline via public JWKS."""
        payload = self._decode_es256(token, audience=audience, issuer=issuer)
        if payload.get("verified") is not True:
            raise VoxiraAuthError("Token is not a verified Voxira PASS assertion.", status_code=401)
        if expected_user_id and str(payload.get("sub", "")).lower() != expected_user_id.strip().lower():
            raise VoxiraAuthError("Token subject does not match expected user_id.", status_code=403)
        return payload

    def verify_execution_jwt(
        self,
        token: str,
        *,
        tool_name: str,
        arguments: Optional[dict[str, Any]] = None,
        audience: Optional[str] = None,
        issuer: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        Verifies a Voxira Control ES256 voxira_exec_jwt offline and enforces
        cryptographic argument binding (args_sha256) so jailbroken agents cannot
        tamper with amounts or recipients after human approval.
        """
        payload = self._decode_es256(token, audience=audience, issuer=issuer)
        if payload.get("token_use") != "voxira_agent_execution" or payload.get("approved") is not True:
            raise VoxiraAuthError("Token is not a valid Voxira agent execution token.", status_code=401)
        if str(payload.get("tool", "")).lower() != tool_name.strip().lower():
            raise VoxiraAuthError(
                f"Execution token bound to tool '{payload.get('tool')}', not '{tool_name}'.",
                status_code=403,
            )
        if arguments is not None:
            expected_hash = canonical_args_sha256(arguments)
            if payload.get("args_sha256") != expected_hash:
                raise VoxiraAuthError(
                    "Execution token argument hash mismatch (parameter tampering detected).",
                    status_code=403,
                )
        return payload


class VoxiraClient(_BaseVoxira):
    """Synchronous client for Django, Flask, scripts, and AI agent tool runners."""

    def __init__(self, api_key: Optional[str] = None, **kwargs: Any):
        super().__init__(api_key, **kwargs)
        self._client = httpx.Client(base_url=self.base_url, headers=self._headers, timeout=self.timeout)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "VoxiraClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    # ── Voxira Verify (Biometrics) ───────────────────────────────────────────
    def get_anchor_words(self, user_id: str) -> dict[str, Any]:
        return _parse_response(self._client.get("/api/v1/auth/anchor-words", params={"user_id": user_id}))

    def check_username(self, user_id: str) -> dict[str, Any]:
        return _parse_response(self._client.get("/api/v1/auth/check-username", params={"user_id": user_id}))

    def get_voiceprint_status(self, user_id: str) -> dict[str, Any]:
        return _parse_response(self._client.get(f"/api/v1/auth/status/{user_id}"))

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
        allow_overwrite: bool = False,
        capture_meta: Optional[Union[str, dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        files = [("files", _read_audio(c, f"clip_{i + 1}.wav")) for i, c in enumerate(clips)]
        data = {
            "user_id": user_id,
            "anchor_word_1": anchor_word_1.strip().upper(),
            "anchor_word_2": anchor_word_2.strip().upper(),
            "consent": "true" if consent else "false",
            "allow_overwrite": "true" if allow_overwrite else "false",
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

    # ── Voxira Shield & Control (AI Agent Firewall & Execution Gate) ─────────
    def screen_audio(
        self,
        *,
        agent_id: str = "voice_agent_default",
        audio: Optional[AudioInput] = None,
        transcript: str = "",
        capture_meta: Optional[Union[str, dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        data = {"agent_id": agent_id, "transcript": transcript}
        meta_str = _encode_capture_meta(capture_meta)
        if meta_str:
            data["capture_meta"] = meta_str
        files = {"file": _read_audio(audio, "turn.wav")} if audio is not None else None
        return _parse_response(self._client.post("/api/v1/agent/screen-audio", data=data, files=files))

    def authorize(
        self,
        *,
        tool_name: str,
        arguments: Optional[dict[str, Any]] = None,
        amount: float = 0.0,
        currency: str = "NGN",
        agent_id: str = "voice_agent_default",
        untrusted_input: bool = True,
        sensitive_data_access: bool = True,
        state_changing_action: bool = True,
        caller_transcript: str = "",
        spoof_detected: bool = False,
        capture_integrity: str = "server_upload",
        verification_jwt: str = "",
        expected_approver_id: str = "",
    ) -> dict[str, Any]:
        body = {
            "agent_id": agent_id,
            "tool_name": tool_name,
            "arguments": arguments or {},
            "amount": float(amount),
            "currency": currency.upper(),
            "untrusted_input": untrusted_input,
            "sensitive_data_access": sensitive_data_access,
            "state_changing_action": state_changing_action,
            "caller_transcript": caller_transcript,
            "spoof_detected": spoof_detected,
            "capture_integrity": capture_integrity,
            "verification_jwt": verification_jwt,
            "expected_approver_id": expected_approver_id,
        }
        return _parse_response(self._client.post("/api/v1/agent/authorize", json=body))

    def get_policy(self) -> dict[str, Any]:
        return _parse_response(self._client.get("/api/v1/agent/policy"))

    def update_policy(self, **policy_updates: Any) -> dict[str, Any]:
        return _parse_response(self._client.put("/api/v1/agent/policy", json=policy_updates))

    def get_audit_logs(self, limit: int = 40) -> dict[str, Any]:
        return _parse_response(self._client.get("/api/v1/agent/audit", params={"limit": limit}))

    def reset_circuit_breaker(self, agent_id: str) -> dict[str, Any]:
        return _parse_response(self._client.post("/api/v1/agent/circuit-breaker/reset", json={"agent_id": agent_id}))

    def guard_tool(
        self,
        *,
        tool_name: Optional[str] = None,
        agent_id: str = "voice_agent_default",
        amount_param: str = "amount",
        currency: str = "NGN",
        jwt_param: str = "voxira_jwt",
        approver_param: str = "user_id",
        sensitive_data_access: bool = True,
        state_changing_action: bool = True,
    ) -> Callable:
        """
        1-line deterministic decorator for AI agent / MCP tool functions.
        Pauses with VoxiraActionPausedError if voice biometric proof is required,
        blocks immediately on policy/injection/spoof failure, and only executes
        the wrapped function once Voxira approves.
        """
        def _decorator(fn: Callable) -> Callable:
            sig = inspect.signature(fn)
            resolved_tool = tool_name or fn.__name__

            @functools.wraps(fn)
            def _wrapper(*args: Any, **kwargs: Any) -> Any:
                v_jwt = str(kwargs.pop(jwt_param, "") or "")
                caller_txt = str(kwargs.pop("caller_transcript", "") or "")
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                arg_map = dict(bound.arguments)
                amt = float(arg_map.get(amount_param, 0.0) or 0.0)
                approver = str(arg_map.get(approver_param, "") or "")

                decision = self.authorize(
                    agent_id=agent_id,
                    tool_name=resolved_tool,
                    arguments=arg_map,
                    amount=amt,
                    currency=currency,
                    sensitive_data_access=sensitive_data_access,
                    state_changing_action=state_changing_action,
                    caller_transcript=caller_txt,
                    verification_jwt=v_jwt,
                    expected_approver_id=approver,
                )
                status = decision.get("status")
                if status == "ACTION_PENDING_BIOMETRIC_PROOF":
                    raise VoxiraActionPausedError(decision.get("message", "Biometric proof required."), decision=decision)
                if not decision.get("approved"):
                    raise VoxiraAuthError(decision.get("message", f"Tool '{resolved_tool}' blocked by Voxira."), status_code=403, payload=decision)
                return fn(*args, **kwargs)

            return _wrapper
        return _decorator


class AsyncVoxiraClient(_BaseVoxira):
    """Asynchronous client for FastAPI, Starlette, LiveKit, and async AI agent runtimes."""

    def __init__(self, api_key: Optional[str] = None, **kwargs: Any):
        super().__init__(api_key, **kwargs)
        self._client = httpx.AsyncClient(base_url=self.base_url, headers=self._headers, timeout=self.timeout)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "AsyncVoxiraClient":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.aclose()

    # ── Voxira Verify (Biometrics) ───────────────────────────────────────────
    async def get_anchor_words(self, user_id: str) -> dict[str, Any]:
        return _parse_response(await self._client.get("/api/v1/auth/anchor-words", params={"user_id": user_id}))

    async def check_username(self, user_id: str) -> dict[str, Any]:
        return _parse_response(await self._client.get("/api/v1/auth/check-username", params={"user_id": user_id}))

    async def get_voiceprint_status(self, user_id: str) -> dict[str, Any]:
        return _parse_response(await self._client.get(f"/api/v1/auth/status/{user_id}"))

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
        allow_overwrite: bool = False,
        capture_meta: Optional[Union[str, dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        files = [("files", _read_audio(c, f"clip_{i + 1}.wav")) for i, c in enumerate(clips)]
        data = {
            "user_id": user_id,
            "anchor_word_1": anchor_word_1.strip().upper(),
            "anchor_word_2": anchor_word_2.strip().upper(),
            "consent": "true" if consent else "false",
            "allow_overwrite": "true" if allow_overwrite else "false",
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

    # ── Voxira Shield & Control (AI Agent Firewall & Execution Gate) ─────────
    async def screen_audio(
        self,
        *,
        agent_id: str = "voice_agent_default",
        audio: Optional[AudioInput] = None,
        transcript: str = "",
        capture_meta: Optional[Union[str, dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        data = {"agent_id": agent_id, "transcript": transcript}
        meta_str = _encode_capture_meta(capture_meta)
        if meta_str:
            data["capture_meta"] = meta_str
        files = {"file": _read_audio(audio, "turn.wav")} if audio is not None else None
        return _parse_response(await self._client.post("/api/v1/agent/screen-audio", data=data, files=files))

    async def authorize(
        self,
        *,
        tool_name: str,
        arguments: Optional[dict[str, Any]] = None,
        amount: float = 0.0,
        currency: str = "NGN",
        agent_id: str = "voice_agent_default",
        untrusted_input: bool = True,
        sensitive_data_access: bool = True,
        state_changing_action: bool = True,
        caller_transcript: str = "",
        spoof_detected: bool = False,
        capture_integrity: str = "server_upload",
        verification_jwt: str = "",
        expected_approver_id: str = "",
    ) -> dict[str, Any]:
        body = {
            "agent_id": agent_id,
            "tool_name": tool_name,
            "arguments": arguments or {},
            "amount": float(amount),
            "currency": currency.upper(),
            "untrusted_input": untrusted_input,
            "sensitive_data_access": sensitive_data_access,
            "state_changing_action": state_changing_action,
            "caller_transcript": caller_transcript,
            "spoof_detected": spoof_detected,
            "capture_integrity": capture_integrity,
            "verification_jwt": verification_jwt,
            "expected_approver_id": expected_approver_id,
        }
        return _parse_response(await self._client.post("/api/v1/agent/authorize", json=body))

    async def get_policy(self) -> dict[str, Any]:
        return _parse_response(await self._client.get("/api/v1/agent/policy"))

    async def update_policy(self, **policy_updates: Any) -> dict[str, Any]:
        return _parse_response(await self._client.put("/api/v1/agent/policy", json=policy_updates))

    async def get_audit_logs(self, limit: int = 40) -> dict[str, Any]:
        return _parse_response(await self._client.get("/api/v1/agent/audit", params={"limit": limit}))

    async def reset_circuit_breaker(self, agent_id: str) -> dict[str, Any]:
        return _parse_response(await self._client.post("/api/v1/agent/circuit-breaker/reset", json={"agent_id": agent_id}))

    def guard_tool(
        self,
        *,
        tool_name: Optional[str] = None,
        agent_id: str = "voice_agent_default",
        amount_param: str = "amount",
        currency: str = "NGN",
        jwt_param: str = "voxira_jwt",
        approver_param: str = "user_id",
        sensitive_data_access: bool = True,
        state_changing_action: bool = True,
    ) -> Callable:
        """Async 1-line deterministic decorator for FastAPI / MCP / LiveKit agent tools."""
        def _decorator(fn: Callable) -> Callable:
            sig = inspect.signature(fn)
            resolved_tool = tool_name or fn.__name__

            @functools.wraps(fn)
            async def _wrapper(*args: Any, **kwargs: Any) -> Any:
                v_jwt = str(kwargs.pop(jwt_param, "") or "")
                caller_txt = str(kwargs.pop("caller_transcript", "") or "")
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                arg_map = dict(bound.arguments)
                amt = float(arg_map.get(amount_param, 0.0) or 0.0)
                approver = str(arg_map.get(approver_param, "") or "")

                decision = await self.authorize(
                    agent_id=agent_id,
                    tool_name=resolved_tool,
                    arguments=arg_map,
                    amount=amt,
                    currency=currency,
                    sensitive_data_access=sensitive_data_access,
                    state_changing_action=state_changing_action,
                    caller_transcript=caller_txt,
                    verification_jwt=v_jwt,
                    expected_approver_id=approver,
                )
                status = decision.get("status")
                if status == "ACTION_PENDING_BIOMETRIC_PROOF":
                    raise VoxiraActionPausedError(decision.get("message", "Biometric proof required."), decision=decision)
                if not decision.get("approved"):
                    raise VoxiraAuthError(decision.get("message", f"Tool '{resolved_tool}' blocked by Voxira."), status_code=403, payload=decision)
                if inspect.iscoroutinefunction(fn):
                    return await fn(*args, **kwargs)
                return fn(*args, **kwargs)

            return _wrapper
        return _decorator


def require_voxira_jwt(
    client: _BaseVoxira,
    *,
    audience: Optional[str] = None,
    header_name: str = "X-Voxira-Token",
):
    """FastAPI dependency enforcing an ES256 Voxira Verify login token offline."""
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


def require_voxira_exec_jwt(
    client: _BaseVoxira,
    *,
    tool_name: str,
    audience: Optional[str] = None,
    header_name: str = "X-Voxira-Exec-Token",
):
    """FastAPI dependency enforcing a 30s ES256 Voxira Control execution token offline."""
    from fastapi import HTTPException, Request

    async def _dependency(request: Request) -> dict[str, Any]:
        token = (request.headers.get(header_name) or "").strip()
        if not token:
            raise HTTPException(status_code=401, detail=f"Missing {header_name} execution token.")
        try:
            body = await request.json() if "application/json" in (request.headers.get("content-type") or "").lower() else None
            return client.verify_execution_jwt(token, tool_name=tool_name, arguments=body if isinstance(body, dict) else None, audience=audience)
        except VoxiraAuthError as exc:
            raise HTTPException(status_code=exc.status_code or 401, detail=str(exc)) from exc

    return _dependency
