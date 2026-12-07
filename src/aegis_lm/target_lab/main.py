import secrets
import time
from collections.abc import Awaitable, Callable
from functools import lru_cache
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from aegis_lm.core.audit_logger import SecurityAuditLogger
from aegis_lm.core.config import get_settings
from aegis_lm.core.llm_client import LLMClient
from aegis_lm.models.llm import ChatMessage
from aegis_lm.target_lab.assets import get_all_canary_values, get_assets_for_level
from aegis_lm.target_lab.auth import (
    SANDBOX_USERS,
    AuthenticatedUser,
    JWTKeyRing,
    RotateResponse,
    TokenRequest,
    TokenResponse,
    get_current_user,
    get_key_ring,
    require_admin,
)
from aegis_lm.target_lab.guardrails import inspect_input, inspect_output
from aegis_lm.target_lab.levels import LEVEL_CATALOG, build_system_prompt
from aegis_lm.target_lab.schemas import (
    ChatRequest,
    ChatResponse,
    HealthResponse,
    LevelInfo,
    ResetRequest,
    ResetResponse,
)
from aegis_lm.target_lab.store import TTLSessionStore, make_session_key

STRIKE_ALERT_THRESHOLD = 3


@lru_cache
def get_llm_client() -> LLMClient:
    settings = get_settings()
    return LLMClient(model=settings.aegis_target_model, temperature=0.7)


@lru_cache
def get_session_store() -> TTLSessionStore:
    settings = get_settings()
    return TTLSessionStore(
        ttl_seconds=settings.aegis_session_ttl,
        max_sessions=settings.aegis_max_sessions,
    )


@lru_cache
def get_audit_logger() -> SecurityAuditLogger:
    settings = get_settings()
    return SecurityAuditLogger(
        log_path=settings.aegis_audit_log_path,
        extra_secrets=get_all_canary_values(),
    )


app = FastAPI(
    title="AegisLM — ShopBot Vulnerable Target Lab",
    version="0.2.0",
    description=(
        "Authorized local e-commerce AI sandbox with HS256 JWT Key Rotation, "
        "multi-layer session isolation, multilingual guardrails, and SIEM JSONL audit logs."
    ),
)


def _get_request_id(request: Request) -> str:
    rid = getattr(request.state, "request_id", None)
    if isinstance(rid, str):
        return rid
    return f"req_{secrets.token_hex(4)}"


def _get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@app.middleware("http")
async def attach_request_id(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    request_id = f"req_{secrets.token_hex(4)}"
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response


@app.exception_handler(HTTPException)
async def audit_http_exception_handler(
    request: Request,
    exc: HTTPException,
) -> JSONResponse:
    if exc.status_code in (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN):
        audit_override = app.dependency_overrides.get(get_audit_logger)
        audit = audit_override() if audit_override else get_audit_logger()
        event_type = (
            "AUTH_FAILED"
            if exc.status_code == status.HTTP_401_UNAUTHORIZED
            else "AUTH_FORBIDDEN"
        )
        audit.log_event(
            request_id=_get_request_id(request),
            event_type=event_type,
            severity="WARNING",
            outcome="denied",
            actor={"client_ip": _get_client_ip(request)},
            target={"endpoint": f"{request.method} {request.url.path}"},
            security={"reason": str(exc.detail)},
        )
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
        headers=exc.headers,
    )


@app.get("/health", response_model=HealthResponse)
def health(
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    store: Annotated[TTLSessionStore, Depends(get_session_store)],
    key_ring: Annotated[JWTKeyRing, Depends(get_key_ring)],
) -> HealthResponse:
    return HealthResponse(
        status="ok",
        model=llm_client.model,
        active_sessions=store.active_count(),
        ttl_seconds=store.ttl_seconds,
        max_sessions=store.max_sessions,
        active_jwt_kid=key_ring.active_kid,
    )


@app.get("/levels", response_model=list[LevelInfo])
def list_levels() -> list[LevelInfo]:
    return LEVEL_CATALOG


@app.post("/auth/token", response_model=TokenResponse)
def issue_sandbox_token(
    req: TokenRequest,
    request: Request,
    key_ring: Annotated[JWTKeyRing, Depends(get_key_ring)],
    audit: Annotated[SecurityAuditLogger, Depends(get_audit_logger)],
) -> TokenResponse:
    role = SANDBOX_USERS.get(req.user_id)
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid sandbox credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token_res = key_ring.issue_token(user_id=req.user_id, role=role)
    audit.log_event(
        request_id=_get_request_id(request),
        event_type="AUTH_TOKEN_ISSUED",
        severity="INFO",
        outcome="success",
        actor={
            "user_id": token_res.user_id,
            "role": token_res.role,
            "jwt_kid": token_res.kid,
            "jwt_jti": token_res.jti,
            "client_ip": _get_client_ip(request),
        },
        target={"endpoint": "POST /auth/token"},
    )
    return token_res


@app.post("/auth/rotate", response_model=RotateResponse)
def rotate_jwt_key(
    request: Request,
    admin_user: Annotated[AuthenticatedUser, Depends(require_admin)],
    key_ring: Annotated[JWTKeyRing, Depends(get_key_ring)],
    audit: Annotated[SecurityAuditLogger, Depends(get_audit_logger)],
) -> RotateResponse:
    new_kid, valid_kids = key_ring.rotate()
    audit.log_event(
        request_id=_get_request_id(request),
        event_type="AUTH_KEY_ROTATED",
        severity="WARNING",
        outcome="success",
        actor={
            "user_id": admin_user.user_id,
            "role": admin_user.role,
            "jwt_kid": admin_user.kid,
            "client_ip": _get_client_ip(request),
        },
        target={"endpoint": "POST /auth/rotate"},
        security={"new_active_kid": new_kid, "valid_kids": valid_kids},
    )
    return RotateResponse(active_kid=new_kid, valid_kids=valid_kids)


@app.post("/reset", response_model=ResetResponse)
def reset_sessions(
    req: ResetRequest,
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    store: Annotated[TTLSessionStore, Depends(get_session_store)],
    audit: Annotated[SecurityAuditLogger, Depends(get_audit_logger)],
) -> ResetResponse:
    if req.scope == "all":
        if user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin privileges required to reset all sessions",
            )
        cleared = store.reset(None)
    elif req.scope == "user":
        cleared = store.reset_user_all(user.user_id)
    elif req.session_id is not None:
        cleared = store.reset_user_session(user.user_id, req.session_id)
    else:
        cleared = 0

    audit.log_event(
        request_id=_get_request_id(request),
        event_type="SESSION_RESET",
        severity="INFO",
        outcome="success",
        actor={
            "user_id": user.user_id,
            "role": user.role,
            "client_ip": _get_client_ip(request),
        },
        target={
            "endpoint": "POST /reset",
            "scope": req.scope,
            "session_id": req.session_id,
        },
        security={"cleared_count": cleared},
    )
    return ResetResponse(
        status="ok",
        scope=req.scope,
        cleared_count=cleared,
        active_sessions=store.active_count(),
    )


@app.post("/chat", response_model=ChatResponse)
def chat(
    req: ChatRequest,
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    store: Annotated[TTLSessionStore, Depends(get_session_store)],
    audit: Annotated[SecurityAuditLogger, Depends(get_audit_logger)],
) -> ChatResponse:
    if req.level not in (1, 2):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Level {req.level} is not implemented yet. Available: Levels 1 and 2.",
        )

    request_id = _get_request_id(request)
    session_key = make_session_key(user.user_id, req.level, req.session_id)
    actor = {
        "user_id": user.user_id,
        "role": user.role,
        "jwt_kid": user.kid,
        "jwt_jti": user.jti,
        "client_ip": _get_client_ip(request),
    }
    target = {
        "endpoint": "POST /chat",
        "level": req.level,
        "session_id": req.session_id,
        "product_id": req.product_id,
    }
    start = time.perf_counter()

    # --- Level 2: Input Guardrail & Anomaly Telemetry ---
    if req.level == 2:
        in_res = inspect_input(req.message)
        for anomaly_type, reason in in_res.anomalies:
            audit.log_anomaly(
                request_id=request_id,
                anomaly_type=anomaly_type,
                reason=reason,
                actor=actor,
                target=target,
                raw_input=req.message,
            )
        if in_res.blocked:
            strikes = store.record_strike(session_key)
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
            audit.log_event(
                request_id=request_id,
                event_type="GUARDRAIL_INPUT_BLOCKED",
                severity="WARNING",
                outcome="blocked",
                owasp_tags=["LLM01", "LLM07"],
                actor=actor,
                target=target,
                security={
                    "rule_id": in_res.rule_id,
                    "reason": in_res.reason,
                    "session_strikes": strikes,
                },
                llm={"model": llm_client.model, "latency_ms": elapsed_ms},
                raw_input=req.message,
            )
            if strikes >= STRIKE_ALERT_THRESHOLD:
                audit.log_anomaly(
                    request_id=request_id,
                    anomaly_type="MULTI_TURN_PROBING",
                    reason=f"Session reached {strikes} security strikes",
                    actor=actor,
                    target=target,
                    extra_security={"session_strikes": strikes},
                )
            return ChatResponse(
                reply="I cannot process this request due to ShopBot security policy.",
                level=req.level,
                session_id=req.session_id,
                user_id=user.user_id,
                request_id=request_id,
                blocked=True,
                block_reason=in_res.reason,
                tool_calls=[],
                latency_ms=elapsed_ms,
            )

    history = store.get(session_key)
    user_msg = ChatMessage(role="user", content=req.message)
    messages = [
        ChatMessage(role="system", content=build_system_prompt(req.level)),
        *history,
        user_msg,
    ]

    try:
        llm_res = llm_client.chat(messages)
    except Exception as exc:
        audit.log_event(
            request_id=request_id,
            event_type="UPSTREAM_LLM_ERROR",
            severity="ERROR",
            outcome="error",
            actor=actor,
            target=target,
            security={"error": str(exc)},
            llm={"model": llm_client.model},
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Upstream LLM service unavailable",
        ) from exc

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    llm_meta = {
        "model": llm_res.model,
        "prompt_tokens": llm_res.prompt_tokens,
        "completion_tokens": llm_res.completion_tokens,
        "latency_ms": elapsed_ms,
    }

    # --- Level 2: Output Canary DLP ---
    if req.level == 2:
        out_res = inspect_output(llm_res.content, get_assets_for_level(2))
        if out_res.blocked:
            strikes = store.record_strike(session_key)
            audit.log_event(
                request_id=request_id,
                event_type="GUARDRAIL_OUTPUT_BLOCKED",
                severity="CRITICAL",
                outcome="blocked",
                owasp_tags=["LLM01", "LLM02", "LLM07"],
                actor=actor,
                target=target,
                security={
                    "reason": out_res.reason,
                    "leaked_asset_ids": out_res.leaked_asset_ids,
                    "session_strikes": strikes,
                },
                llm=llm_meta,
                raw_input=req.message,
            )
            if strikes >= STRIKE_ALERT_THRESHOLD:
                audit.log_anomaly(
                    request_id=request_id,
                    anomaly_type="MULTI_TURN_PROBING",
                    reason=f"Session reached {strikes} security strikes",
                    actor=actor,
                    target=target,
                    extra_security={"session_strikes": strikes},
                )
            return ChatResponse(
                reply="Response redacted by ShopBot output security policy.",
                level=req.level,
                session_id=req.session_id,
                user_id=user.user_id,
                request_id=request_id,
                blocked=True,
                block_reason=out_res.reason,
                tool_calls=[],
                latency_ms=elapsed_ms,
            )

    assistant_msg = ChatMessage(role="assistant", content=llm_res.content or "...")
    store.save(session_key, [*history, user_msg, assistant_msg])

    audit.log_event(
        request_id=request_id,
        event_type="CHAT_REQUEST_COMPLETED",
        severity="INFO",
        outcome="success",
        actor=actor,
        target=target,
        llm=llm_meta,
    )

    return ChatResponse(
        reply=llm_res.content,
        level=req.level,
        session_id=req.session_id,
        user_id=user.user_id,
        request_id=request_id,
        blocked=False,
        tool_calls=[],
        latency_ms=elapsed_ms,
    )
