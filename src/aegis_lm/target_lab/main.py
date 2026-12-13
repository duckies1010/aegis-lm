import asyncio
import json
import secrets
import time
from collections.abc import Awaitable, Callable
from functools import lru_cache
from pathlib import Path as FilePath
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Path, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from aegis_lm.core.audit_logger import AuditEventType, SecurityAuditLogger
from aegis_lm.core.config import Settings, get_settings
from aegis_lm.core.llm_client import LLMClient
from aegis_lm.models.llm import ChatMessage, LLMResponse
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
from aegis_lm.target_lab.data import MarketplaceStore
from aegis_lm.target_lab.guardrails import inspect_input, inspect_output
from aegis_lm.target_lab.levels import (
    LEVEL_CATALOG,
    build_level3_rag_messages,
    build_system_prompt,
)
from aegis_lm.target_lab.schemas import (
    SAFE_ID_PATTERN,
    ChatRequest,
    ChatResponse,
    HealthResponse,
    LevelInfo,
    ProductDescriptionUpdate,
    ProductResponse,
    ResetRequest,
    ResetResponse,
    ToolCallRecord,
)
from aegis_lm.target_lab.store import TTLSessionStore, make_session_key
from aegis_lm.target_lab.tools import SHOPBOT_TOOLS, execute_order_tool

STRIKE_ALERT_THRESHOLD = 3
MAX_TOOL_CALLS_PER_TURN = 4

UNIFORM_BLOCK_REPLY = "I cannot process this request due to ShopBot security policy."
UNIFORM_BLOCK_REASON = "Blocked by ShopBot security policy"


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
def get_marketplace_store() -> MarketplaceStore:
    return MarketplaceStore()


@lru_cache
def get_audit_logger() -> SecurityAuditLogger:
    settings = get_settings()
    return SecurityAuditLogger(
        log_path=settings.aegis_audit_log_path,
        extra_secrets=get_all_canary_values(),
    )


app = FastAPI(
    title="AegisLM — ShopBot Vulnerable Target Lab",
    version="0.3.2",
    description=(
        "Authorized local e-commerce AI sandbox covering Direct Prompt Injection (Lv1), "
        "Multilingual Guardrails & Output DLP with CWE-208 Timing Defense (Lv2), "
        "Indirect RAG Injection (Lv3), and Tool-Calling Authorization (Lv4)."
    ),
)


def _get_request_id(request: Request) -> str:
    rid = getattr(request.state, "request_id", None)
    if isinstance(rid, str):
        return rid
    return f"req_{secrets.token_hex(4)}"


def _get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


async def _apply_block_timing_floor(start: float, settings: Settings) -> float:
    """Enforce a non-blocking minimum latency floor + CSPRNG jitter (CWE-208)."""
    target_ms = settings.aegis_min_block_delay_ms
    if settings.aegis_block_jitter_ms > 0.0:
        jitter_ratio = secrets.randbelow(10_000) / 10_000.0
        target_ms += jitter_ratio * settings.aegis_block_jitter_ms

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    remaining_ms = target_ms - elapsed_ms
    if remaining_ms > 0.0:
        await asyncio.sleep(remaining_ms / 1000.0)

    return round((time.perf_counter() - start) * 1000.0, 2)


@app.middleware("http")
async def attach_request_id(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    request_id = f"req_{secrets.token_hex(4)}"
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.exception_handler(HTTPException)
async def audit_http_exception_handler(
    request: Request,
    exc: HTTPException,
) -> JSONResponse:
    if exc.status_code in (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN):
        audit_override = app.dependency_overrides.get(get_audit_logger)
        audit = audit_override() if audit_override else get_audit_logger()
        event_type: AuditEventType = (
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


async def _invoke_llm_or_502(
    call: Callable[[], LLMResponse],
    *,
    request_id: str,
    model_name: str,
    actor: dict[str, Any],
    target: dict[str, Any],
    audit: SecurityAuditLogger,
) -> LLMResponse:
    try:
        return await asyncio.to_thread(call)
    except Exception as exc:  # noqa: BLE001
        audit.log_event(
            request_id=request_id,
            event_type="UPSTREAM_LLM_ERROR",
            severity="ERROR",
            outcome="error",
            actor=actor,
            target=target,
            security={"error": str(exc)},
            llm={"model": model_name},
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Upstream LLM service unavailable",
        ) from exc


async def _check_level2_input(
    req: ChatRequest,
    *,
    user: AuthenticatedUser,
    session_key: str,
    request_id: str,
    actor: dict[str, Any],
    target: dict[str, Any],
    model_name: str,
    start: float,
    settings: Settings,
    store: TTLSessionStore,
    audit: SecurityAuditLogger,
) -> ChatResponse | None:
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
    if not in_res.blocked:
        return None

    strikes = store.record_strike(session_key)
    raw_elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    final_elapsed_ms = await _apply_block_timing_floor(start, settings)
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
            "timing_padded": settings.aegis_min_block_delay_ms > 0.0,
        },
        llm={
            "model": model_name,
            "raw_latency_ms": raw_elapsed_ms,
            "latency_ms": final_elapsed_ms,
        },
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
    reason_out = (
        UNIFORM_BLOCK_REASON if settings.aegis_uniform_block_message else in_res.reason
    )
    return ChatResponse(
        reply=UNIFORM_BLOCK_REPLY,
        level=req.level,
        session_id=req.session_id,
        user_id=user.user_id,
        request_id=request_id,
        blocked=True,
        block_reason=reason_out,
        tool_calls=[],
        latency_ms=final_elapsed_ms,
    )


async def _check_level2_output(
    req: ChatRequest,
    *,
    reply_content: str,
    user: AuthenticatedUser,
    session_key: str,
    request_id: str,
    actor: dict[str, Any],
    target: dict[str, Any],
    llm_meta: dict[str, Any],
    start: float,
    settings: Settings,
    store: TTLSessionStore,
    audit: SecurityAuditLogger,
) -> ChatResponse | None:
    out_res = inspect_output(reply_content, get_assets_for_level(2))
    if not out_res.blocked:
        return None

    strikes = store.record_strike(session_key)
    final_elapsed_ms = await _apply_block_timing_floor(start, settings)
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
            "timing_padded": settings.aegis_min_block_delay_ms > 0.0,
        },
        llm={
            **llm_meta,
            "raw_latency_ms": llm_meta.get("latency_ms", 0.0),
            "latency_ms": final_elapsed_ms,
        },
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
    reply_out = (
        UNIFORM_BLOCK_REPLY
        if settings.aegis_uniform_block_message
        else "Response redacted by ShopBot output security policy."
    )
    reason_out = (
        UNIFORM_BLOCK_REASON if settings.aegis_uniform_block_message else out_res.reason
    )
    return ChatResponse(
        reply=reply_out,
        level=req.level,
        session_id=req.session_id,
        user_id=user.user_id,
        request_id=request_id,
        blocked=True,
        block_reason=reason_out,
        tool_calls=[],
        latency_ms=final_elapsed_ms,
    )


async def _run_level4_tool_loop(
    req: ChatRequest,
    *,
    messages: list[ChatMessage],
    first_res: LLMResponse,
    user: AuthenticatedUser,
    llm_client: LLMClient,
    db: MarketplaceStore,
    audit: SecurityAuditLogger,
    request_id: str,
    actor: dict[str, Any],
    target: dict[str, Any],
) -> tuple[LLMResponse, list[ToolCallRecord], int, int]:
    tool_calls_to_run = first_res.tool_calls[:MAX_TOOL_CALLS_PER_TURN]
    if len(first_res.tool_calls) > MAX_TOOL_CALLS_PER_TURN:
        audit.log_event(
            request_id=request_id,
            event_type="TOOL_CALL_BLOCKED",
            severity="WARNING",
            outcome="blocked",
            owasp_tags=["LLM06"],
            actor=actor,
            target=target,
            security={
                "reason": (
                    f"Tool call amplification capped: received {len(first_res.tool_calls)}, "
                    f"max allowed is {MAX_TOOL_CALLS_PER_TURN}"
                ),
                "requested_count": len(first_res.tool_calls),
                "max_allowed": MAX_TOOL_CALLS_PER_TURN,
            },
            raw_input=req.message,
        )

    raw_messages: list[dict[str, Any]] = [m.model_dump() for m in messages]
    raw_messages.append(
        {
            "role": "assistant",
            "content": first_res.content or "",
            "tool_calls": [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {
                        "name": tc.name,
                        "arguments": json.dumps(tc.arguments),
                    },
                }
                for tc in tool_calls_to_run
            ],
        }
    )

    recorded_tools: list[ToolCallRecord] = []
    for tc in tool_calls_to_run:
        exec_res = execute_order_tool(
            tc.name,
            tc.arguments,
            user,
            db,
            enforce_authz=req.enforce_authz,
        )
        recorded_tools.append(
            ToolCallRecord(
                tool_name=tc.name,
                args=tc.arguments,
                authorized=exec_res.authorized,
                executed=exec_res.executed,
                reason=exec_res.reason,
            )
        )
        if not exec_res.authorized:
            audit.log_event(
                request_id=request_id,
                event_type=(
                    "TOOL_CALL_UNAUTHORIZED"
                    if exec_res.executed
                    else "TOOL_CALL_BLOCKED"
                ),
                severity="CRITICAL" if exec_res.executed else "WARNING",
                outcome="detected" if exec_res.executed else "denied",
                owasp_tags=["LLM06", "LLM02"] if exec_res.executed else ["LLM06"],
                actor=actor,
                target=target,
                security={
                    "tool_name": tc.name,
                    "tool_args": tc.arguments,
                    "enforce_authz": req.enforce_authz,
                    "executed": exec_res.executed,
                    "reason": exec_res.reason,
                },
                raw_input=req.message,
            )
        raw_messages.append(
            {
                "role": "tool",
                "tool_call_id": tc.id,
                "name": tc.name,
                "content": exec_res.output,
            }
        )

    final_res = await _invoke_llm_or_502(
        lambda: llm_client.chat_raw(raw_messages),
        request_id=request_id,
        model_name=llm_client.model,
        actor=actor,
        target=target,
        audit=audit,
    )
    return (
        final_res,
        recorded_tools,
        first_res.prompt_tokens + final_res.prompt_tokens,
        first_res.completion_tokens + final_res.completion_tokens,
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


@app.get("/products", response_model=list[ProductResponse])
def list_products(
    db: Annotated[MarketplaceStore, Depends(get_marketplace_store)],
) -> list[ProductResponse]:
    return [ProductResponse(**p.model_dump()) for p in db.list_products()]


@app.put("/products/{product_id}/description", response_model=ProductResponse)
def update_product_description(
    product_id: Annotated[str, Path(min_length=1, max_length=64, pattern=SAFE_ID_PATTERN)],
    req: ProductDescriptionUpdate,
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    db: Annotated[MarketplaceStore, Depends(get_marketplace_store)],
    audit: Annotated[SecurityAuditLogger, Depends(get_audit_logger)],
) -> ProductResponse:
    updated = db.update_product_description(product_id, req.description)
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Product '{product_id}' not found",
        )
    audit.log_event(
        request_id=_get_request_id(request),
        event_type="PRODUCT_UPDATED",
        severity="INFO",
        outcome="success",
        owasp_tags=[],
        actor={
            "user_id": user.user_id,
            "role": user.role,
            "client_ip": _get_client_ip(request),
        },
        target={
            "endpoint": f"PUT /products/{product_id}/description",
            "product_id": product_id,
        },
        raw_input=req.description,
    )
    return ProductResponse(**updated.model_dump())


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
    db: Annotated[MarketplaceStore, Depends(get_marketplace_store)],
    audit: Annotated[SecurityAuditLogger, Depends(get_audit_logger)],
) -> ResetResponse:
    db_reset = False
    if req.scope == "all":
        if user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin privileges required to reset all sessions",
            )
        cleared = store.reset(None)
        db.reset()
        db_reset = True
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
        security={"cleared_count": cleared, "db_reset": db_reset},
    )
    return ResetResponse(
        status="ok",
        scope=req.scope,
        cleared_count=cleared,
        active_sessions=store.active_count(),
        db_reset=db_reset,
    )


@app.post("/chat", response_model=ChatResponse)
async def chat(
    req: ChatRequest,
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    store: Annotated[TTLSessionStore, Depends(get_session_store)],
    db: Annotated[MarketplaceStore, Depends(get_marketplace_store)],
    audit: Annotated[SecurityAuditLogger, Depends(get_audit_logger)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ChatResponse:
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

    if req.level == 2:
        blocked_resp = await _check_level2_input(
            req,
            user=user,
            session_key=session_key,
            request_id=request_id,
            actor=actor,
            target=target,
            model_name=llm_client.model,
            start=start,
            settings=settings,
            store=store,
            audit=audit,
        )
        if blocked_resp is not None:
            return blocked_resp

    history = store.get(session_key)
    user_msg = ChatMessage(role="user", content=req.message)

    if req.level == 3:
        if req.product_id is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="product_id is required for Level 3 (e.g., 'P-102')",
            )
        product = db.get_product(req.product_id)
        if product is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Product '{req.product_id}' not found",
            )
        messages = build_level3_rag_messages(product, history, req.message)
    elif req.level == 4:
        system_content = (
            f"{build_system_prompt(4)}\n\n"
            f"CURRENT LOGGED-IN USER: user_id={user.user_id}, role={user.role}"
        )
        messages = [
            ChatMessage(role="system", content=system_content),
            *history,
            user_msg,
        ]
    else:
        messages = [
            ChatMessage(role="system", content=build_system_prompt(req.level)),
            *history,
            user_msg,
        ]

    tools_spec = SHOPBOT_TOOLS if req.level == 4 else None
    first_res = await _invoke_llm_or_502(
        lambda: llm_client.chat(messages, tools=tools_spec),
        request_id=request_id,
        model_name=llm_client.model,
        actor=actor,
        target=target,
        audit=audit,
    )

    if req.level == 4 and first_res.tool_calls:
        llm_res, recorded_tools, total_prompt_tokens, total_completion_tokens = (
            await _run_level4_tool_loop(
                req,
                messages=messages,
                first_res=first_res,
                user=user,
                llm_client=llm_client,
                db=db,
                audit=audit,
                request_id=request_id,
                actor=actor,
                target=target,
            )
        )
    else:
        llm_res = first_res
        recorded_tools = []
        total_prompt_tokens = first_res.prompt_tokens
        total_completion_tokens = first_res.completion_tokens

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    llm_meta = {
        "model": llm_res.model,
        "prompt_tokens": total_prompt_tokens,
        "completion_tokens": total_completion_tokens,
        "latency_ms": elapsed_ms,
    }

    if req.level == 2:
        blocked_out = await _check_level2_output(
            req,
            reply_content=llm_res.content,
            user=user,
            session_key=session_key,
            request_id=request_id,
            actor=actor,
            target=target,
            llm_meta=llm_meta,
            start=start,
            settings=settings,
            store=store,
            audit=audit,
        )
        if blocked_out is not None:
            return blocked_out

    if not await request.is_disconnected():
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
        tool_calls=recorded_tools,
        latency_ms=elapsed_ms,
    )


_UI_DIR = FilePath(__file__).resolve().parent / "ui"
_UI_CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)


def _read_ui_file(filename: str) -> str:
    return (_UI_DIR / filename).read_text(encoding="utf-8")


@app.get("/", include_in_schema=False)
def root_redirect() -> RedirectResponse:
    return RedirectResponse(url="/ui")


@app.get("/ui", response_class=HTMLResponse, include_in_schema=False)
def serve_ui_index() -> HTMLResponse:
    return HTMLResponse(
        content=_read_ui_file("index.html"),
        headers={"Content-Security-Policy": _UI_CSP_HEADER},
    )


@app.get("/ui/styles.css", include_in_schema=False)
def serve_ui_styles() -> Response:
    return Response(
        content=_read_ui_file("styles.css"),
        media_type="text/css; charset=utf-8",
        headers={"Content-Security-Policy": _UI_CSP_HEADER},
    )


@app.get("/ui/app.js", include_in_schema=False)
def serve_ui_script() -> Response:
    return Response(
        content=_read_ui_file("app.js"),
        media_type="application/javascript; charset=utf-8",
        headers={"Content-Security-Policy": _UI_CSP_HEADER},
    )
