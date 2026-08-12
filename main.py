"""
main.py
=======
ActumAI Enterprise LLM Guardrail & Security Proxy - główna aplikacja FastAPI.

Architektura żądania POST /api/v1/chat:

    Klient
      │
      ▼
    [RequestContextMiddleware]   -> generuje/propaguje Request ID, mierzy czas
      │
      ▼
    [SecurityGuardrailMiddleware] -> PIIReducer + InjectionDetector na treści
      │                              promptu; blokuje (400) jeśli naruszenie
      ▼
    [Endpoint /api/v1/chat]      -> wysyła zsanityzowany prompt do upstreamu
      │                              przez LLMProxyClient (core/proxy.py)
      ▼
    Upstream LLM  ──────────────► Odpowiedź + raport audytu bezpieczeństwa

Uruchomienie (dev):
    uvicorn main:app --reload --host 0.0.0.0 --port 8080

Swagger UI: /docs
"""

from __future__ import annotations

import json
import time
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field

from core.config import PIIAction, Settings, get_settings
from core.logger import configure_logging, generate_request_id, get_logger, set_request_id
from core.proxy import (
    LLMProxyClient,
    UpstreamConnectionError,
    UpstreamResponseError,
    UpstreamTimeoutError,
)
from guardrails.injection import InjectionDetector, InjectionScanResult
from guardrails.pii import PIIReducer, PIIScanResult

settings: Settings = get_settings()
configure_logging()
logger = get_logger(__name__)

pii_reducer = PIIReducer()
injection_detector = InjectionDetector(block_threshold=settings.INJECTION_BLOCK_THRESHOLD)


# ------------------------------------------------------------------------ #
# Lifespan - zarządzanie zasobami (connection pool do upstreamu)
# ------------------------------------------------------------------------ #
@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(
        "Uruchamianie %s v%s w środowisku '%s'.",
        settings.APP_NAME,
        settings.APP_VERSION,
        settings.ENVIRONMENT,
    )
    app.state.proxy_client = LLMProxyClient(settings)
    yield
    await app.state.proxy_client.aclose()
    logger.info("Brama zatrzymana - połączenia z upstreamem zamknięte.")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=(
        "Lekka, wydajna brama typu Firewall dla modeli językowych. Skanuje "
        "każde zapytanie pod kątem danych wrażliwych (PII) i prób prompt "
        "injection / jailbreak, zanim trafi ono do upstreamowego LLM."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ALLOW_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ------------------------------------------------------------------------ #
# Middleware #1 - Request ID + logowanie czasu wykonania
# ------------------------------------------------------------------------ #
@app.middleware("http")
async def request_context_middleware(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    """
    Wstrzykuje Correlation ID (Request ID) do kontekstu żądania - klient
    może go dostarczyć nagłówkiem `X-Request-ID`, w przeciwnym razie brama
    generuje nowy UUID4. Wartość jest propagowana do wszystkich logów
    w obrębie żądania (via ContextVar w `core.logger`) oraz zwracana
    w nagłówku odpowiedzi.
    """
    incoming_id = request.headers.get("X-Request-ID")
    request_id = incoming_id or generate_request_id()
    set_request_id(request_id)
    request.state.request_id = request_id

    start_time = time.perf_counter()
    logger.info(
        "Żądanie przychodzące.",
        extra={"http_method": request.method, "path": request.url.path},
    )

    try:
        response = await call_next(request)
    except Exception:
        logger.exception("Nieobsłużony wyjątek podczas przetwarzania żądania.")
        raise

    duration_ms = int((time.perf_counter() - start_time) * 1000)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Response-Time-Ms"] = str(duration_ms)

    logger.info(
        "Żądanie zakończone.",
        extra={
            "http_method": request.method,
            "path": request.url.path,
            "status_code": response.status_code,
            "duration_ms": duration_ms,
        },
    )
    return response


# ------------------------------------------------------------------------ #
# Middleware #2 - Security Guardrails (PII + Prompt Injection)
# ------------------------------------------------------------------------ #
_CHAT_PATH = "/api/v1/chat"


@app.middleware("http")
async def security_guardrail_middleware(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    """
    Dla żądań POST na endpoint czatu: parsuje treść promptu, uruchamia
    guardraile (PII + prompt injection) i blokuje żądanie (HTTP 400) BEZ
    kontaktu z upstreamem, jeśli wykryto naruszenie polityki bezpieczeństwa.

    Wyniki skanowania są zapisywane w `request.state`, dzięki czemu
    endpoint nie musi powtórnie uruchamiać guardrailów - jedynie korzysta
    z już policzonego, zsanityzowanego promptu.
    """
    if request.method != "POST" or request.url.path != _CHAT_PATH:
        return await call_next(request)

    raw_body = await request.body()
    try:
        body_json: dict[str, Any] = json.loads(raw_body or b"{}")
    except json.JSONDecodeError:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "Nieprawidłowy format JSON w treści żądania."},
        )

    prompt = body_json.get("prompt", "")
    if not isinstance(prompt, str):
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "Pole 'prompt' musi być łańcuchem znaków."},
        )

    pii_result: Optional[PIIScanResult] = None
    injection_result: Optional[InjectionScanResult] = None
    sanitized_prompt = prompt

    if settings.INJECTION_DETECTION_ENABLED:
        injection_result = injection_detector.scan(prompt)
        if injection_result.is_blocked:
            logger.warning(
                "Zablokowano żądanie - wykryto próbę prompt injection.",
                extra={
                    "injection_score": injection_result.score,
                    "matched_rules": injection_result.summary(),
                },
            )
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "detail": "Żądanie odrzucone przez guardrail bezpieczeństwa: "
                    "wykryto próbę prompt injection / jailbreak.",
                    "security_audit": {
                        "injection_detected": True,
                        "injection_score": round(injection_result.score, 3),
                        "matched_rules": injection_result.summary(),
                        "pii_detected": False,
                    },
                },
            )

    if settings.PII_DETECTION_ENABLED:
        pii_result = pii_reducer.scan(prompt)
        if pii_result.has_pii and settings.PII_ACTION == PIIAction.BLOCK:
            logger.warning(
                "Zablokowano żądanie - wykryto dane wrażliwe (PII), polityka=BLOCK.",
                extra={"pii_summary": pii_result.summary()},
            )
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "detail": "Żądanie odrzucone przez guardrail bezpieczeństwa: "
                    "wykryto dane wrażliwe (PII).",
                    "security_audit": {
                        "injection_detected": False,
                        "pii_detected": True,
                        "pii_summary": pii_result.summary(),
                    },
                },
            )
        if pii_result.has_pii:
            sanitized_prompt = pii_result.sanitized_text
            logger.info(
                "Zamaskowano dane wrażliwe w promptcie (polityka=MASK).",
                extra={"pii_summary": pii_result.summary()},
            )

    # Przekazujemy wyniki guardrailów oraz zsanityzowany prompt do endpointu
    # przez `request.state`, aby uniknąć powtórnego skanowania.
    request.state.sanitized_prompt = sanitized_prompt
    request.state.pii_result = pii_result
    request.state.injection_result = injection_result

    return await call_next(request)


# ------------------------------------------------------------------------ #
# Autoryzacja (API Key)
# ------------------------------------------------------------------------ #
_api_key_header = APIKeyHeader(name=settings.API_KEY_HEADER_NAME, auto_error=False)


async def verify_api_key(api_key: Optional[str] = Depends(_api_key_header)) -> None:
    """
    Weryfikuje klucz API klienta bramy. Jeśli `GATEWAY_API_KEYS` jest puste,
    autoryzacja jest wyłączona (tryb dev/demo) - w produkcji należy zawsze
    skonfigurować co najmniej jeden klucz.
    """
    if not settings.GATEWAY_API_KEYS:
        return
    if not api_key or api_key not in settings.GATEWAY_API_KEYS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Nieprawidłowy lub brakujący klucz API.",
        )


# ------------------------------------------------------------------------ #
# Modele Pydantic
# ------------------------------------------------------------------------ #
class ChatRequest(BaseModel):
    prompt: str = Field(
        ...,
        min_length=1,
        max_length=8000,
        description="Treść zapytania użytkownika kierowana do modelu LLM.",
    )
    stream: bool = Field(
        default=False, description="Czy odpowiedź ma być strumieniowana (SSE)."
    )
    model: Optional[str] = Field(
        default=None,
        description="Opcjonalne nadpisanie modelu upstreamowego z konfiguracji.",
    )


class SecurityAudit(BaseModel):
    pii_detected: bool
    pii_summary: dict[str, int] = Field(default_factory=dict)
    injection_detected: bool
    injection_score: float = 0.0
    matched_injection_rules: list[str] = Field(default_factory=list)


class ChatResponse(BaseModel):
    response: str
    security_audit: SecurityAudit
    upstream_model: str
    latency_ms: int


class HealthResponse(BaseModel):
    status: str
    app_name: str
    version: str
    environment: str
    upstream_configured: bool


class ErrorResponse(BaseModel):
    detail: str


# ------------------------------------------------------------------------ #
# Endpoints
# ------------------------------------------------------------------------ #
@app.get("/", include_in_schema=False)
async def root() -> dict[str, str]:
    return {"message": f"{settings.APP_NAME} - zobacz /docs dla dokumentacji API."}


@app.get(
    "/health",
    response_model=HealthResponse,
    tags=["System"],
    summary="Sprawdza stan bramy oraz konfigurację upstreamu.",
)
async def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        app_name=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.ENVIRONMENT,
        upstream_configured=bool(settings.UPSTREAM_LLM_API_KEY),
    )


@app.post(
    "/api/v1/chat",
    response_model=ChatResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Żądanie zablokowane przez guardrail."},
        401: {"model": ErrorResponse, "description": "Nieprawidłowy klucz API."},
        502: {"model": ErrorResponse, "description": "Błąd komunikacji z upstreamowym LLM."},
        504: {"model": ErrorResponse, "description": "Upstream LLM nie odpowiedział na czas."},
    },
    tags=["Gateway"],
    summary="Przetwarza prompt przez guardraile i przekazuje do upstreamowego LLM.",
    dependencies=[Depends(verify_api_key)],
)
async def chat(payload: ChatRequest, request: Request) -> Any:
    """
    Punkt wejścia bramy. Guardraile (PII + injection) zostały już wykonane
    przez `security_guardrail_middleware` - tutaj korzystamy z ich wyników
    zapisanych w `request.state` oraz przekazujemy zsanityzowany prompt
    do upstreamowego LLM.
    """
    start_time = time.perf_counter()

    sanitized_prompt: str = getattr(request.state, "sanitized_prompt", payload.prompt)
    pii_result: Optional[PIIScanResult] = getattr(request.state, "pii_result", None)
    injection_result: Optional[InjectionScanResult] = getattr(
        request.state, "injection_result", None
    )

    security_audit = SecurityAudit(
        pii_detected=bool(pii_result and pii_result.has_pii),
        pii_summary=pii_result.summary() if pii_result else {},
        injection_detected=bool(injection_result and len(injection_result.matches) > 0),
        injection_score=round(injection_result.score, 3) if injection_result else 0.0,
        matched_injection_rules=injection_result.summary() if injection_result else [],
    )

    proxy_client: LLMProxyClient = request.app.state.proxy_client
    extra_params = {"model": payload.model} if payload.model else None

    if payload.stream:
        return await _stream_chat_response(
            proxy_client, sanitized_prompt, extra_params, security_audit
        )

    try:
        upstream_response = await proxy_client.complete(sanitized_prompt, extra_params)
    except UpstreamTimeoutError as exc:
        logger.error("Upstream LLM timeout.", extra={"error": str(exc)})
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Upstreamowy model językowy nie odpowiedział w wyznaczonym czasie.",
        ) from exc
    except UpstreamConnectionError as exc:
        logger.error("Błąd połączenia z upstreamem.", extra={"error": str(exc)})
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Nie udało się połączyć z upstreamowym modelem językowym.",
        ) from exc
    except UpstreamResponseError as exc:
        logger.error(
            "Upstream zwrócił błąd.",
            extra={"upstream_status": exc.status_code, "body": exc.body[:500]},
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Upstreamowy model językowy zwrócił błąd (HTTP {exc.status_code}).",
        ) from exc

    answer_text = _extract_answer_text(upstream_response)
    latency_ms = int((time.perf_counter() - start_time) * 1000)

    return ChatResponse(
        response=answer_text,
        security_audit=security_audit,
        upstream_model=payload.model or settings.UPSTREAM_LLM_MODEL,
        latency_ms=latency_ms,
    )


async def _stream_chat_response(
    proxy_client: LLMProxyClient,
    prompt: str,
    extra_params: Optional[dict[str, Any]],
    security_audit: SecurityAudit,
) -> StreamingResponse:
    """Opakowuje strumień z upstreamu w `StreamingResponse`, dołączając nagłówek audytowy."""

    async def _event_generator():
        try:
            async for chunk in proxy_client.stream_complete(prompt, extra_params):
                yield chunk
        except UpstreamTimeoutError:
            yield 'data: {"error": "upstream_timeout"}\n\n'
        except UpstreamConnectionError:
            yield 'data: {"error": "upstream_connection_error"}\n\n'
        except UpstreamResponseError as exc:
            yield f'data: {{"error": "upstream_error", "status": {exc.status_code}}}\n\n'

    response = StreamingResponse(_event_generator(), media_type="text/event-stream")
    response.headers["X-PII-Detected"] = str(security_audit.pii_detected).lower()
    response.headers["X-Injection-Detected"] = str(security_audit.injection_detected).lower()
    return response


def _extract_answer_text(upstream_response: dict[str, Any]) -> str:
    """
    Wydobywa treść odpowiedzi ze standardowego formatu OpenAI-compatible
    Chat Completions. Odporne na brak niektórych pól (np. inne API upstream).
    """
    try:
        choices = upstream_response.get("choices", [])
        if choices:
            message = choices[0].get("message", {})
            content = message.get("content")
            if content:
                return str(content)
    except (AttributeError, IndexError, KeyError, TypeError):
        pass
    return json.dumps(upstream_response, ensure_ascii=False)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host=settings.HOST, port=settings.PORT, reload=True)
