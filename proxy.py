"""
core/proxy.py
=============
Asynchroniczny klient proxy do upstreamowego LLM (dowolny endpoint
kompatybilny ze schematem OpenAI Chat Completions).

Odpowiedzialność:
  - Przekazanie zsanityzowanego (po guardrailach) zapytania do upstreamu.
  - Obsługa błędów sieciowych / timeoutów z jasnym mapowaniem na wyjątki
    domenowe, które `main.py` tłumaczy na odpowiednie kody HTTP.
  - Wsparcie dla odpowiedzi strumieniowych (Server-Sent Events) - klient
    jest async-generatorem chunków, gotowym do `StreamingResponse` FastAPI.

Klient utrzymuje pojedynczą, długożyjącą instancję `httpx.AsyncClient`
(connection pooling), tworzoną raz przy starcie aplikacji i zamykaną
przy jej wyłączeniu (patrz `main.py` -> lifespan).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, Optional

import httpx

from core.config import Settings
from core.logger import get_logger

logger = get_logger(__name__)


class UpstreamLLMError(Exception):
    """Bazowy wyjątek dla błędów komunikacji z upstreamowym LLM."""


class UpstreamTimeoutError(UpstreamLLMError):
    """Upstream nie odpowiedział w skonfigurowanym czasie."""


class UpstreamConnectionError(UpstreamLLMError):
    """Nie udało się nawiązać połączenia z upstreamem (DNS, TCP, TLS)."""


class UpstreamResponseError(UpstreamLLMError):
    """Upstream odpowiedział błędem HTTP (4xx/5xx)."""

    def __init__(self, status_code: int, body: str) -> None:
        self.status_code = status_code
        self.body = body
        super().__init__(f"Upstream LLM zwrócił błąd HTTP {status_code}: {body[:500]}")


class LLMProxyClient:
    """
    Cienki, asynchroniczny wrapper na `httpx.AsyncClient` dedykowany do
    komunikacji z upstreamowym LLM. Instancja jest reużywalna (connection
    pooling) i powinna żyć przez cały cykl życia aplikacji.
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        timeout = httpx.Timeout(
            timeout=settings.UPSTREAM_TIMEOUT_SECONDS,
            connect=settings.UPSTREAM_CONNECT_TIMEOUT_SECONDS,
        )
        self._client = httpx.AsyncClient(timeout=timeout)

    async def aclose(self) -> None:
        """Zamyka connection pool - wywoływane przy shutdownie aplikacji."""
        await self._client.aclose()

    def _build_headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._settings.UPSTREAM_LLM_API_KEY:
            headers["Authorization"] = f"Bearer {self._settings.UPSTREAM_LLM_API_KEY}"
        return headers

    def _build_payload(
        self, prompt: str, stream: bool, extra_params: Optional[dict[str, Any]] = None
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self._settings.UPSTREAM_LLM_MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "stream": stream,
        }
        if extra_params:
            payload.update(extra_params)
        return payload

    async def complete(
        self, prompt: str, extra_params: Optional[dict[str, Any]] = None
    ) -> dict[str, Any]:
        """
        Wysyła zapytanie non-streamingowe do upstreamu i zwraca sparsowany
        JSON odpowiedzi.

        Rzuca:
            UpstreamTimeoutError: przy przekroczeniu limitu czasu.
            UpstreamConnectionError: przy błędzie sieciowym/DNS/TLS.
            UpstreamResponseError: gdy upstream zwróci status >= 400.
        """
        payload = self._build_payload(prompt, stream=False, extra_params=extra_params)
        try:
            response = await self._client.post(
                self._settings.UPSTREAM_LLM_URL,
                json=payload,
                headers=self._build_headers(),
            )
        except httpx.ConnectTimeout as exc:
            raise UpstreamTimeoutError("Przekroczono limit czasu połączenia z upstreamem.") from exc
        except httpx.ReadTimeout as exc:
            raise UpstreamTimeoutError("Przekroczono limit czasu odpowiedzi upstreamu.") from exc
        except httpx.ConnectError as exc:
            raise UpstreamConnectionError(f"Nie udało się połączyć z upstreamem: {exc}") from exc
        except httpx.HTTPError as exc:
            raise UpstreamLLMError(f"Nieoczekiwany błąd komunikacji z upstreamem: {exc}") from exc

        if response.status_code >= 400:
            raise UpstreamResponseError(response.status_code, response.text)

        return response.json()

    async def stream_complete(
        self, prompt: str, extra_params: Optional[dict[str, Any]] = None
    ) -> AsyncIterator[str]:
        """
        Wysyła zapytanie streamingowe (Server-Sent Events) do upstreamu i
        asynchronicznie yielduje surowe linie `data: ...` w miarę ich
        napływania - gotowe do bezpośredniego opakowania w
        `fastapi.responses.StreamingResponse`.

        Rzuca te same wyjątki domenowe co `complete()`.
        """
        payload = self._build_payload(prompt, stream=True, extra_params=extra_params)
        try:
            async with self._client.stream(
                "POST",
                self._settings.UPSTREAM_LLM_URL,
                json=payload,
                headers=self._build_headers(),
            ) as response:
                if response.status_code >= 400:
                    error_body = await response.aread()
                    raise UpstreamResponseError(response.status_code, error_body.decode(errors="replace"))

                async for line in response.aiter_lines():
                    if not line:
                        continue
                    yield f"{line}\n"
        except httpx.ConnectTimeout as exc:
            raise UpstreamTimeoutError("Przekroczono limit czasu połączenia z upstreamem.") from exc
        except httpx.ReadTimeout as exc:
            raise UpstreamTimeoutError("Przekroczono limit czasu odpowiedzi upstreamu (stream).") from exc
        except httpx.ConnectError as exc:
            raise UpstreamConnectionError(f"Nie udało się połączyć z upstreamem: {exc}") from exc
