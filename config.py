"""
core/config.py
===============
Centralna konfiguracja bramy ActumAI Guardrail & Security Proxy.

Wszystkie parametry są nadpisywalne przez zmienne środowiskowe / plik .env,
co pozwala trzymać sekrety (klucze API) poza repozytorium i różnicować
ustawienia między środowiskami (dev / staging / prod) bez zmiany kodu.
"""

from __future__ import annotations

from enum import Enum
from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class PIIAction(str, Enum):
    """Strategia postępowania z wykrytymi danymi wrażliwymi (PII)."""

    MASK = "mask"      # maskuj dane i przepuść zapytanie dalej
    BLOCK = "block"     # odrzuć zapytanie z błędem 400


class Settings(BaseSettings):
    """
    Ustawienia aplikacji ładowane z env / .env.
    `model_config` wyłącza wrażliwość na wielkość liter w nazwach zmiennych
    środowiskowych i ignoruje nieznane klucze zamiast rzucać wyjątkiem.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ------------------------------------------------------------------ #
    # Ogólne / metadane serwisu
    # ------------------------------------------------------------------ #
    APP_NAME: str = "ActumAI Enterprise LLM Guardrail & Security Proxy"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = Field(default="development")
    LOG_LEVEL: str = Field(default="INFO")

    # ------------------------------------------------------------------ #
    # Serwer HTTP
    # ------------------------------------------------------------------ #
    HOST: str = "0.0.0.0"
    PORT: int = 8080

    # ------------------------------------------------------------------ #
    # Upstream LLM (dowolny endpoint kompatybilny z Chat Completions)
    # ------------------------------------------------------------------ #
    UPSTREAM_LLM_URL: str = "https://api.openai.com/v1/chat/completions"
    UPSTREAM_LLM_API_KEY: str = Field(
        default="",
        description="Klucz API do upstreamowego dostawcy LLM. Nigdy nie loguj tej wartości.",
    )
    UPSTREAM_LLM_MODEL: str = "gpt-4o-mini"
    UPSTREAM_TIMEOUT_SECONDS: float = 60.0
    UPSTREAM_CONNECT_TIMEOUT_SECONDS: float = 5.0

    # ------------------------------------------------------------------ #
    # Autoryzacja klientów bramy (proste API keys, rozszerzalne o OAuth2/JWT)
    # ------------------------------------------------------------------ #
    GATEWAY_API_KEYS: list[str] = Field(
        default_factory=list,
        description="Lista kluczy API uprawnionych do wywoływania bramy. "
        "Pusta lista = autoryzacja wyłączona (tylko na potrzeby dev/demo).",
    )
    API_KEY_HEADER_NAME: str = "X-API-Key"

    # ------------------------------------------------------------------ #
    # Guardrails - PII
    # ------------------------------------------------------------------ #
    PII_DETECTION_ENABLED: bool = True
    PII_ACTION: PIIAction = PIIAction.MASK

    # ------------------------------------------------------------------ #
    # Guardrails - Prompt Injection / Jailbreak
    # ------------------------------------------------------------------ #
    INJECTION_DETECTION_ENABLED: bool = True
    INJECTION_BLOCK_THRESHOLD: float = 0.5
    # Próg [0.0-1.0] łącznego "score" heurystyk, powyżej którego zapytanie
    # jest blokowane jako podejrzewane o prompt injection / jailbreak.

    # ------------------------------------------------------------------ #
    # CORS
    # ------------------------------------------------------------------ #
    CORS_ALLOW_ORIGINS: list[str] = ["*"]

    # ------------------------------------------------------------------ #
    # Walidatory
    # ------------------------------------------------------------------ #
    @field_validator("GATEWAY_API_KEYS", mode="before")
    @classmethod
    def _split_csv_keys(cls, v: str | list[str]) -> list[str]:
        """Pozwala podać GATEWAY_API_KEYS jako CSV w zmiennej środowiskowej."""
        if isinstance(v, str):
            return [key.strip() for key in v.split(",") if key.strip()]
        return v

    @field_validator("CORS_ALLOW_ORIGINS", mode="before")
    @classmethod
    def _split_csv_origins(cls, v: str | list[str]) -> list[str]:
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return v


@lru_cache
def get_settings() -> Settings:
    """
    Zwraca singleton ustawień (cache'owany przez lru_cache).
    Użycie jako FastAPI dependency: `Depends(get_settings)`.
    """
    return Settings()


settings = get_settings()
