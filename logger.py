"""
core/logger.py
===============
Strukturyzowane logowanie w formacie JSON (przyjazne dla ELK / Loki / Datadog),
z automatycznym wstrzykiwaniem Correlation ID / Request ID do każdego wpisu
w kontekście danego żądania HTTP.

Wzorzec: `contextvars.ContextVar` przechowuje request_id per-task (bezpieczne
dla `asyncio`, w przeciwieństwie do zmiennych globalnych czy `threading.local`
w kontekście serwera asynchronicznego).
"""

from __future__ import annotations

import json
import logging
import sys
import uuid
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any, Optional

from core.config import settings

# ContextVar przechowujący request_id bieżącego żądania. Domyślnie None -
# logi wykonywane poza kontekstem żądania (np. przy starcie aplikacji)
# będą miały request_id = None.
_request_id_ctx: ContextVar[Optional[str]] = ContextVar("request_id", default=None)


def generate_request_id() -> str:
    """Generuje nowy, unikalny identyfikator żądania (UUID4)."""
    return str(uuid.uuid4())


def set_request_id(request_id: str) -> None:
    """Ustawia request_id w bieżącym kontekście wykonania (per-task)."""
    _request_id_ctx.set(request_id)


def get_request_id() -> Optional[str]:
    """Zwraca request_id bieżącego kontekstu, jeśli ustawiony."""
    return _request_id_ctx.get()


class JSONFormatter(logging.Formatter):
    """Formatter emitujący każdy rekord logu jako pojedynczą linię JSON."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": get_request_id(),
        }

        # Dodatkowe pola przekazane przez `logger.info(..., extra={"foo": "bar"})`
        reserved = set(logging.LogRecord(
            "", 0, "", 0, "", (), None
        ).__dict__.keys()) | {"message", "asctime"}
        for key, value in record.__dict__.items():
            if key not in reserved and key not in payload:
                payload[key] = value

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=str, ensure_ascii=False)


def configure_logging() -> None:
    """
    Konfiguruje root logger aplikacji do emisji ustrukturyzowanego JSON-a
    na stdout. Wywoływana raz, przy starcie aplikacji (w `main.py`).
    """
    root_logger = logging.getLogger()
    root_logger.setLevel(settings.LOG_LEVEL)

    # Usuwamy domyślne handlery (np. te dodane przez uvicorn), by uniknąć
    # zdublowanych / niespójnie sformatowanych logów.
    root_logger.handlers.clear()

    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setFormatter(JSONFormatter())
    root_logger.addHandler(handler)

    # Ujednolicamy loggery uvicorna z resztą aplikacji.
    for uvicorn_logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uvicorn_logger = logging.getLogger(uvicorn_logger_name)
        uvicorn_logger.handlers.clear()
        uvicorn_logger.propagate = True


def get_logger(name: str) -> logging.Logger:
    """Zwraca logger o podanej nazwie (konwencja: `__name__` modułu wywołującego)."""
    return logging.getLogger(name)
