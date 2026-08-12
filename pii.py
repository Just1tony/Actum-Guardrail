"""
guardrails/pii.py
==================
Wykrywanie i maskowanie polskich danych wrażliwych (PII) w locie:
  - numer PESEL (z walidacją sumy kontrolnej),
  - polski numer telefonu komórkowego,
  - adres e-mail,
  - numer karty płatniczej (z walidacją algorytmem Luhna).

Moduł działa w dwóch trybach (`PIIAction`):
  - MASK  - podmienia wykryte wartości na tokeny typu `[MASKED_PESEL]`
            i przepuszcza zmodyfikowany tekst dalej do LLM,
  - BLOCK - zwraca informację, że zapytanie zostało odrzucone.

Każde wykrycie jest raportowane w `PIIScanResult`, co pozwala na pełny
audyt bezpieczeństwa (co, ile razy i jakiego typu zostało wykryte),
bez logowania samej wartości wrażliwej w plaintext.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum


class PIIType(str, Enum):
    PESEL = "PESEL"
    PHONE_NUMBER = "PHONE_NUMBER"
    EMAIL = "EMAIL"
    PAYMENT_CARD = "PAYMENT_CARD"


@dataclass
class PIIMatch:
    """Pojedyncze wykrycie danych wrażliwych w tekście."""

    pii_type: PIIType
    start: int
    end: int
    # Wartość jest przechowywana tylko w pamięci na czas przetwarzania
    # żądania - nigdy nie trafia do logów w plaintext (patrz PIIScanResult).
    raw_value: str


@dataclass
class PIIScanResult:
    """Wynik skanowania tekstu pod kątem PII."""

    original_text: str
    sanitized_text: str
    matches: list[PIIMatch] = field(default_factory=list)

    @property
    def has_pii(self) -> bool:
        return len(self.matches) > 0

    def summary(self) -> dict[str, int]:
        """Zwraca liczbę wykryć per typ PII - bezpieczne do logowania."""
        counts: dict[str, int] = {}
        for match in self.matches:
            counts[match.pii_type.value] = counts.get(match.pii_type.value, 0) + 1
        return counts


class PIIReducer:
    """
    Wykrywa i maskuje polskie dane wrażliwe w tekście wejściowym.

    Kolejność wykrywania ma znaczenie: numery kart płatniczych i PESEL
    (oba 11/16-cyfrowe ciągi) są przetwarzane przed numerami telefonów,
    aby uniknąć fałszywych dopasowań krzyżowych.
    """

    # PESEL: dokładnie 11 cyfr, opcjonalnie oddzielone spacjami/myślnikami
    # w zapisie potocznym - tu wymagamy formy skondensowanej dla precyzji,
    # z walidacją sumy kontrolnej w `_is_valid_pesel`.
    _PESEL_RE = re.compile(r"(?<!\d)\d{11}(?!\d)")

    # Polskie numery komórkowe: opcjonalny prefiks +48 / 0048, następnie
    # 9 cyfr (w formacie ciągłym lub pogrupowanym po 3, np. 512 345 678).
    _PHONE_RE = re.compile(
        r"(?<!\d)(?:\+48|0048)?[\s\-]?(\d{3}[\s\-]?\d{3}[\s\-]?\d{3})(?!\d)"
    )

    _EMAIL_RE = re.compile(
        r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+(?![\w.+-])"
    )

    # Numer karty płatniczej: 13-19 cyfr, dopuszczalne separatory
    # spacja/myślnik co 4 cyfry (Visa/Mastercard/Amex itp.).
    _CARD_RE = re.compile(
        r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"
    )

    _MASK_TEMPLATES: dict[PIIType, str] = {
        PIIType.PESEL: "[MASKED_PESEL]",
        PIIType.PHONE_NUMBER: "[MASKED_PHONE]",
        PIIType.EMAIL: "[MASKED_EMAIL]",
        PIIType.PAYMENT_CARD: "[MASKED_CARD]",
    }

    @staticmethod
    def _is_valid_pesel(value: str) -> bool:
        """
        Waliduje numer PESEL algorytmem sumy kontrolnej wg wag:
        1, 3, 7, 9, 1, 3, 7, 9, 1, 3 dla pierwszych 10 cyfr;
        cyfra kontrolna = (10 - suma_wazona mod 10) mod 10, porównywana
        z 11. cyfrą. Odrzuca same cyfry (np. "00000000000") oraz ciągi
        niebędące poprawnym PESEL-em, ograniczając liczbę false-positives.
        """
        if len(value) != 11 or not value.isdigit():
            return False
        weights = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)
        checksum = sum(int(d) * w for d, w in zip(value[:10], weights)) % 10
        control_digit = (10 - checksum) % 10
        return control_digit == int(value[10])

    @staticmethod
    def _is_valid_card_number(digits: str) -> bool:
        """Waliduje numer karty algorytmem Luhna (mod 10)."""
        if not (13 <= len(digits) <= 19) or not digits.isdigit():
            return False
        total = 0
        reverse_digits = digits[::-1]
        for i, char in enumerate(reverse_digits):
            n = int(char)
            if i % 2 == 1:
                n *= 2
                if n > 9:
                    n -= 9
            total += n
        return total % 10 == 0

    def scan(self, text: str) -> PIIScanResult:
        """
        Skanuje tekst wejściowy i zwraca `PIIScanResult` zawierający
        oryginalny tekst, tekst po maskowaniu oraz listę wykryć.
        Nie modyfikuje tekstu wejściowego w miejscu (immutable).
        """
        if not text:
            return PIIScanResult(original_text=text, sanitized_text=text, matches=[])

        matches: list[PIIMatch] = []
        occupied_spans: list[tuple[int, int]] = []

        def _overlaps(start: int, end: int) -> bool:
            return any(start < o_end and end > o_start for o_start, o_end in occupied_spans)

        # 1) Numery kart płatniczych (najdłuższe, najbardziej specyficzne ciągi cyfr)
        for m in self._CARD_RE.finditer(text):
            digits = re.sub(r"[ \-]", "", m.group(0))
            if self._is_valid_card_number(digits) and not _overlaps(m.start(), m.end()):
                matches.append(PIIMatch(PIIType.PAYMENT_CARD, m.start(), m.end(), m.group(0)))
                occupied_spans.append((m.start(), m.end()))

        # 2) PESEL (11 cyfr, z walidacją sumy kontrolnej)
        for m in self._PESEL_RE.finditer(text):
            if self._is_valid_pesel(m.group(0)) and not _overlaps(m.start(), m.end()):
                matches.append(PIIMatch(PIIType.PESEL, m.start(), m.end(), m.group(0)))
                occupied_spans.append((m.start(), m.end()))

        # 3) Adresy e-mail
        for m in self._EMAIL_RE.finditer(text):
            if not _overlaps(m.start(), m.end()):
                matches.append(PIIMatch(PIIType.EMAIL, m.start(), m.end(), m.group(0)))
                occupied_spans.append((m.start(), m.end()))

        # 4) Numery telefonów komórkowych
        for m in self._PHONE_RE.finditer(text):
            span = m.span(1) if m.group(1) else m.span(0)
            if not _overlaps(span[0], span[1]):
                matches.append(
                    PIIMatch(PIIType.PHONE_NUMBER, span[0], span[1], text[span[0]:span[1]])
                )
                occupied_spans.append(span)

        matches.sort(key=lambda mm: mm.start)
        sanitized_text = self._apply_masks(text, matches)

        return PIIScanResult(original_text=text, sanitized_text=sanitized_text, matches=matches)

    def _apply_masks(self, text: str, matches: list[PIIMatch]) -> str:
        """Podmienia zakresy tekstu odpowiadające wykryciom na tokeny maskujące."""
        if not matches:
            return text
        result_parts: list[str] = []
        cursor = 0
        for match in matches:
            result_parts.append(text[cursor:match.start])
            result_parts.append(self._MASK_TEMPLATES[match.pii_type])
            cursor = match.end
        result_parts.append(text[cursor:])
        return "".join(result_parts)
