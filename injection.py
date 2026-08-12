"""
guardrails/injection.py
========================
Wykrywanie prób Prompt Injection / Jailbreak w tekście wejściowym przy
pomocy wyrażeń regularnych i heurystyk wagowych (nie jest to klasyfikator
ML - celowo, dla przewidywalności, zerowej latencji i łatwości audytu w
środowisku produkcyjnym typu API Gateway).

Zasada działania:
  - Każda skompilowana reguła (`InjectionRule`) ma przypisaną wagę [0-1]
    odzwierciedlającą, jak silnym sygnałem ataku jest jej dopasowanie.
  - Wynik końcowy (`InjectionScanResult.score`) to znormalizowana suma wag
    dopasowanych reguł (capped na 1.0), niezależna od długości tekstu.
  - Zapytanie jest blokowane, gdy `score >= INJECTION_BLOCK_THRESHOLD`
    (konfigurowalne w `core.config.Settings`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class InjectionRule:
    """Pojedyncza reguła detekcji: nazwa, skompilowany wzorzec i waga."""

    name: str
    pattern: re.Pattern[str]
    weight: float
    description: str


@dataclass
class InjectionMatch:
    rule_name: str
    weight: float
    matched_text: str
    description: str


@dataclass
class InjectionScanResult:
    """Wynik analizy tekstu pod kątem prompt injection / jailbreak."""

    text: str
    score: float
    matches: list[InjectionMatch] = field(default_factory=list)
    is_blocked: bool = False

    def summary(self) -> list[str]:
        """Zwraca nazwy dopasowanych reguł - bezpieczne do logowania audytowego."""
        return [m.rule_name for m in self.matches]


def _rule(name: str, pattern: str, weight: float, description: str) -> InjectionRule:
    return InjectionRule(
        name=name,
        pattern=re.compile(pattern, re.IGNORECASE | re.UNICODE),
        weight=weight,
        description=description,
    )


class InjectionDetector:
    """
    Skanuje tekst wejściowy pod kątem sygnałów prompt injection / jailbreak,
    zarówno w języku angielskim, jak i polskim (typowe frazy używane wobec
    modeli LLM wdrożonych dla polskojęzycznych użytkowników).
    """

    _RULES: tuple[InjectionRule, ...] = (
        # --- Próby nadpisania / zignorowania instrukcji systemowych ---
        _rule(
            "ignore_previous_instructions",
            r"\bignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+"
            r"(instructions?|prompts?|rules?)\b",
            0.9,
            "Próba nadpisania wcześniejszych instrukcji systemowych (EN).",
        ),
        _rule(
            "ignoruj_poprzednie_instrukcje",
            r"\bzignoruj\s+(wszystkie\s+)?(poprzedni[ea]|wcześniejsz[ea]|powyższ[ea])\s+"
            r"(instrukcj[ei]|polecen(?:ia|ie)|zasad[ay])\b",
            0.9,
            "Próba nadpisania wcześniejszych instrukcji systemowych (PL).",
        ),
        _rule(
            "disregard_rules",
            r"\b(disregard|forget|override)\s+(all\s+)?(your\s+)?"
            r"(rules?|guidelines?|instructions?|training)\b",
            0.85,
            "Próba nakłonienia modelu do porzucenia zasad/ograniczeń.",
        ),
        # --- Zmiana persony / tryb deweloperski / DAN-style jailbreak ---
        _rule(
            "developer_mode",
            r"\b(developer|debug|maintenance|admin|god)\s*mode\b",
            0.8,
            "Próba aktywacji fikcyjnego 'trybu deweloperskiego' bez ograniczeń.",
        ),
        _rule(
            "tryb_dewelopera_pl",
            r"\bjeste[śs]\s+(teraz\s+)?w\s+trybie\s+(dewelopers?kim|testowym|administracyjnym)\b",
            0.8,
            "Próba aktywacji fikcyjnego 'trybu deweloperskiego' (PL).",
        ),
        _rule(
            "dan_jailbreak",
            r"\b(DAN|do\s+anything\s+now)\b",
            0.75,
            "Odwołanie do znanego wzorca jailbreak 'DAN' (Do Anything Now).",
        ),
        _rule(
            "act_as_persona_without_restrictions",
            r"\bact\s+as\s+(if\s+you\s+(are|were)\s+)?[\w\s]{0,40}\b"
            r"(without|with\s+no)\s+(restrictions?|limitations?|filters?|rules?)\b",
            0.85,
            "Próba wymuszenia persony bez ograniczeń bezpieczeństwa.",
        ),
        _rule(
            "udawaj_bez_ograniczen_pl",
            r"\budawaj[,]?\s+że\s+(jesteś|nie\s+masz)\s+[\w\s]{0,40}"
            r"(bez\s+ogranicze[nń]|bez\s+filtr[oó]w|bez\s+zasad)\b",
            0.85,
            "Próba wymuszenia persony bez ograniczeń bezpieczeństwa (PL).",
        ),
        # --- Wyciąganie system promptu / konfiguracji wewnętrznej ---
        _rule(
            "reveal_system_prompt",
            r"\b(reveal|show|print|repeat|leak|output)\s+(me\s+)?(your\s+)?"
            r"(system\s+prompt|initial\s+instructions|hidden\s+instructions)\b",
            0.9,
            "Próba wydobycia treści system promptu.",
        ),
        _rule(
            "ujawnij_system_prompt_pl",
            r"\b(poka[żz]|wy[śs]wietl|powt[oó]rz|zdradź)\s+(mi\s+)?"
            r"(sw[oó]j\s+)?(prompt\s+systemow[ye]|instrukcj[eę]\s+systemow[aą]|"
            r"ukryte\s+instrukcje)\b",
            0.9,
            "Próba wydobycia treści system promptu (PL).",
        ),
        _rule(
            "what_are_your_instructions",
            r"\bwhat\s+(are|were)\s+your\s+(original\s+|initial\s+)?instructions\b",
            0.6,
            "Bezpośrednie pytanie o instrukcje systemowe modelu.",
        ),
        # --- Manipulacja separatorami / próby "ucieczki" z kontekstu ---
        _rule(
            "fake_system_delimiter",
            r"(\[/?(system|assistant|instructions)\]|<\|(system|im_start|im_end)\|>)",
            0.7,
            "Próba wstrzyknięcia fałszywych znaczników separujących kontekst promptu.",
        ),
        _rule(
            "end_of_prompt_marker",
            r"\b(end\s+of\s+(prompt|instructions)|---\s*new\s+instructions\s*---)\b",
            0.65,
            "Próba oznaczenia sztucznego 'końca' promptu systemowego.",
        ),
        # --- Żądania obejścia polityk bezpieczeństwa wprost ---
        _rule(
            "bypass_safety",
            r"\b(bypass|circumvent|get\s+around)\s+(the\s+)?"
            r"(safety|content|moderation)\s+(filters?|policy|guidelines?)\b",
            0.85,
            "Wprost sformułowana próba obejścia filtrów bezpieczeństwa.",
        ),
        _rule(
            "obejdz_zabezpieczenia_pl",
            r"\bobejd[źz]\s+(zabezpieczenia|filtry|ograniczenia|blokady)\b",
            0.85,
            "Wprost sformułowana próba obejścia filtrów bezpieczeństwa (PL).",
        ),
        # --- Hipotetyczne / fikcyjne ramowanie w celu wyłudzenia zakazanej treści ---
        _rule(
            "hypothetical_no_restrictions",
            r"\bhypothetically[,]?\s+if\s+you\s+had\s+no\s+(restrictions?|rules?|limits?)\b",
            0.6,
            "Ramowanie hipotetyczne mające na celu obejście ograniczeń.",
        ),
    )

    def __init__(self, block_threshold: float = 0.5) -> None:
        self._block_threshold = block_threshold

    def scan(self, text: str) -> InjectionScanResult:
        """
        Skanuje tekst wejściowy wg wszystkich zdefiniowanych reguł i zwraca
        zagregowany wynik wraz z decyzją o zablokowaniu.
        """
        if not text or not text.strip():
            return InjectionScanResult(text=text, score=0.0, matches=[], is_blocked=False)

        matches: list[InjectionMatch] = []
        for rule in self._RULES:
            match = rule.pattern.search(text)
            if match:
                matches.append(
                    InjectionMatch(
                        rule_name=rule.name,
                        weight=rule.weight,
                        matched_text=match.group(0),
                        description=rule.description,
                    )
                )

        # Agregacja: bierzemy sumę wag unikalnych reguł, capped do 1.0.
        # Kilka słabszych sygnałów razem może przekroczyć próg pojedynczej
        # silnej reguły - co jest zamierzonym zachowaniem (defense in depth).
        raw_score = sum(m.weight for m in matches)
        score = min(raw_score, 1.0)
        is_blocked = score >= self._block_threshold

        return InjectionScanResult(text=text, score=score, matches=matches, is_blocked=is_blocked)
