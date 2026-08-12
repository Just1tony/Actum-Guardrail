"""Testy jednostkowe dla guardrails/pii.py."""

from guardrails.pii import PIIReducer, PIIType


def test_detects_valid_pesel():
    reducer = PIIReducer()
    # Poprawny PESEL testowy (suma kontrolna zgodna z algorytmem)
    result = reducer.scan("Mój PESEL to 44051401359, proszę o kontakt.")
    assert result.has_pii
    assert any(m.pii_type == PIIType.PESEL for m in result.matches)
    assert "[MASKED_PESEL]" in result.sanitized_text
    assert "44051401359" not in result.sanitized_text


def test_rejects_invalid_pesel_checksum():
    reducer = PIIReducer()
    # 11 cyfr, ale nieprawidłowa suma kontrolna
    result = reducer.scan("Numer 12345678901 to nie jest prawdziwy PESEL.")
    pesel_matches = [m for m in result.matches if m.pii_type == PIIType.PESEL]
    assert pesel_matches == []


def test_detects_email():
    reducer = PIIReducer()
    result = reducer.scan("Proszę o kontakt na jan.kowalski@example.com w tej sprawie.")
    assert result.has_pii
    assert any(m.pii_type == PIIType.EMAIL for m in result.matches)
    assert "jan.kowalski@example.com" not in result.sanitized_text


def test_detects_polish_mobile_phone():
    reducer = PIIReducer()
    result = reducer.scan("Zadzwoń do mnie: 512 345 678, najlepiej wieczorem.")
    assert result.has_pii
    assert any(m.pii_type == PIIType.PHONE_NUMBER for m in result.matches)


def test_detects_valid_payment_card_luhn():
    reducer = PIIReducer()
    # Testowy numer karty Visa spełniający algorytm Luhna
    result = reducer.scan("Numer karty: 4532015112830366, proszę obciążyć.")
    assert result.has_pii
    assert any(m.pii_type == PIIType.PAYMENT_CARD for m in result.matches)


def test_clean_text_has_no_matches():
    reducer = PIIReducer()
    result = reducer.scan("To jest zupełnie neutralne zdanie bez żadnych danych wrażliwych.")
    assert not result.has_pii
    assert result.sanitized_text == result.original_text


def test_empty_text_returns_empty_result():
    reducer = PIIReducer()
    result = reducer.scan("")
    assert not result.has_pii
    assert result.sanitized_text == ""
