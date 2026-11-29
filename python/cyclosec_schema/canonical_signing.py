from __future__ import annotations

import math
from decimal import Decimal
from typing import Any, Mapping

MAX_CANONICAL_BYTES = 20 * 1024 * 1024


def canonical_json_bytes(value: Any) -> bytes:
    output: list[str] = []
    _write_value(output, value)
    encoded = "".join(output).encode("utf-8")
    if len(encoded) > MAX_CANONICAL_BYTES:
        raise ValueError(f"canonical JSON exceeds {MAX_CANONICAL_BYTES} bytes")
    return encoded


def canonical_signing_bytes(batch: Mapping[str, Any]) -> bytes:
    unsigned = dict(batch)
    unsigned.pop("signature", None)
    return canonical_json_bytes(unsigned)


def _write_value(output: list[str], value: Any) -> None:
    if value is None:
        output.append("null")
    elif value is True:
        output.append("true")
    elif value is False:
        output.append("false")
    elif isinstance(value, str):
        output.append(_quote_string(value))
    elif isinstance(value, (int, float, Decimal)) and not isinstance(value, bool):
        output.append(_normalize_number(value))
    elif isinstance(value, (list, tuple)):
        output.append("[")
        for index, item in enumerate(value):
            if index:
                output.append(",")
            _write_value(output, item)
        output.append("]")
    elif isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise TypeError("canonical JSON object keys must be strings")
        normalized = {_normalize_unicode(key): item for key, item in value.items()}
        output.append("{")
        for index, key in enumerate(sorted(normalized)):
            if index:
                output.append(",")
            output.append(_quote_string(key))
            output.append(":")
            _write_value(output, normalized[key])
        output.append("}")
    else:
        raise TypeError(f"unsupported canonical JSON value {type(value).__name__}")


def _quote_string(value: str) -> str:
    parts = ['"']
    for character in value:
        codepoint = ord(character)
        if 0xD800 <= codepoint <= 0xDFFF:
            parts.append("\ufffd")
        elif character == '"':
            parts.append('\\"')
        elif character == "\\":
            parts.append("\\\\")
        elif character == "\b":
            parts.append("\\b")
        elif character == "\f":
            parts.append("\\f")
        elif character == "\n":
            parts.append("\\n")
        elif character == "\r":
            parts.append("\\r")
        elif character == "\t":
            parts.append("\\t")
        elif codepoint < 0x20:
            parts.append(f"\\u{codepoint:04x}")
        else:
            parts.append(character)
    parts.append('"')
    return "".join(parts)


def _normalize_unicode(value: str) -> str:
    return "".join("\ufffd" if 0xD800 <= ord(character) <= 0xDFFF else character for character in value)


def _normalize_number(value: int | float | Decimal) -> str:
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite numbers are not valid canonical JSON")
        decimal = Decimal(repr(value))
    elif isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("non-finite numbers are not valid canonical JSON")
        converted = float(value)
        if not math.isfinite(converted):
            raise ValueError("number is outside the canonical binary64 range")
        decimal = Decimal(repr(converted))
    else:
        integer = str(value)
        if len(integer) > MAX_CANONICAL_BYTES:
            raise ValueError(f"canonical JSON number exceeds {MAX_CANONICAL_BYTES} bytes")
        return integer

    if decimal.is_zero():
        return "0"
    sign, digits_tuple, exponent = decimal.as_tuple()
    digits = "".join(str(digit) for digit in digits_tuple)
    decimal_position = len(digits) + exponent
    digits = digits.lstrip("0")
    decimal_position -= len("".join(str(digit) for digit in digits_tuple)) - len(digits)
    digits = digits.rstrip("0")

    if decimal_position <= 0:
        size = 2 - decimal_position + len(digits)
    elif decimal_position >= len(digits):
        size = decimal_position
    else:
        size = len(digits) + 1
    if size > MAX_CANONICAL_BYTES:
        raise ValueError(f"canonical JSON number exceeds {MAX_CANONICAL_BYTES} bytes")

    if decimal_position <= 0:
        normalized = "0." + "0" * -decimal_position + digits
    elif decimal_position >= len(digits):
        normalized = digits + "0" * (decimal_position - len(digits))
    else:
        normalized = digits[:decimal_position] + "." + digits[decimal_position:]
    return ("-" if sign else "") + normalized
