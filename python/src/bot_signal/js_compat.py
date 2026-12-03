import math
import re

# What JavaScript's `\s` and `String.prototype.trim()` treat as whitespace (WhiteSpace + LineTerminator). Python's
# `str.strip()` and Unicode `\s` differ (eg they include U+001C..U+001F and exclude U+FEFF).
JS_WHITESPACE_CHARS = "\t\n\v\f\r   " + "".join(map(chr, range(0x2000, 0x200B))) + "    　﻿"
# For use inside a regex character class.
JS_WHITESPACE = re.escape(JS_WHITESPACE_CHARS)

_DECIMAL_LITERAL = re.compile(r"[+-]?(?:\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?|Infinity)", re.ASCII)
_NON_DECIMAL_LITERAL = re.compile(r"0(?:[xX][0-9a-fA-F]+|[oO][0-7]+|[bB][01]+)", re.ASCII)


def js_trim(value: str) -> str:
    return value.strip(JS_WHITESPACE_CHARS)


def js_number(text: str) -> float:
    """JavaScript's `Number(text)` for a string: NaN when it isn't a numeric literal, 0 when it's blank."""
    trimmed = js_trim(text)
    if trimmed == "":
        return 0.0
    if _NON_DECIMAL_LITERAL.fullmatch(trimmed):
        return float(int(trimmed, 0))
    if _DECIMAL_LITERAL.fullmatch(trimmed):
        return float(trimmed.replace("Infinity", "inf"))
    return math.nan


def js_is_integer(value: float) -> bool:
    """JavaScript's `Number.isInteger`."""
    return math.isfinite(value) and value == math.floor(value)
