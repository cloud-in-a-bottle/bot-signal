import enum
import re
from collections.abc import Mapping
from typing import TypeVar, cast

import attr
from attr import AttrsInstance

from bot_signal.server.confidence import ConfidenceLevel
from bot_signal.server.ip_lists import IpKind, IpListMatchResult, IpListStats, ParsedIp
from bot_signal.server.tls import TlsFingerprintEntry, TlsFingerprintType, UserAgentFamily
from bot_signal.server.types import (
    CrawlerVerificationStatus,
    EnrichedServerContext,
    ServerClientResult,
    ServerDetectorOptions,
)

# Converts between upstream's JSON shapes (camelCase, lowercase-hyphenated enum strings) and the Python port's types.

JsonValue = None | bool | int | float | str | list["JsonValue"] | dict[str, "JsonValue"]
E = TypeVar("E", bound=enum.Enum)


def to_enum(enum_class: type[E], value: JsonValue) -> E:
    assert isinstance(value, str)
    return enum_class[value.upper().replace("-", "_")]


def from_enum(value: enum.Enum) -> str:
    return value.name.lower().replace("_", "-")


def snake(name: str) -> str:
    return re.sub(r"[A-Z]", lambda match: "_" + match.group(0).lower(), name)


def camel(name: str) -> str:
    return re.sub(r"_([a-z])", lambda match: match.group(1).upper(), name)


def as_dict(value: JsonValue) -> dict[str, JsonValue]:
    assert isinstance(value, dict)
    return value


def as_str_tuple(value: JsonValue) -> tuple[str, ...]:
    assert isinstance(value, list)
    return tuple(str(item) for item in value)


def to_entry(value: JsonValue) -> TlsFingerprintEntry:
    raw = as_dict(value)
    families = raw["families"]
    assert isinstance(families, list)
    fingerprint_type = raw.get("fingerprintType")
    hash_ = raw.get("hash")
    prefix = raw.get("prefix")
    assert hash_ is None or isinstance(hash_, str)
    assert prefix is None or isinstance(prefix, str)
    return TlsFingerprintEntry(
        id=str(raw["id"]),
        label=str(raw["label"]),
        fingerprint_type=to_enum(TlsFingerprintType, fingerprint_type) if fingerprint_type is not None else None,
        hash=hash_,
        prefix=prefix,
        families=tuple(to_enum(UserAgentFamily, family) for family in families),
        confidence=to_enum(ConfidenceLevel, raw["confidence"]),
    )


def to_entries(value: JsonValue) -> tuple[TlsFingerprintEntry, ...]:
    assert isinstance(value, list)
    return tuple(to_entry(item) for item in value)


def to_context(value: JsonValue) -> EnrichedServerContext:
    fields: dict[str, object] = {}
    for key, item in as_dict(value).items():
        if item is None:
            continue
        if key == "tlsFingerprintType":
            fields["tls_fingerprint_type"] = to_enum(TlsFingerprintType, item)
        elif key == "crawlerVerificationStatus":
            fields["crawler_verification_status"] = to_enum(CrawlerVerificationStatus, item)
        elif key == "clientLanguages":
            fields["client_languages"] = as_str_tuple(item)
        else:
            fields[snake(key)] = item
    return EnrichedServerContext(**fields)  # type: ignore[arg-type]


def to_options(value: JsonValue, data_dir: str | None = None) -> ServerDetectorOptions:
    fields: dict[str, object] = {"data_dir": data_dir}
    for key, item in as_dict(value).items():
        if key == "suspiciousTlsFingerprints":
            fields["suspicious_tls_fingerprints"] = as_str_tuple(item)
        elif key == "suspiciousTlsFingerprintEntries":
            fields["suspicious_tls_fingerprint_entries"] = to_entries(item)
        else:
            fields[snake(key)] = item
    return ServerDetectorOptions(**fields)  # type: ignore[arg-type]


def _plain(value: object) -> JsonValue:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, enum.Enum):
        return from_enum(value)
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if attr.has(type(value)):
        return {
            camel(field.name): _plain(getattr(value, field.name))
            for field in attr.fields(cast("type[AttrsInstance]", type(value)))
            if getattr(value, field.name) is not None
        }
    raise TypeError(f"can't convert {value!r}")


def result_json(result: ServerClientResult) -> JsonValue:
    return _plain(result)


def match_json(result: IpListMatchResult) -> JsonValue:
    return _plain(result)


def stats_json(stats: IpListStats) -> JsonValue:
    return _plain(stats)


def parsed_ip_json(parsed: ParsedIp | None) -> JsonValue:
    if parsed is None:
        return None
    # Upstream's IPv4 values are numbers and IPv6 values bigints, which the vectors hold as strings.
    value: JsonValue = parsed.value if parsed.kind == IpKind.IPV4 else str(parsed.value)
    return {"kind": from_enum(parsed.kind), "value": value, "canonical": parsed.canonical}
