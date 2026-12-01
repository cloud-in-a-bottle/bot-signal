import re

# The part of JavaScript's `new Intl.Locale(tag).region` that upstream relies on: parse a Unicode BCP 47 locale
# identifier (ECMA-402's IsStructurallyValidLanguageTag) and return its region subtag. Unlike Intl.Locale, this doesn't
# canonicalize deprecated aliases (eg `de-DD` gives `DD`, where Intl.Locale gives `DE`), nor languages whose alias
# implies a region (eg `cnr`, which Intl.Locale reads as `sr-ME`).

_FLAGS = re.IGNORECASE | re.ASCII
_LANGUAGE = re.compile(r"[a-z]{2,3}|[a-z]{5,8}", _FLAGS)
_SCRIPT = re.compile(r"[a-z]{4}", _FLAGS)
_REGION = re.compile(r"[a-z]{2}|[0-9]{3}", _FLAGS)
_VARIANT = re.compile(r"[a-z0-9]{5,8}|[0-9][a-z0-9]{3}", _FLAGS)
_ALPHANUM_3_8 = re.compile(r"[a-z0-9]{3,8}", _FLAGS)
_ALPHANUM_2_8 = re.compile(r"[a-z0-9]{2,8}", _FLAGS)
_ALPHANUM_1_8 = re.compile(r"[a-z0-9]{1,8}", _FLAGS)
_UNICODE_KEY = re.compile(r"[a-z0-9][a-z]", _FLAGS)
_TRANSFORMED_KEY = re.compile(r"[a-z][0-9]", _FLAGS)
_SINGLETON = re.compile(r"[a-z0-9]", _FLAGS)


class _Subtags:
    def __init__(self, tag: str) -> None:
        self._subtags = tag.split("-")
        self._index = 0

    def peek(self, pattern: re.Pattern[str]) -> bool:
        return self._index < len(self._subtags) and pattern.fullmatch(self._subtags[self._index]) is not None

    def take(self, pattern: re.Pattern[str]) -> str | None:
        if not self.peek(pattern):
            return None
        self._index += 1
        return self._subtags[self._index - 1]

    def at_end(self) -> bool:
        return self._index == len(self._subtags)


def _take_variants(subtags: _Subtags) -> bool:
    """Consumes variants; false when one repeats."""
    seen: set[str] = set()
    while (variant := subtags.take(_VARIANT)) is not None:
        if variant.lower() in seen:
            return False
        seen.add(variant.lower())
    return True


def _take_unicode_extension(subtags: _Subtags) -> bool:
    found = False
    while subtags.take(_ALPHANUM_3_8) is not None:
        found = True
    while subtags.take(_UNICODE_KEY) is not None:
        found = True
        while subtags.take(_ALPHANUM_3_8) is not None:
            pass
    return found


def _take_transformed_extension(subtags: _Subtags) -> bool:
    found = False
    if subtags.take(_LANGUAGE) is not None:
        found = True
        subtags.take(_SCRIPT)
        subtags.take(_REGION)
        if not _take_variants(subtags):
            return False
    while subtags.take(_TRANSFORMED_KEY) is not None:
        found = True
        if subtags.take(_ALPHANUM_3_8) is None:
            return False
        while subtags.take(_ALPHANUM_3_8) is not None:
            pass
    return found


def get_region_subtag(tag: str) -> str | None:
    """The region subtag of a locale identifier, as written; None when it has none or isn't a valid identifier."""
    subtags = _Subtags(tag)
    if subtags.take(_LANGUAGE) is None:
        return None
    subtags.take(_SCRIPT)
    region = subtags.take(_REGION)
    if not _take_variants(subtags):
        return None

    seen_singletons: set[str] = set()
    while not subtags.at_end():
        singleton = subtags.take(_SINGLETON)
        if singleton is None:
            return None
        singleton = singleton.lower()
        if singleton in seen_singletons:
            return None
        seen_singletons.add(singleton)
        if singleton == "x":
            if subtags.take(_ALPHANUM_1_8) is None:
                return None
            while subtags.take(_ALPHANUM_1_8) is not None:
                pass
            return region if subtags.at_end() else None
        if singleton == "u":
            ok = _take_unicode_extension(subtags)
        elif singleton == "t":
            ok = _take_transformed_extension(subtags)
        else:
            ok = subtags.take(_ALPHANUM_2_8) is not None
            while subtags.take(_ALPHANUM_2_8) is not None:
                pass
        if not ok:
            return None

    return region
