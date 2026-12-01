import enum
import re

from bot_signal.js_compat import JS_WHITESPACE

# Ported from src/userAgent.ts.

# Upstream's `(?:^|[\s;(])` and `(?=$|[\s;)])`, with JavaScript's `\s` and `$` (Python's `\Z`).
_START = f"(?:^|[{JS_WHITESPACE};(])"
_END = f"(?=\\Z|[{JS_WHITESPACE};)])"
_FLAGS = re.IGNORECASE | re.ASCII


class ScriptingUserAgentKind(enum.Enum):
    CURL = "CURL"
    PYTHON = "PYTHON"
    GO = "GO"
    JAVA = "JAVA"


_SCRIPTING_USER_AGENT_PATTERNS: tuple[tuple[ScriptingUserAgentKind, re.Pattern[str]], ...] = (
    (ScriptingUserAgentKind.CURL, re.compile(rf"{_START}curl/\d+(?:\.\d+)*{_END}", _FLAGS)),
    (
        ScriptingUserAgentKind.PYTHON,
        re.compile(rf"{_START}(?:python-requests|urllib3|python-urllib|aiohttp|httpx)/\d+(?:\.\d+)*{_END}", _FLAGS),
    ),
    (ScriptingUserAgentKind.GO, re.compile(rf"{_START}Go-http-client/\d+(?:\.\d+)*{_END}", _FLAGS)),
    (
        ScriptingUserAgentKind.JAVA,
        re.compile(rf"{_START}(?:Java|Java-http-client|Apache-HttpClient|okhttp)/\d+(?:[._]\d+)*{_END}", _FLAGS),
    ),
)


class BotUserAgentKind(enum.Enum):
    CRAWLER = "CRAWLER"
    HTTP_CLIENT = "HTTP_CLIENT"
    BROWSER_AUTOMATION = "BROWSER_AUTOMATION"
    LIGHTPANDA = "LIGHTPANDA"
    PLAYWRIGHT = "PLAYWRIGHT"
    PUPPETEER = "PUPPETEER"
    SELENIUM = "SELENIUM"
    PHANTOMJS = "PHANTOMJS"


_BOT_USER_AGENT_PATTERNS: tuple[tuple[BotUserAgentKind, re.Pattern[str]], ...] = (
    (
        BotUserAgentKind.CRAWLER,
        re.compile(
            rf"{_START}(?:Googlebot(?:-[A-Za-z]+)?|Google-InspectionTool|GoogleOther(?:-[A-Za-z]+)?|bingbot"
            r"|Baiduspider|YandexBot|DuckDuckBot|Applebot|PetalBot|AhrefsBot|SemrushBot|GPTBot|OAI-SearchBot"
            r"|ChatGPT-User|ClaudeBot|Claude-SearchBot|Amazonbot|Bytespider|CCBot|PerplexityBot|YouBot"
            rf"|facebookexternalhit|Twitterbot)/\d+(?:\.\d+)*{_END}",
            _FLAGS,
        ),
    ),
    (
        BotUserAgentKind.CRAWLER,
        re.compile(rf"{_START}(?:AdsBot-Google(?:-Mobile)?|GoogleOther(?:-[A-Za-z]+)?){_END}", _FLAGS),
    ),
    (BotUserAgentKind.HTTP_CLIENT, re.compile(rf"{_START}Wget/\d+(?:\.\d+)*{_END}", _FLAGS)),
    (BotUserAgentKind.BROWSER_AUTOMATION, re.compile(rf"{_START}HeadlessChrome/\d+(?:\.\d+)*{_END}", _FLAGS)),
    (BotUserAgentKind.LIGHTPANDA, re.compile(rf"{_START}Lightpanda/\d+(?:\.\d+)*{_END}", _FLAGS)),
    (BotUserAgentKind.PLAYWRIGHT, re.compile(rf"{_START}Playwright/\d+(?:\.\d+)*{_END}", _FLAGS)),
    (BotUserAgentKind.PUPPETEER, re.compile(rf"{_START}Puppeteer/\d+(?:\.\d+)*{_END}", _FLAGS)),
    (BotUserAgentKind.SELENIUM, re.compile(rf"{_START}Selenium/\d+(?:\.\d+)*{_END}", _FLAGS)),
    (BotUserAgentKind.PHANTOMJS, re.compile(rf"{_START}(?:PhantomJS|SlimerJS)/\d+(?:\.\d+)*{_END}", _FLAGS)),
)


def get_scripting_user_agent_kind(user_agent: str) -> ScriptingUserAgentKind | None:
    """Scripting HTTP client claimed by a well-formed User-Agent product token."""
    for kind, pattern in _SCRIPTING_USER_AGENT_PATTERNS:
        if pattern.search(user_agent):
            return kind
    return None


def is_bot_user_agent(user_agent: str | None) -> bool:
    """Conservative known crawler, HTTP client, or browser-automation UA token."""
    return get_bot_user_agent_kind(user_agent) is not None


def get_bot_user_agent_kind(user_agent: str | None) -> BotUserAgentKind | None:
    """Family claimed by a conservative bot or automation product token."""
    if not user_agent:
        return None
    for kind, pattern in _BOT_USER_AGENT_PATTERNS:
        if pattern.search(user_agent):
            return kind
    return None
