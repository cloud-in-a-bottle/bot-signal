// Runs upstream's TypeScript server detection on the inputs below and writes the results to
// python/tests/parity_vectors.json, which the Python tests check the port against.
// From the repo root, after `npm ci`: npx tsx python/scripts/generate_parity_vectors.ts

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  createIpListChecker,
  detectServerClient,
  detectServerClientAsync,
  findTlsFingerprintEntry,
  getTimezoneOffsetMinutes,
  getUserAgentFamily,
  isAcceptLanguageGeoMismatch,
  isBotUserAgent,
  isBrowserLikeUserAgent,
  isClientHintsMismatch,
  isClientHintsMobileMismatch,
  isClientLanguageMismatch,
  isClientPlatformMismatch,
  isClientUserAgentMismatch,
  isDatacenterBrowserMismatch,
  isKnownSuspiciousTlsFingerprint,
  isMissingTlsFingerprint,
  isScriptingUserAgent,
  isTimezoneMismatch,
  isTlsUserAgentMismatch,
  isValidJa3Hash,
  normalizeTlsFingerprint,
  parseIp,
  resetIpListCheckerCache,
} from "../../src/server/index.js";
import type { ServerClientContext, ServerDetectorOptions, TlsFingerprintEntry } from "../../src/server/index.js";

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
interface Vector {
  fn: string;
  args: Json[];
  result: Json;
}

const vectors: Vector[] = [];

function toJson(value: unknown): Json {
  return JSON.parse(
    JSON.stringify(value, (_key, inner) => (typeof inner === "bigint" ? inner.toString() : inner)) ?? "null",
  ) as Json;
}

function add(fn: string, args: unknown[], result: unknown): void {
  vectors.push({ fn, args: args.map((arg) => (arg === undefined ? null : toJson(arg))), result: toJson(result) });
}

// Same fixture as test/server.test.ts's createFixtureDataDir, plus a few rows exercising parsing edge cases.
const FIXTURE_DATA: Record<string, string> = {
  "abuse_ip_db_30d_ips.csv":
    "198.51.100.10\n203.0.113.20      # TH  AS23969   TOT Public Company Limited\n# comment\n\n2001:db8::dead\n" +
    "::ffff:192.0.2.77\n198.51.100.11#tight\n198.51.100.12 # nbsp\n01.2.3.4\nnot-an-ip\n",
  "icloud_private_relay_ip_ranges.csv":
    " 172.224.226.0/27 , GB \n2a02:26f7:b000:4000::/64,US\nnot-a-cidr,ZZ\n192.0.2.0/not-a-prefix,ZZ\n" +
    "192.0.2.0/33,ZZ\n2a02:26f7::/129,ZZ\n10.1.0.0/ 24 ,AA\n10.2.0.0/0x18,BB\n10.3.0.0/24.0,CC\n10.4.0.0/,DD\n" +
    "10.5.0.7/24/9,EE\n10.6.0.0/24\n10.7.0.0/-1,FF\n::ffff:10.8.0.0/120,GG\n",
  "datacenter_ip_ranges.csv":
    "3.0.0.0,3.1.255.255,Amazon AWS,http://www.amazon.com/aws/\n 4.0.0.0 , 4.0.0.255 , Google Cloud , https://cloud.google.com/\n" +
    "5.0.0.255,5.0.0.0,Reversed Range,https://example.com/\n6.0.0.0,2001:db8::1,Mixed Range,https://example.com/\n" +
    "2001:db8::,2001:db8::ff,IPv6 Host,https://example.com/\n2001:db8::2,2001:db8::1,IPv6 Reversed,https://example.com/\n" +
    "7.0.0.0,7.0.0.255\n8.0.0.0,8.0.0.255,,x\n9.0.0.0\n",
};

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "bot-signal-parity-"));
for (const [name, content] of Object.entries(FIXTURE_DATA)) {
  fs.writeFileSync(path.join(dataDir, name), content, "utf-8");
}

const CHROME_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36";
const USER_AGENTS: (string | undefined)[] = [
  undefined,
  "",
  CHROME_UA,
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
  "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36 Edg/121.0.0.0",
  "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Mobile Safari/537.36",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
  "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
  "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/156.0.0.0 Safari/537.36",
  "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
  "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
  "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
  "AdsBot-Google (+http://www.google.com/adsbot.html)",
  "GoogleOther",
  "Wget/1.21.4",
  "Lightpanda/1.0",
  "MyLightpanda/1.0",
  "Mozilla/5.0 Playwright/1.50",
  "Mozilla/5.0 Puppeteer/22.0",
  "Mozilla/5.0 Selenium/4.0",
  "Mozilla/5.0 PhantomJS/2.1.1",
  "curl/8.10.0",
  "curl/8.10.0\n",
  "Mozilla/5.0 curl/8.0",
  "Mozilla/5.0\u001ccurl/8.0",
  "Mozilla/5.0 python-requests/2.32",
  "python-requests/2.32.3",
  "Python-urllib/3.12",
  "aiohttp/3.9",
  "httpx/0.27",
  "MyHTTPXBrowser/1.0",
  "Go-http-client/2.0",
  "okhttp/4.12.0",
  "okhttpish/4.0",
  "Java/1.8.0_202",
  "Java-http-client/17.0.13",
  "Java-http-client/17evil",
  "Apache-HttpClient/4.5.14 (Java/17.0.1)",
  "JavaScript/1.0",
  "CURL/8.0",
  "curl/٨",
  "unknown-client",
  "HeadlessChrome/121.0.0.0",
  "Edg/121.0.0.0",
  "Firefox/128.0",
  "Version/17.0 Safari/605.1.15",
  "Safari/605.1.15 Chrome",
];

for (const userAgent of USER_AGENTS) {
  add("getUserAgentFamily", [userAgent], getUserAgentFamily(userAgent));
  add("isBrowserLikeUserAgent", [userAgent], isBrowserLikeUserAgent(userAgent));
  add("isBotUserAgent", [userAgent], isBotUserAgent(userAgent));
  add("isScriptingUserAgent", [userAgent], isScriptingUserAgent(userAgent));
  add("isDatacenterBrowserMismatch", [true, userAgent], isDatacenterBrowserMismatch(true, userAgent));
  add("isMissingTlsFingerprint", [undefined, userAgent, true], isMissingTlsFingerprint(undefined, userAgent, true));
  add("detectServerClient", [{ userAgent }, {}], detectServerClient({ userAgent }));
}

for (const [userAgent, secChUa] of [
  [undefined, '"Chromium";v="149"'],
  [CHROME_UA, undefined],
  ["Mozilla/5.0 Firefox/128.0", '"Chromium";v="149"'],
  [CHROME_UA, '"Not A Brand";v="99"'],
  [CHROME_UA, '"Chromium";v="121"'],
  [CHROME_UA, '"Chromium";v="149"'],
  [CHROME_UA, '"Chromium";v="121", "Google Chrome";v="149"'],
  [CHROME_UA, '"Not(A:Brand";v="99", "Google Chrome";v="121", "Chromium";v="121"'],
  [CHROME_UA, '"chromium";V="122"'],
  [CHROME_UA, '"Chromium";v="١٢١"'],
  [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/156.0.0.0 Safari/537.36",
    '"Chromium";v="156", "Not-A.Brand";v="24", "HeadlessChrome";v="156"',
  ],
  ["Mozilla/5.0 chrome/121", '"Chromium";v="122"'],
] as const) {
  add("isClientHintsMismatch", [userAgent, secChUa], isClientHintsMismatch(userAgent, secChUa));
}

for (const [userAgent, clientUserAgent] of [
  [undefined, CHROME_UA],
  ["", CHROME_UA],
  ["   ", CHROME_UA],
  [CHROME_UA, undefined],
  [CHROME_UA, "   "],
  [` ${CHROME_UA} `, CHROME_UA],
  [`﻿${CHROME_UA} `, CHROME_UA],
  [`\u001c${CHROME_UA}`, CHROME_UA],
  [CHROME_UA, "different-agent"],
] as const) {
  add("isClientUserAgentMismatch", [userAgent, clientUserAgent], isClientUserAgentMismatch(userAgent, clientUserAgent));
}

for (const [acceptLanguage, clientLanguage, clientLanguages] of [
  [undefined, "en-US", ["en-US"]],
  ["en-US", undefined, undefined],
  ["en-US", undefined, []],
  ["en-US", "en-US", ["en-US", "en"]],
  ["en-US", "sv-SE", ["en-US"]],
  ["en-US", undefined, ["sv-SE"]],
  ["en-US", undefined, ["en-US"]],
  ["en-US", undefined, [""]],
  ["en-US;q=0, sv-SE;q=0.7", "sv-SE", ["sv-SE"]],
  ["en-US;q=0.2, sv-SE;q=1", "sv-SE", ["sv-SE", "en-US"]],
  ["*;q=1, sv-SE;q=0.8", "sv-SE", ["sv-SE"]],
  ["*;q=1, sv-SE;q=0.8", "en-US", ["en-US"]],
  ["*;q=0.2, sv-SE;q=0.8", "en-US", ["en-US"]],
  ["en-US;q=0.000", "en-US", ["en-US"]],
  [" ;q=0", "en-US", ["en-US"]],
  ["en-US;q=bogus", "en-US", ["en-US"]],
  ["EN-us", "en-US", ["en-US"]],
  ["en-US;Q=0.5, de;q=0.4", "en-us", undefined],
  ["en-US; q=0.5 , fr ; q=0.9", "fr", undefined],
  ["en-US;q=1.", "en-US", undefined],
  ["en-US;q=0.٥, fr;q=0.4", "en-US", undefined],
  ["en-US,fr;q=1.0", "fr", undefined],
  ["fr;q=0.5;q=0.9, en", "en", undefined],
] as const) {
  const languages = clientLanguages === undefined ? undefined : [...clientLanguages];
  add(
    "isClientLanguageMismatch",
    [acceptLanguage, clientLanguage, languages],
    isClientLanguageMismatch(acceptLanguage, clientLanguage, languages),
  );
}

const PLATFORM_USER_AGENTS = [
  undefined,
  "custom-agent",
  CHROME_UA,
  "Mozilla/5.0 (Linux; Android 14)",
  "Mozilla/5.0 (X11; CrOS x86_64)",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)",
  "Mozilla/5.0 (iPad; CPU OS 17_0)",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)",
  "Mozilla/5.0 (X11; Linux x86_64)",
];
const PLATFORMS = [
  undefined,
  "",
  "Win32",
  " Win32 ",
  "Linux armv8l",
  "Linux x86_64",
  "Linux",
  "CrOS x86_64",
  "Chrome OS",
  "iPhone",
  "iOS",
  "MacIntel",
  "macOS",
  "Darwin",
  "Android",
  "unknown",
  "Windows",
  "win64",
  "windowsphone",
  "Mac-Intel",
];
const HINT_PLATFORMS = [undefined, "", '"Windows"', ' "Windows" ', '"Linux"', '"Android"', '"Chrome OS"', '"macOS"', '"iOS"', '"unknown"', '"Windows'];
for (const userAgent of PLATFORM_USER_AGENTS) {
  for (const platform of PLATFORMS) {
    add("isClientPlatformMismatch", [userAgent, platform, undefined], isClientPlatformMismatch(userAgent, platform, undefined));
  }
  for (const hint of HINT_PLATFORMS) {
    add("isClientPlatformMismatch", [userAgent, undefined, hint], isClientPlatformMismatch(userAgent, undefined, hint));
    add("isClientPlatformMismatch", [userAgent, "Win32", hint], isClientPlatformMismatch(userAgent, "Win32", hint));
  }
}

for (const userAgent of [undefined, CHROME_UA, "Mozilla/5.0 (Linux; Android 14) Chrome/121 Mobile", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Mobile", "Mozilla/5.0 (Linux; Android 14) Chrome/121 Safari/537.36", "Mozilla/5.0 (iPod touch)"]) {
  for (const mobile of [undefined, "", "invalid", "?0", "?1", " ?1 ", "?2", "?1\n"]) {
    add("isClientHintsMobileMismatch", [userAgent, mobile], isClientHintsMobileMismatch(userAgent, mobile));
  }
}

for (const [acceptLanguage, ipCountry] of [
  [undefined, "US"],
  ["en-US", undefined],
  ["en-GB,en;q=0.9", "US"],
  ["en-US,en;q=0.9", "US"],
  ["fr-FR,en-US;q=0.8", "US"],
  ["en_US,en;q=0.9", "US"],
  ["en-US;q=0,fr-FR;q=1", "US"],
  ["en-US;q=bogus,fr-FR", "US"],
  ["en-US;q=0.000,fr-FR;q=1.000", "US"],
  ["en-US;q=0.1234,fr-FR", "US"],
  ["en-US;q=0,*;q=0", "US"],
  ["fr-FR,*;q=0", "US"],
  ["en-US;Q=0,fr-FR", "US"],
  ["fr-FR,en-US;q=0.001", "US"],
  ["en", "US"],
  ["en,fr;q=0.8", "DE"],
  ["zh-Hant-TW", "TW"],
  ["zh-Hant-TW", "US"],
  ["en-u-ca-gregory", "US"],
  ["en-x-us", "US"],
  ["es-419", "US"],
  ["bogus-@@", "US"],
  ["*", "US"],
  ["en-US", "us"],
  ["en-US;q= 0.5", "GB"],
  ["en-US;q=0.5 ;x=1", "GB"],
  ["en-US;x=1;q=0", "GB"],
  ["en-GB-oxendict", "GB"],
  ["sr-Latn-RS", "RS"],
  ["en-US-posix", "GB"],
  ["en-US-u-ca-gregory-nu-latn", "GB"],
  ["en-US-x-private", "GB"],
  ["en-US-t-de-DE", "GB"],
  ["de-CH-1996", "DE"],
] as const) {
  add("isAcceptLanguageGeoMismatch", [acceptLanguage, ipCountry], isAcceptLanguageGeoMismatch(acceptLanguage, ipCountry));
}

// The tags whose Intl.Locale region the Python port reads. Excludes deprecated aliases that Intl.Locale canonicalizes
// (eg de-DD, sr-YU, cnr), which the port doesn't; see python/README.md.
for (const tag of [
  "en", "en-us", "en-US", "EN-us", "zh-hant-tw", "zh-Hant", "es-419", "und-us", "en-zz", "en-qm", "en-aa",
  "en-us-posix", "en-latn-us-posix", "de-ch-1996", "sl-rozaj-biske", "sl-rozaj-rozaj", "en-us-1abc-1abc",
  "en-u-ca-gregory", "en-us-u-ca-gregory-nu-latn", "en-u-ca-gregory-us", "en-us-u-rg-gbzzzz", "en-us-u-attr1-ca",
  "en-us-u", "en-us-u-a", "en-us-u-ca-g", "en-us-t-de-de", "en-us-t-de-de-1996-1996", "en-us-t-h0-hybrid",
  "en-us-t-h0", "en-us-t", "en-us-a-bb", "en-us-a-b", "en-us-a-bb-a-cc", "en-us-a-bb-b-cc", "en-us-x-a",
  "en-us-x-whatever-u-ca-gregory", "en-us-x", "en-us-x-toolongtag", "x-whatever", "i-klingon", "root", "latn-us",
  "en--us", "en-us-", "-en-us", "zh-yue-hk", "zh-min-nan", "sgn-be-fr", "en-gb-oed", "abcdefghi", "abcde-us",
  "a-us", "123", "en-123", "en-1234", "en-12", "en-u-ca-gregory-co-phonebk", "en-us-a-bb-u-ca-gregory",
  "en-us-u-ca-gregory-a-bb", "en-us-u-ca-gregory-u-nu-latn", "bogus-@@", "en-us-é", "en-١٢٣",
] as const) {
  let region: string | null;
  try {
    region = new Intl.Locale(tag).region ?? null;
  } catch {
    region = "THROWS";
  }
  add("intlLocaleRegion", [tag], region);
}

const TOR_HASH = "e7d705a3286e19ea42f587b344ee6865";
for (const value of [TOR_HASH, ` ${TOR_HASH.toUpperCase()} `, "3b5074b1b5d032e5620f6fbd716347afd", "b2114619", "771,4865-4866-4867", "g2114619bfb604579bbb31b673619900", `${TOR_HASH}\n`, `\u001c${TOR_HASH}`]) {
  add("isValidJa3Hash", [value], isValidJa3Hash(value));
  add("normalizeTlsFingerprint", [value], normalizeTlsFingerprint(value));
}

const CURL_ENTRY: TlsFingerprintEntry = {
  id: "trusted-curl-ja3",
  label: "Trusted curl JA3",
  hash: TOR_HASH,
  families: ["curl"],
  confidence: "low",
};
const HEADLESS_JA4_ENTRY: TlsFingerprintEntry = {
  id: "trusted-headless-ja4",
  label: "Trusted headless JA4",
  fingerprintType: "ja4",
  prefix: "t13d1516h2_",
  families: ["chrome-headless"],
  confidence: "high",
};
const SCRIPTING_ENTRY: TlsFingerprintEntry = {
  id: "trusted-scripting-ja3",
  label: "Trusted scripting JA3",
  hash: "771,4865",
  families: ["scripting"],
  confidence: "medium",
};
const BLANK_ENTRY: TlsFingerprintEntry = { id: "blank", label: "Blank", hash: "   ", prefix: "", families: ["scripting"], confidence: "low" };
const ENTRIES = [CURL_ENTRY, HEADLESS_JA4_ENTRY, SCRIPTING_ENTRY, BLANK_ENTRY];
const EXTRAS = ["custom-prefix", "", "   ", "B2114619"];
for (const fingerprint of [TOR_HASH, TOR_HASH.toUpperCase(), "custom-prefix-extra", "b2114619bfb604579bbb31b673619900", "t13d1516h2_abc", "771,4865-4866", "missing", ""]) {
  for (const type of [undefined, "ja3", "ja4"] as const) {
    const entry = findTlsFingerprintEntry(fingerprint, EXTRAS, type, ENTRIES);
    add("findTlsFingerprintEntryId", [fingerprint, EXTRAS, type, ENTRIES], entry?.id ?? null);
    add("isKnownSuspiciousTlsFingerprint", [fingerprint, EXTRAS, type, ENTRIES], isKnownSuspiciousTlsFingerprint(fingerprint, EXTRAS, type, ENTRIES));
    for (const userAgent of [CHROME_UA, "curl/8.0.1", "python-requests/2.32", "HeadlessChrome/140.0.0.0", "unknown-client", undefined]) {
      add("isTlsUserAgentMismatch", [fingerprint, userAgent, EXTRAS, type, ENTRIES], isTlsUserAgentMismatch(fingerprint, userAgent, EXTRAS, type, ENTRIES));
    }
  }
}

// Zones whose rules change often (eg Africa/Casablanca) are left out: Node's ICU and Python's tzdata can be different
// tz database releases.
const AT_DATES = ["2026-01-01T00:00:00Z", "2026-07-01T12:00:00Z", "2026-03-08T06:59:59Z", "2026-03-08T07:00:00Z", "2026-10-25T00:59:59Z", "2026-10-25T01:00:00Z"];
for (const timeZone of ["UTC", "Etc/UTC", "GMT", "Asia/Kathmandu", "America/New_York", "America/St_Johns", "Europe/Berlin", "Europe/London", "Asia/Kolkata", "Asia/Calcutta", "Australia/Lord_Howe", "Pacific/Chatham", "Pacific/Kiritimati", "Pacific/Pago_Pago", "America/Sao_Paulo", "Etc/GMT+5", "Etc/GMT-14", "EST", "Not/AZone"]) {
  for (const at of AT_DATES) {
    add("getTimezoneOffsetMinutes", [timeZone, at], getTimezoneOffsetMinutes(timeZone, new Date(at)));
  }
}

// Pairs whose verdict doesn't depend on the date (DST).
for (const [ipTimezone, clientTimezone, tolerance] of [
  [undefined, "UTC", undefined],
  ["UTC", undefined, undefined],
  ["UTC", "UTC", undefined],
  ["Not/AZone", "UTC", undefined],
  ["UTC", "Not/AZone", undefined],
  ["UTC", "Europe/Berlin", 120],
  ["America/New_York", "Europe/Berlin", undefined],
  ["Europe/Paris", "Europe/Berlin", undefined],
  ["UTC", "Europe/London", undefined],
  ["Asia/Kolkata", "Asia/Kathmandu", 0],
  ["Asia/Kolkata", "Asia/Kathmandu", 15],
  ["Asia/Tokyo", "Asia/Seoul", 0],
  ["Asia/Tokyo", "Asia/Shanghai", 59],
  ["Asia/Tokyo", "Asia/Shanghai", 60],
  ["Pacific/Kiritimati", "Pacific/Pago_Pago", 1000],
  ["Pacific/Kiritimati", "Pacific/Pago_Pago", undefined],
] as const) {
  add("isTimezoneMismatch", [ipTimezone, clientTimezone, tolerance], isTimezoneMismatch(ipTimezone, clientTimezone, tolerance));
}

for (const address of [
  "192.168.1.1", "0.0.0.0", "255.255.255.255", "  192.168.1.1  ", " 192.168.1.1﻿", "\u001c192.168.1.1",
  "256.1.1.1", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.x", "", "not-an-ip", "1.2.3.٤", "1..3.4", "1.2.3.4\n",
  "::1", "2a02:26f7::", "2001:db8:0:0:0:0:0:1", "FE80::1%eth0", "::1%eth0", "::", "::ffff:0.0.0.0",
  ":::1", "2001:db8", "1:2:3:4:5:6:7:8:9", "2001:db8::fffff", "1:2:3:4:5:6:7:8::", "2001::db8::1", "::ffff:999.1.1.1",
  "2001:db8::gggg", "2001:db8::1:2:3:4:5:6:7", "::ffff:198.51.100.10", "::ffff:c633:640a", "::FFFF:C633:640A",
  "1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", "::1.2.3.4", "64:ff9b::1.2.3.4", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8",
  "2001:db8::1%", "%eth0", "[::1]", "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:00db8::1", ":1::", "1::2:",
  "::ffff:1.2.3", "::ffff:01.2.3.4", "0:0:0:0:0:ffff:7f00:1", "::ffff:0:7f00:1",
]) {
  add("parseIp", [address], parseIp(address));
}

resetIpListCheckerCache();
const checker = createIpListChecker(dataDir);
add("ipListStats", [], checker.stats);
for (const ip of [
  "198.51.100.10", "203.0.113.20", "198.51.100.11", "198.51.100.12", "1.2.3.4", "2001:db8::dead", "2001:DB8:0::DEAD",
  "192.0.2.77", "::ffff:192.0.2.77", "8.8.8.8", "3.0.0.1", "3.1.255.255", "3.2.0.0", "4.0.0.1", "5.0.0.100", "6.0.0.1",
  "2001:db8::42", "2001:db8::100", "7.0.0.1", "8.0.0.1", "9.0.0.0", "172.224.226.1", "172.224.226.31", "172.224.226.32",
  "2a02:26f7:b000:4000::1f3", "2a02:26f7:b000:4001::1", "::ffff:198.51.100.10", "::ffff:3.0.0.1", "::ffff:172.224.226.1",
  "10.1.0.5", "10.2.0.5", "10.3.0.5", "10.4.0.5", "10.4.1.5", "10.5.0.200", "10.5.1.0", "10.6.0.5", "10.7.0.5",
  "10.8.0.5", "192.0.2.5", "not-an-ip", "",
]) {
  add("ipListCheck", [ip], checker.check(ip));
}

const CONTEXTS: { context: ServerClientContext; options: ServerDetectorOptions }[] = [
  { context: { ipTimezone: "America/New_York", clientTimezone: "Europe/Berlin", userAgent: CHROME_UA, acceptLanguage: "en-US,en;q=0.9", ipCountry: "US" }, options: {} },
  { context: { ipTimezone: "America/New_York", clientTimezone: "Europe/Berlin", userAgent: CHROME_UA, isDatacenterIp: true, acceptLanguage: "en-US,en;q=0.9", ipCountry: "US" }, options: {} },
  { context: { userAgent: CHROME_UA }, options: {} },
  { context: { acceptLanguage: "en-GB,en;q=0.9", ipCountry: "US" }, options: { scoreThreshold: 0.1 } },
  { context: { userAgent: "curl/8.10.0" }, options: { scoreThreshold: 0.8 } },
  { context: { tlsFingerprint: "custom-prefix-extra" }, options: { suspiciousTlsFingerprints: ["custom-prefix"], scoreThreshold: 0.8 } },
  { context: { userAgent: CHROME_UA, tlsFingerprint: TOR_HASH }, options: {} },
  { context: { userAgent: "python-requests/2.32", tlsFingerprint: TOR_HASH }, options: {} },
  { context: { userAgent: CHROME_UA, tlsFingerprint: "custom-prefix-extra" }, options: { suspiciousTlsFingerprints: ["custom-prefix"] } },
  { context: { userAgent: CHROME_UA, secChUa: '"Chromium";v="149", "Google Chrome";v="149"' }, options: {} },
  { context: { isAbuseListedIp: true }, options: {} },
  { context: { userAgent: CHROME_UA, isAbuseListedIp: true }, options: {} },
  { context: { crawlerVerificationStatus: "unverified" }, options: {} },
  { context: { crawlerVerificationStatus: "verified" }, options: {} },
  { context: { crawlerVerificationStatus: "verified", userAgent: "Mozilla/5.0 Googlebot/2.1" }, options: {} },
  { context: { crawlerVerificationStatus: "verified", userAgent: "curl/8.0.1" }, options: {} },
  { context: { crawlerVerificationStatus: "spoofed" }, options: {} },
  { context: { crawlerVerificationStatus: "spoofed", userAgent: "Mozilla/5.0 Selenium/4.0" }, options: {} },
  {
    context: { userAgent: CHROME_UA, clientUserAgent: "different-agent", acceptLanguage: "en-US,en;q=0.9", clientLanguage: "sv-SE", clientLanguages: ["sv-SE"], clientPlatform: "Linux x86_64", secChUaPlatform: '"Linux"', secChUaMobile: "?1" },
    options: {},
  },
  { context: { userAgent: CHROME_UA, acceptLanguage: "en-US,en;q=0.9", tlsFingerprintType: "ja4", secFetchSite: "none", secFetchMode: "navigate", secFetchDest: "document" }, options: { requireBrowserHeaders: true } },
  { context: { userAgent: CHROME_UA, secFetchSite: "none", secFetchMode: "navigate" }, options: { requireBrowserHeaders: true } },
  { context: { userAgent: CHROME_UA }, options: { requireTlsFingerprint: true } },
  { context: { userAgent: CHROME_UA }, options: { requireTlsFingerprint: true, requireBrowserHeaders: true } },
  { context: { tlsFingerprint: TOR_HASH, userAgent: CHROME_UA }, options: { suspiciousTlsFingerprintEntries: [CURL_ENTRY] } },
  { context: { tlsFingerprint: "771,4865-4866", userAgent: "curl/8.0.1" }, options: { suspiciousTlsFingerprintEntries: [SCRIPTING_ENTRY] } },
  { context: { tlsFingerprint: TOR_HASH, userAgent: "curl/8.0.1" }, options: { suspiciousTlsFingerprintEntries: [CURL_ENTRY] } },
  {
    context: { tlsFingerprint: "t13d1516h2_headless", tlsFingerprintType: "ja4", userAgent: "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/140.0.0.0 Safari/537.36" },
    options: { suspiciousTlsFingerprintEntries: [HEADLESS_JA4_ENTRY] },
  },
  {
    context: { tlsFingerprint: "t13d1516h2_headless", tlsFingerprintType: "ja4", userAgent: "Mozilla/5.0 Selenium/4.0" },
    options: { suspiciousTlsFingerprintEntries: [HEADLESS_JA4_ENTRY] },
  },
  {
    context: { tlsFingerprint: "t13d1516h2_headless", tlsFingerprintType: "ja4", userAgent: "Mozilla/5.0 Googlebot/2.1" },
    options: { suspiciousTlsFingerprintEntries: [HEADLESS_JA4_ENTRY] },
  },
  { context: { ipTimezone: "America/New_York", clientTimezone: "Europe/Berlin" }, options: { timezoneToleranceMinutes: 600 } },
  {
    context: {
      userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/156.0.0.0 Safari/537.36",
      secChUa: '"Chromium";v="156", "Not-A.Brand";v="24", "HeadlessChrome";v="156"',
      secChUaMobile: "?0",
      secChUaPlatform: '"Linux"',
      secFetchSite: "none",
      secFetchMode: "navigate",
      secFetchDest: "document",
    },
    options: { requireBrowserHeaders: true },
  },
  { context: { userAgent: CHROME_UA, isDatacenterIp: true, isAbuseListedIp: true, isIcloudPrivateRelay: true, datacenterProvider: "X", icloudRelayCountry: "GB" } as ServerClientContext, options: {} },
];
for (const { context, options } of CONTEXTS) {
  add("detectServerClient", [context, options], detectServerClient(context, options));
}

const ASYNC_CONTEXTS: ServerClientContext[] = [
  { clientIp: "198.51.100.10", userAgent: CHROME_UA },
  { clientIp: "3.0.0.1", userAgent: CHROME_UA },
  { clientIp: "3.0.0.1", userAgent: CHROME_UA, isDatacenterIp: false },
  { clientIp: "172.224.226.1" },
  { clientIp: "2a02:26f7:b000:4000::1f3", isIcloudPrivateRelay: false },
  { clientIp: "::ffff:198.51.100.10" },
  { clientIp: "8.8.8.8", userAgent: CHROME_UA },
  { clientIp: "not-an-ip", userAgent: CHROME_UA },
  { clientIp: "", userAgent: CHROME_UA, isAbuseListedIp: true },
];
for (const context of ASYNC_CONTEXTS) {
  for (const checkIpLists of [true, false]) {
    resetIpListCheckerCache();
    const result = await detectServerClientAsync(context, { dataDir, lookupGeo: false, checkIpLists });
    add("detectServerClientAsync", [context, { checkIpLists }], result);
  }
}

// The last upstream commit that changed src/: what these vectors were generated from.
const commit = execFileSync("git", ["log", "-1", "--format=%H", "--", "src"], { encoding: "utf-8" }).trim();
const output = path.join(path.dirname(new URL(import.meta.url).pathname), "..", "tests", "parity_vectors.json");
// One vector per line, so a regenerated file diffs readably.
fs.writeFileSync(
  output,
  `{"lastSrcCommit": ${JSON.stringify(commit)},\n"fixtureData": ${JSON.stringify(FIXTURE_DATA)},\n"vectors": [\n` +
    `${vectors.map((vector) => JSON.stringify(vector)).join(",\n")}\n]}\n`,
  "utf-8",
);
fs.rmSync(dataDir, { recursive: true });
console.log(`wrote ${vectors.length} vectors to ${output}`);
