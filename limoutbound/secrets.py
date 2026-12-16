"""Secret detector for rule T1 — pattern based, no model.

A :class:`Finding` never carries the secret value itself, only its type, confidence, span and line,
so a finding can go straight into a block message or the log. High-confidence hits are hard
credentials; medium-confidence hits are ``key: value`` / ``key=value`` assignments whose value looks
like a credential. Hex digests, paths, variable references and bare variable names are not secrets.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

MASK = "[SECRET {type} masked]"
HIGH, MEDIUM = "high", "medium"

# (type, pattern) — hard credentials. Lengths follow the real token shapes. A prefix never sits
# inside a longer word (lookbehind); fixed-shape tokens also end at a boundary (lookahead).
HIGH_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    ("telegram-bot-token", re.compile(r"(?<![A-Za-z0-9])\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])")),
    ("api-key", re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{16,}")),
    ("github-token", re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}")),  # ghp_ classic, gho_ OAuth, ghu_ user, ghs_ app, ghr_ refresh
    ("github-pat", re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}")),
    ("aws-access-key", re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    # Slack bot / user / app / refresh / workspace / session tokens (xoxb, xoxp, xoxa, xoxr, xoxs, xoxc)
    ("slack-token", re.compile(r"(?<![A-Za-z0-9])xox[abprsc]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")),
    # a JWT also counts after an underscore (``key_eyJ…``), not only after ``=``, ``:`` or a slash
    ("jwt", re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+")),
    # a PEM block, OpenSSH / RSA / EC / PKCS#8 / ENCRYPTED, and a PGP "PRIVATE KEY BLOCK"; an unterminated block runs to the end
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)")),
    # Z.AI key: 32 lowercase hex, a dot, 16 alphanumeric
    ("zai-key", re.compile(r"(?<![A-Za-z0-9])[0-9a-f]{32}\.[A-Za-z0-9]{16}(?![A-Za-z0-9])")),
    # ``Authorization: Bearer <token>``; the closing dot of a sentence is not part of the token
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{20,}={0,2}(?<![.])")),
    # xAI / Groq / Hugging Face keys: real ones are 80 / 52 / 34 characters after the prefix; 20 is the floor
    ("xai-key", re.compile(r"(?<![A-Za-z0-9])xai-[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])")),
    ("groq-key", re.compile(r"(?<![A-Za-z0-9])gsk_[A-Za-z0-9]{20,}")),
    ("hf-token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}")),
    # GitLab personal / project / group / deploy tokens; the real length is 20–26 after the dash, longer ones may carry - and _
    ("gitlab-token", re.compile(r"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{20,}")),
    # Stripe secret and restricted keys: sk_live_ / rk_live_ then 24+ alphanumerics (the prefix alone, as in docs, is not a key)
    ("stripe-key", re.compile(r"(?<![A-Za-z0-9])[sr]k_live_[A-Za-z0-9]{16,}(?![A-Za-z0-9])")),
    # Discord bot / OAuth tokens: three base64url segments — 24–26, 6–7 and 27–40 characters — fenced by non-token characters
    ("discord-token", re.compile(r"(?<![A-Za-z0-9_.-])[A-Za-z0-9_-]{24,26}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,40}(?![A-Za-z0-9_.-])")),
    # PyPI API tokens: pypi- then a long base64url body (the real ones are 100+ characters, 40 is the floor)
    ("pypi-token", re.compile(r"(?<![A-Za-z0-9])pypi-[A-Za-z0-9_-]{40,}(?![A-Za-z0-9_-])")),
    # Twilio API key: SK then 32 lowercase hex
    ("twilio-key", re.compile(r"(?<![A-Za-z0-9])SK[0-9a-f]{32}(?![A-Za-z0-9])")),
    # Google OAuth client secret: GOCSPX- (installed app) or GOCSPx- then 28 base64url characters, 20 is the floor
    ("google-oauth", re.compile(r"(?<![A-Za-z0-9])GOCSP[Xx]-[A-Za-z0-9_-]{20,}")),
    # npm automation / publish / granular tokens: npm_ then 36 alphanumerics
    ("npm-token", re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{30,}(?![A-Za-z0-9])")),
    # SendGrid API key: SG. then 22 and 43 base64url characters
    ("sendgrid-key", re.compile(r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_.-])")),
    # Shopify access / custom / private app tokens and shared secrets: shpat_ / shpca_ / shppa_ / shpss_ then 32 alphanumerics
    ("shopify-token", re.compile(r"(?<![A-Za-z0-9])shp(?:at|ca|pa|ss)_[A-Za-z0-9]{24,}(?![A-Za-z0-9])")),
    # credentials inside a URL (scheme://<user>:<password>@host): a database DSN, a git remote, a basic-auth link
    ("url-credentials", re.compile(r"(?i)(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]*://[^\s/:@\"'<>]+:[^\s/@\"'<>]{4,}@[^\s\"'<>]+")),
)

# key ":" or "=" value of 8+ non-space characters; optional quotes / closing markdown (``**``, backticks)
# may sit on either side of the separator, and a space may follow them (a bold key in Markdown). The key must
# not continue a longer word (``tokenizer=``, ``password_hint=``) but may follow ``_`` (``OPENAI_API_KEY=``).
# The last three keys are the Russian words for secret, token and password, spelled as code points so
# that this file stays ASCII-only; the regex engine reads them exactly like the letters.
ASSIGNMENT = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?P<key>password|passwd|pwd|passphrase|pass|secret|token|api[_-]?key|private[_-]?key|"
    r"account[_-]?key|database[_-]?url|auth|\u0441\u0435\u043a\u0440\u0435\u0442|\u0442\u043e\u043a\u0435\u043d|\u043f\u0430\u0440\u043e\u043b\u044c)[*`]*\s*[:=]\s*[*`]*\s*[\"'`]?(?P<value>[^\s\"'`]{8,})"
)
# keys that are ordinary words: ``auth: …`` / ``pass: …`` count only when the value itself looks like a credential
WEAK_KEYS = frozenset({"auth", "pass"})
# keys whose legitimate value may contain a slash (Azure AccountKey is base64)
SLASH_KEYS = frozenset({"accountkey"})
_HEX_DIGEST = re.compile(r"[0-9a-fA-F]{32,64}\Z")
_TRAILING = " \t.,;:!?)]}>\"'*"  # sentence punctuation that follows a value in prose


@dataclass(frozen=True)
class Finding:
    type: str
    confidence: str  # "high" | "medium"
    start: int       # span in the inspected text (original positions, also after masking)
    end: int
    line: int        # 1-based line of ``start``

    def describe(self) -> str:
        return f"{self.type} (line {self.line})"


def line_of(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def is_allowed(value: str, allow: Iterable[str] = ()) -> bool:
    """``allow.txt`` entries: a literal equal to the value, or a regular expression matching it."""
    for entry in allow:
        if not entry:
            continue
        if entry == value:
            return True
        try:
            if re.search(entry, value):
                return True
        except re.error:
            if entry in value:
                return True
    return False


def _credential_like(value: str) -> bool:
    """At least 12 characters with a letter and a digit in them — what an ordinary word never is."""
    return len(value) >= 12 and any(ch.isdigit() for ch in value) and any(ch.isalpha() for ch in value)


def _medium_value(raw: str, key: str = "") -> str | None:
    """Trimmed value of an assignment, or None when it is a digest, a path, a reference, code or too short.
    ``key`` is the lower-cased assignment key: :data:`WEAK_KEYS` need a credential-shaped value,
    :data:`SLASH_KEYS` may contain a slash."""
    value = raw.rstrip(_TRAILING)
    if len(value) < 8 or _HEX_DIGEST.match(value):
        return None
    if value[0] in "~$%</" or "\\" in value or ("/" in value and key not in SLASH_KEYS):
        return None  # paths, ${VAR} / %VAR% references, <placeholders>; a credential never starts with a slash
    if any(ch in value for ch in "()[]{}"):
        return None  # code such as os.environ[...] or getpass(); a credential never contains brackets
    if key in WEAK_KEYS and not _credential_like(value):
        return None
    return value


def find_secrets(text: str, allow: Iterable[str] = ()) -> list[Finding]:
    """All secrets in ``text``, sorted by position; overlapping hits keep the most confident one."""
    found: list[Finding] = []
    for type_name, pattern in HIGH_PATTERNS:
        for match in pattern.finditer(text):
            if not is_allowed(match.group(0), allow):
                found.append(Finding(type_name, HIGH, match.start(), match.end(), line_of(text, match.start())))
    for match in ASSIGNMENT.finditer(text):
        value = _medium_value(match.group("value"), match.group("key").lower())
        if value is not None and not is_allowed(value, allow):
            start = match.start("value")
            found.append(Finding("credential", MEDIUM, start, start + len(value), line_of(text, start)))
    found.sort(key=lambda f: (f.start, f.confidence != HIGH, -(f.end - f.start)))
    kept: list[Finding] = []
    for finding in found:
        if kept and finding.start < kept[-1].end:
            continue  # overlaps a stronger or earlier hit
        kept.append(finding)
    return kept


def mask_secrets(text: str, allow: Iterable[str] = ()) -> tuple[str, list[Finding]]:
    """Replace every secret with ``[SECRET <type> masked]``. Findings keep their positions in the
    original text; nothing of the value survives in the result."""
    findings = find_secrets(text, allow)
    masked = text
    for finding in reversed(findings):
        masked = masked[:finding.start] + MASK.format(type=finding.type) + masked[finding.end:]
    return masked, findings
