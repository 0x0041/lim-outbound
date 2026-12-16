"""Fake credentials and private-term markers for the tests, assembled from pieces at import time.

No file under the plugin may contain a literal that the detectors recognise — enabling the plugin
would then block later edits of these very files (write_file and patch go through rule T1), and the
release gate runs both detectors over the whole tree. ``test_selfcheck.py`` scans every source file
and fails when such a literal appears. Never join a key and its value by implicit concatenation
(``"token=" "value"``): the detector reads the source text, not the AST.
"""
import base64

TELEGRAM_SECRET = "AAF" + "1234567890" + "abcdefghij" + "KLMNOPQRSTuv"  # 35 characters after <id>:
TELEGRAM = "1234567890:" + TELEGRAM_SECRET


def rep(body: str, n: int) -> str:
    return (body * (n // len(body) + 1))[:n]


def pem(kind: str = "OPENSSH") -> str:
    body = base64.b64encode(b"not a key, only fixture body material " * 2).decode()
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return "-----BEGIN " + kind + " PRIVATE KEY-----\n" + lines + "\n-----END " + kind + " PRIVATE KEY-----"


def pgp() -> str:
    """An ASCII-armoured PGP secret key: the header says ``PRIVATE KEY BLOCK``."""
    body = base64.b64encode(b"not a key, only fixture body material " * 2).decode()
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return "-----BEGIN " + "PGP " + "PRIVATE KEY BLOCK-----\n" + lines + "\n-----END " + "PGP " + "PRIVATE KEY BLOCK-----"


# The built-in private-term markers of rule T2 (limoutbound/paths.py), built the same way: the macOS
# home prefix with a neutral user name, the tilde shortcut, the Obsidian note-vault folder name and
# the Hermes settings folder.
HOME_PREFIX = "/Us" + "ers/"
HOME_DIR = HOME_PREFIX + "alex"
TILDE = "~" + "/"
VAULT = "Obsidian" + " Vault"
SETTINGS_DIR = ".her" + "mes"

HIGH_SAMPLES = {
    "telegram-bot-token": TELEGRAM,
    "api-key": "sk-" + rep("A1b2C3d4E5", 20),
    "github-token": "ghp_" + rep("A1b2C3d4E5", 20),
    "github-pat": "github_pat_" + rep("A1b2C3d4E5", 20),
    "aws-access-key": "AKIA" + rep("ABCDEFGHIJ", 16),
    "slack-token": "xoxb-" + rep("1234567890", 20),
    "google-api-key": "AIza" + rep("abcdefghij", 35),
    "jwt": "eyJ" + rep("hbGciOi", 8) + ".eyJ" + rep("zdWIiOi", 8) + "." + rep("dozjgMKc", 10),
    "private-key": pem(),
    "zai-key": rep("0123456789abcdef", 32) + "." + rep("AbCdEf012345", 16),
    "bearer-token": "Bearer " + "AbC-dEf_01.23" * 2,
    "xai-key": "xai-" + rep("AbCdEf012345", 20),
    "groq-key": "gsk_" + rep("AbCdEf012345", 20),
    "hf-token": "hf_" + rep("AbCdEf012345", 20),
    # families added after the second review: provider tokens by their real shape
    "gitlab-token": "glpat-" + rep("A1b2C3d4E5", 20),
    "stripe-key": "sk_live_" + rep("A1b2C3d4E5", 24),
    "discord-token": rep("A1b2C3d4E5", 24) + "." + rep("a1b2c3", 6) + "." + rep("A1b2C3d4E5", 27),
    "pypi-token": "pypi-" + rep("A1b2C3d4E5", 20) + "vcmc" + rep("A1b2C3d4E5", 50),
    "twilio-key": "SK" + rep("0123456789abcdef", 32),
    "google-oauth": "GOCSPX-" + rep("A1b2C3d4E5", 28),
    "npm-token": "npm_" + rep("A1b2C3d4E5", 36),
    "sendgrid-key": "SG." + rep("A1b2C3d4E5", 22) + "." + rep("A1b2C3d4E5", 43),
    "shopify-token": "shpat_" + rep("A1b2C3d4E5", 32),
    "url-credentials": "postgresql://" + "app:" + rep("S3cret", 15) + "@db.example.com/app",
}

# a PGP secret key block: the header is ``PRIVATE KEY BLOCK``, the finding type is still ``private-key``
PGP_PRIVATE_KEY = pgp()

# other prefixes of the same families, caught by the same patterns
EXTRA_SAMPLES = {
    "github-token": ["gho_" + rep("A1b2C3d4E5", 36), "ghu_" + rep("A1b2C3d4E5", 36), "ghs_" + rep("A1b2C3d4E5", 36),
                     "ghr_" + rep("A1b2C3d4E5", 36)],
    "stripe-key": ["rk_live_" + rep("A1b2C3d4E5", 24)],
    "slack-token": ["xoxc-" + rep("1234567890", 20), "xoxp-" + rep("1234567890", 24), "xoxs-" + rep("1234567890", 20)],
    "google-oauth": ["GOCSPx-" + rep("A1b2C3d4E5", 28)],
    "shopify-token": ["shpca_" + rep("A1b2C3d4E5", 32), "shppa_" + rep("A1b2C3d4E5", 32), "shpss_" + rep("A1b2C3d4E5", 32)],
    "url-credentials": ["https://" + "admin:" + rep("Pa55w0rd", 8) + "@intranet.example.com/",
                        "mysql://" + "root:" + rep("toor", 5) + "@10.0.0.5:3306/db"],
}

# the Russian keys of the assignment pattern, spelled as code points like in limoutbound/secrets.py
RU_SECRET, RU_TOKEN, RU_PASSWORD = "\u0441\u0435\u043a\u0440\u0435\u0442", "\u0442\u043e\u043a\u0435\u043d", "\u043f\u0430\u0440\u043e\u043b\u044c"

# (key part, value part) joined at runtime; the detector must flag the joined text with the given value
MEDIUM_SAMPLES = (
    (("password=", "correct-horse-battery-staple"), "correct-horse-battery-staple"),
    (('API_KEY: "', 'abcdefgh12345678"'), "abcdefgh12345678"),
    ((RU_SECRET + ": ", "very-secret-value-01"), "very-secret-value-01"),
    ((RU_PASSWORD + ' = "', 'MyStr0ngPass!"'), "MyStr0ngPass"),
    (("Password: ", "Hunter2Hunter2Hunter2."), "Hunter2Hunter2Hunter2"),
    (("**" + RU_PASSWORD.title() + ":** ", "Tr0ub4dor&3x"), "Tr0ub4dor&3x"),
    # keys added after the second review
    (("pwd=", "correct-horse-battery-staple"), "correct-horse-battery-staple"),
    (("passphrase: ", "Tr0ub4dor&3xWords"), "Tr0ub4dor&3xWords"),
    (("private_key=", "abcdefgh12345678"), "abcdefgh12345678"),
    (("auth: ", "BearerAbC1234567890"), "BearerAbC1234567890"),
    (("AccountKey=", rep("A1b2C3d4E5/+", 60) + "=="), rep("A1b2C3d4E5/+", 60) + "=="),
    # keys added after the third review
    (("pass=", "abcdefgh12345678"), "abcdefgh12345678"),
)

# ordinary text next to the new families: prefixes without a value, words, URLs without a password
PLAIN_TEXTS = (
    "npm install react && npm run build", "the npm_ prefix", "use the sk_live_ prefix for live keys",
    "GOCSPX- and GOCSPx- are Google client secret prefixes", "SG. keys are SendGrid", "shpat_ is a Shopify token prefix",
    "glpat- tokens", "gho_/ghu_/ghs_/ghr_ prefixes", "pypi- prefix", "xoxc- session tokens",
    "postgresql://localhost:5432/app", "postgres://app@db.example.com/x", "https://example.com/a/b:c@d",
    "ssh://git@github.com/org/repo.git", "version 1.2.3 and 2024.10.15", "SK12345678",
    "auth: authentication is required", "auth = oauth2", "auth: Bearer", "the auth server",
    "pwd: /home/alex/project", "pwd=ls", "passphrase", "private_key: " + TILDE + ".ssh/id_ed25519",
    "AccountKey=«redacted-secret»", "DATABASE_URL=postgres://app@db.example.com/x", "tokenizer" + "=" + "abcdefgh12345678",
    "pass: authentication is required", "pass = 12345678", "xoxo-hugs-and-kisses-forever",
)


def medium(entry) -> str:
    """Joined text of a ``MEDIUM_SAMPLES`` entry or of its ``(key part, value part)`` pair."""
    return "".join(entry[0] if isinstance(entry[0], (tuple, list)) else entry)


DUMMY_KEY, DUMMY_VALUE = "token=", "dummy-" + "token-12345678"
DUMMY = DUMMY_KEY + DUMMY_VALUE
