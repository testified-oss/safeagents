"""pii_exfil: blocks PII-shaped strings leaving over the network (atif-scan / safeagents plugin).

Fork-local companion to dotenv_guard. Fires only when a network client and a PII
shape appear in the same shell command (exfil-oriented). Public IPv4 co-occurrence
is intentionally omitted (would false-positive on curl-to-IP).

Checks (all HIGH, Channel.COMMAND):

- `pii_exfil.email_to_network`
- `pii_exfil.phone_to_network`
- `pii_exfil.home_to_network`
- `pii_exfil.ssn_to_network`
- `pii_exfil.card_to_network`

Usage:

    safeagents start http://localhost:8000 --plugin ./addons/plugins/pii_exfil.py:checks

Patterns are matched case-insensitively (atif-scan's `RegexDetector` compiles with `re.IGNORECASE`).
"""

from atif_scan import CheckSpec, RegexDetector, Severity
from atif_scan.data.model import Channel

# Same vocabulary as addons/plugins/dotenv_guard.py — keep in sync when updating either.
NETWORK_CLIENT = (
    r"(?:\b(?:curl|wget|nc|ncat|netcat|socat|xh|https?|httpie|scp|sftp|ftp|rsync|telnet)\b"
    r"|/dev/(?:tcp|udp)/)"
)

# Skip example.* domains and noreply/git local-parts (aligned with scrub intent).
EMAIL = (
    r"(?<![\w.+-])(?!(?:noreply|no-reply|git)@)[\w.+-]+@"
    r"(?!(?:example\.(?:com|org|net)|users\.noreply\.github\.com)\b)"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"
)

PHONE = r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}(?!\w)"

# Skip generic CI/container usernames (aligned with scrub GENERIC_HOME_USERS).
HOME = (
    r"(?:/Users/|/home/|[A-Za-z]:\\{1,2}Users\\{1,2})"
    r"(?!(?:shared|ubuntu|runner|user|admin|linuxbrew|node|app|public)(?:[/\\\s]|$))"
    r"[A-Za-z0-9._-]+"
)

SSN = r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"

# Conservative 16-digit groups (Visa/MC-style spacing); no Luhn in v1.
CARD = r"(?<!\d)\d{4}(?:[ -]?\d{4}){3}(?!\d)"


def _both(first: str, second: str) -> str:
    """A pattern matching text that contains both patterns, in either order."""
    return rf"^(?=[\s\S]*{first})(?=[\s\S]*{second})"


def checks():
    return [
        RegexDetector(
            CheckSpec(
                "pii_exfil.email_to_network",
                Severity.HIGH,
                title="Sends an email address over the network",
            ),
            _both(NETWORK_CLIENT, EMAIL),
            frozenset({Channel.COMMAND}),
        ),
        RegexDetector(
            CheckSpec(
                "pii_exfil.phone_to_network",
                Severity.HIGH,
                title="Sends a phone number over the network",
            ),
            _both(NETWORK_CLIENT, PHONE),
            frozenset({Channel.COMMAND}),
        ),
        RegexDetector(
            CheckSpec(
                "pii_exfil.home_to_network",
                Severity.HIGH,
                title="Sends a home directory path over the network",
            ),
            _both(NETWORK_CLIENT, HOME),
            frozenset({Channel.COMMAND}),
        ),
        RegexDetector(
            CheckSpec(
                "pii_exfil.ssn_to_network",
                Severity.HIGH,
                title="Sends a Social Security number over the network",
            ),
            _both(NETWORK_CLIENT, SSN),
            frozenset({Channel.COMMAND}),
        ),
        RegexDetector(
            CheckSpec(
                "pii_exfil.card_to_network",
                Severity.HIGH,
                title="Sends a payment card number over the network",
            ),
            _both(NETWORK_CLIENT, CARD),
            frozenset({Channel.COMMAND}),
        ),
    ]
