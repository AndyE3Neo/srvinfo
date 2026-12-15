"""check_secrets.py — scan files for credentials before they reach the repository.

The inventory and the docs are meant to contain references to secrets, never the
secrets themselves. The collector redacts on the host, but redaction is a
best-effort filter, so this is the second layer: it runs over everything that is
about to be committed and fails loudly.

Detection is pattern-based and deliberately noisy in the right direction: a false
positive costs one review, a false negative costs a key.

Usage
-----
    python tools/check_secrets.py                  # inventory/, docs/, diagrams/, audit-raw/
    python tools/check_secrets.py path [path ...]
    python tools/check_secrets.py --quiet
"""

from __future__ import annotations

import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(HERE, ".."))

DEFAULT_PATHS = ["inventory", "docs", "diagrams", "audit-raw", "tools/content"]

SCAN_EXTENSIONS = {".md", ".yaml", ".yml", ".json", ".txt", ".mmd", ".log", ".audit",
                   ".sh", ".env", ".conf", ".ini", ".pem", ".key"}

# Paths that are allowed to contain secret-shaped text because they ARE the
# scanners, fixtures or documentation of the patterns themselves.
ALLOWED_FILES = {
    os.path.join("tools", "check_secrets.py"),
    os.path.join("tools", "collect.sh"),
    os.path.join("tools", "content", "audit.md"),
}

# AmneziaWG obfuscation parameters. These are NOT keys, so no key-oriented rule
# catches them, but publishing them is worse than publishing a public key: the set
# (Jc/Jmin/Jmax/S1-S4/H1-H4 plus the I1-I5 fake packets) IS the fingerprint of the
# tunnel. A DPI system holding these values can recognise the connection and the
# obfuscation stops working. They must never be committed.
#
# `i1 = <r 2><b 0x0463646e73...>` is an AmneziaWG junk packet; decoded, that example
# is a fake DNS query for cdn.icloud.com.
#
# TWO FORMS. The parameters normally sit on their own line, which `^\s*` caught. They
# also appear INLINE, in JSON (`"jc": 3`) or flow YAML (`{jc: 3, jmin: 10}`), where
# they are preceded by `{`, `,` or a quote — never a line start. Those passed the
# scanner untouched. The lookbehind `(?<![A-Za-z0-9_])` admits either form while
# still refusing to fire in the middle of a longer word (`majc:` is not a parameter),
# and the optional quote on both sides covers `"jc": 3` and `'s1': 12`.
#
# THE VALUE MUST LOOK LIKE A PARAMETER. `s[1-4]` is a two-character token that also
# starts ordinary IAM action names, so a bare `\S+` value flagged the documentation
# sentence "у ключа нет права `s3:DeleteObject`" as a leaked obfuscation parameter —
# an ERROR that failed the build. Every real value is one of two shapes: a number or
# a numeric range (`jc: 6`, `h1: 118845844-503943929`), or a junk packet, which
# always begins with `<` (`i1: <r 2><b 0x0463646e73>`). Anything else after the
# colon is prose, not a parameter, so it is left alone: the rule still detects the
# fingerprint without firing on `s3:GetObject` or `s3:DeleteObject`.
AWG_PARAM_RE = re.compile(
    r"(?<![A-Za-z0-9_])[\"']?(jc|jmin|jmax|junk|s[1-4]|h[1-4]|i[1-5])[\"']?\s*[:=]\s*"
    r"(?!\[REDACTED[^\]]*\]|REDACTED\b)"
    r"(?:\d[\d\s,.-]*|<)",
    re.I | re.M,
)

# AmneziaWG 2.0 fields. `awg show` also prints the header protection key (base64),
# the content padding range and two switches. The set is the same kind of tunnel
# fingerprint as jc/jmin and must not be committed either. Values differ in shape
# from the numeric parameters above: the header key is base64, the padding is a
# range like `32-128`, the switches are `off`/`on`. A value in any of those shapes
# is what we flag; an empty field (stripped) is not.
AWG_EXTRA_RE = re.compile(
    r"(?<![A-Za-z0-9_])(header protection key|content padding addition|"
    r"random trailers|disable cookies)[ \t]*[:=][ \t]*"
    r"(?!\[REDACTED[^\]]*\]|REDACTED\b)"
    r"\S",
    re.I | re.M,
)


# Rules are ordered: the first match on a line wins, so the most specific and the
# most dangerous patterns come first.
RULES = [
    # --- private key material: always fatal
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "error",
     "PEM private key block"),
    # `wg show` prints "private key: <base64>" (lowercase, colon); wg config files
    # use "PrivateKey = <base64>". Both spellings must be caught.
    (re.compile(r"^\s*private[\s_-]?key\s*[:=]\s*(?!\[REDACTED[^\]]*\]|REDACTED\b)\S+", re.I | re.M), "error",
     "WireGuard private key"),
    (re.compile(r"^\s*preshared[\s_-]?key\s*[:=]\s*(?!\[REDACTED[^\]]*\]|REDACTED\b)\S+", re.I | re.M), "error",
     "WireGuard preshared key"),

    # --- AmneziaWG obfuscation fingerprint: fatal, because it defeats the obfuscation
    (AWG_PARAM_RE, "error",
     "AmneziaWG obfuscation parameter (reveals the tunnel fingerprint)"),
    (AWG_EXTRA_RE, "error",
     "AmneziaWG 2.0 obfuscation parameter (reveals the tunnel fingerprint)"),

    # --- cloud / API credentials
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "error", "AWS access key id"),
    (re.compile(r"\bASIA[0-9A-Z]{16}\b"), "error", "AWS temporary access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "error", "GitHub token"),
    (re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"), "error", "OpenAI-style API key"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "error", "Slack token"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "error", "Google API key"),

    # --- credentials embedded in URLs
    (re.compile(r"[a-z][a-z0-9+.\-]*://[^/\s:@]+:(?!\[REDACTED[^\]]*\]|REDACTED\b)[^/\s@]+@", re.I), "error",
     "credentials embedded in a URL"),

    # --- bearer tokens
    (re.compile(r"\bBearer\s+(?!\[REDACTED[^\]]*\]|REDACTED\b)\S{20,}", re.I), "error", "bearer token"),

    # --- assignments whose VALUE looks like a real secret (long, high entropy-ish)
    # The prefix lookbehind keeps names like DB_PASSWORD and CF_DNS_API_TOKEN
    # matching, which a plain \b would miss because `_` is a word character.
    (re.compile(r"(?<![A-Za-z0-9])(password|passwd|passphrase|secret|token|api[_-]?key|"
                r"apikey|client[_-]?secret|access[_-]?key|auth[_-]?token|private[_-]?key)"
                r"\s*[:=]\s*[\"']?(?!\[REDACTED[^\]]*\]|REDACTED\b|true|false|null|None|yes|no|\s*$)"
                r"([A-Za-z0-9+/=_\-]{12,})[\"']?", re.I), "error",
     "secret-looking value assigned to a secret-looking name"),

    # --- high-entropy blobs that look like keys rather than data
    (re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"), "warning",
     "long base64-like string (possible key)"),
]

# Things that look alarming but are documented as safe.
WHITELIST = [
    # Any redaction marker the collector writes, not just the plain one: it emits
    # [REDACTED], [REDACTED-AWG-PARAM] and [REDACTED key-like value]. Matching only
    # the base form made the scanner report the collector's own output as a leak.
    re.compile(r"\[REDACTED[^\]]*\]"),
    # Reference paths, e.g. vault://vps/ssh/vps-edge-01
    re.compile(r"vault://\S+"),
    re.compile(r"(1password|bitwarden|keepass|sops)://\S+"),
    # Documentation ranges are the sample fleet's addresses, not secrets.
    re.compile(r"\b(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}\b"),
    re.compile(r"\b2001:db8:[0-9a-f:]*\b", re.I),
    # WireGuard PUBLIC keys in the fixture are base64; they are not secret, and the
    # fixture is explicitly a test input. Public keys are named `public key`/`peer:`.
    re.compile(r"^(public key|peer)\s*[:=]", re.I),
    # Placeholder text the generator emits for gaps.
    re.compile(r"sha256:.*sample", re.I),
    re.compile(r"not documented", re.I),
]

# A base64 blob on a line whose key says "public" is a public key.
PUBLIC_CONTEXT = re.compile(r"(public[_ ]?key|peer|fingerprint|hash|digest|checksum|"
                            r"sha256|sha1|md5|id_rsa\.pub|\.pub\b)", re.I)

# A line naming a PRIVATE key is never a public key, whatever else it contains.
PRIVATE_CONTEXT = re.compile(r"private[\s_-]?key|preshared", re.I)

# Values that LOOK like a private key field but carry no secret: the redaction
# markers our own tooling writes, and the placeholders `wg` itself prints when it
# lacks permission to read the keys.
PLACEHOLDER_VALUES = re.compile(
    r"^\s*[a-z_ ]*\b(private[\s_-]?key|preshared[\s_-]?key)\s*[:=]\s*"
    r"(\(hidden\)|\[REDACTED\]|REDACTED|hidden|<hidden>|\*+|-+)?\s*$",
    re.I,
)


class Finding:
    def __init__(self, path, line_no, severity, rule, excerpt):
        self.path = path
        self.line_no = line_no
        self.severity = severity
        self.rule = rule
        self.excerpt = excerpt

    def __str__(self):
        relative = os.path.relpath(self.path, PROJECT_ROOT)
        return (f"{relative}:{self.line_no}: [{self.severity}] {self.rule}\n"
                f"      {self.excerpt}")


def _excerpt(line: str, limit: int = 100) -> str:
    """Show the offending line with any long token truncated."""
    text = line.strip()
    text = re.sub(r"([A-Za-z0-9+/=_\-]{24})[A-Za-z0-9+/=_\-]{8,}", r"\1…", text)
    return text[:limit] + ("…" if len(text) > limit else "")


def _whitelisted(line: str) -> bool:
    return any(pattern.search(line) for pattern in WHITELIST)


def scan_text(text: str, path: str = "<text>") -> list:
    """Return findings for a block of text."""
    findings: list = []
    for line_no, line in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
        if not line.strip():
            continue
        if _whitelisted(line):
            continue
        # `private key: (hidden)` and `private key: [REDACTED]` name a private key
        # but carry no secret: `wg` prints the placeholder when it cannot read the
        # key, and our own collector writes the marker after redaction. Flagging
        # these trains the reader to ignore the scanner.
        if PLACEHOLDER_VALUES.match(line):
            continue
        for pattern, severity, rule in RULES:
            if pattern.search(line):
                # A base64 blob in a clearly-public context is not a secret.
                if rule.startswith("long base64") and PUBLIC_CONTEXT.search(line):
                    continue
                findings.append(Finding(path, line_no, severity, rule, _excerpt(line)))
                break
    return findings


def scan_file(path: str) -> list:
    extension = os.path.splitext(path)[1].lower()
    if extension and extension not in SCAN_EXTENSIONS:
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return []
    return scan_text(text, path)


def scan_paths(paths: list) -> list:
    findings: list = []
    for target in paths:
        if os.path.isfile(target):
            findings.extend(scan_file(target))
            continue
        if not os.path.isdir(target):
            continue
        for root, dirs, names in os.walk(target):
            # Skip VCS and virtualenv noise.
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules",
                                                    ".venv", "vendor")]
            for name in names:
                path = os.path.join(root, name)
                relative = os.path.relpath(path, PROJECT_ROOT)
                if relative.replace("/", os.sep) in ALLOWED_FILES:
                    continue
                findings.extend(scan_file(path))
    return findings


def main(argv=None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    quiet = "--quiet" in args
    args = [a for a in args if a != "--quiet"]

    if args:
        targets = args
    else:
        targets = [os.path.join(PROJECT_ROOT, p) for p in DEFAULT_PATHS]

    findings = scan_paths(targets)
    errors = [f for f in findings if f.severity == "error"]
    warnings = [f for f in findings if f.severity == "warning"]

    if findings and not quiet:
        print(f"--- potential secrets ({len(findings)}) ---")
        for finding in findings:
            print(f"  {finding}")

    if errors:
        print(f"\nFAILED: {len(errors)} likely secret(s) found. "
              f"Do not commit these files; rotate the credential if it was ever pushed.")
        return 1
    if warnings and not quiet:
        print(f"\n{len(warnings)} warning(s): long opaque strings. "
              f"Confirm they are public keys or hashes, not credentials.")
    if not findings:
        print(f"NO SECRETS FOUND ({len(targets)} path(s) scanned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
