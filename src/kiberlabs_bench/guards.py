"""Production security boundary guards for KiberLabs automation engines."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import math
import random
import re
import socket
import sqlite3
import threading
import time
import unicodedata
import weakref
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_NET = ipaddress.ip_network("169.254.0.0/16")
_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_LOCAL_NAT64_NET = ipaddress.ip_network("64:ff9b:1::/48")

_INTERNAL_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
        "instance-data",
    }
)
_INTERNAL_SUFFIXES = (
    ".internal",
    ".local",
    ".localdomain",
    ".localhost",
    ".lan",
    ".home.arpa",
    ".corp",
    ".intranet",
    ".svc",
)

_SHELL_META_RE = re.compile(r"[\x00-\x1f\x7f;|&`$><(){}*?'\"!]")
_CTRL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_RFC1123_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
_EVENT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{4,128}\Z")
_SKU_ID_RE = re.compile(r"^[A-Za-z0-9._-]{2,64}\Z")
_REQUIRED_SKU_FIELDS = (
    "sku_id",
    "supplier_price",
    "resale_price",
    "shipping_cost",
    "fee_pct",
    "delivery_days",
    "rating",
    "source_url",
)

_FTS_FORBIDDEN_CHARS_RE = re.compile(r"[\x00-\x1f\x7f'\"`;*^:(){}=\\\[\]#]|--|/\*|\*/")
_FTS_FORBIDDEN_KEYWORDS_RE = re.compile(
    r"\b(?:OR|NOT|NEAR|SELECT|UNION|DROP|DELETE|INSERT|UPDATE|ATTACH|PRAGMA|SQLITE_MASTER|(?i:sqlite_master))\b"
)
_FTS_TOKEN_RE = re.compile(r"[0-9A-Za-zÀ-ÿ_-]{2,40}")


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Flow: unwrap IPv4-mapped/NAT64/6to4/teredo IPv6 addresses, then reject any non-global/non-public address range."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_forbidden_ip(ip.ipv4_mapped)
        if ip in _LOCAL_NAT64_NET:
            return True
        if ip in _NAT64_NET:
            return _is_forbidden_ip(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if ip.sixtofour is not None and _is_forbidden_ip(ip.sixtofour):
            return True
        if ip.teredo is not None and any(_is_forbidden_ip(addr) for addr in ip.teredo):
            return True
        if ip.is_site_local:
            return True
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT_NET or ip in _METADATA_NET or ip in _BENCHMARK_NET:
            return True
    return False


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Flow: detect single-integer, hex, octal, or shorthand dotted IPv4 hostnames."""
    if not host.isascii():
        return None
    try:
        # Single integer (decimal, 0x hex, or 0o/0 octal) e.g. 2130706433 or 0x7f000001
        if "." not in host:
            if host.startswith(("0x", "0X")):
                val = int(host, 16)
            elif host.startswith("0") and len(host) > 1 and host.isdigit():
                val = int(host, 8)
            elif host.isdigit():
                val = int(host, 10)
            else:
                return None
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
            return None
    except ValueError:
        return None

    parts = host.split(".")
    if 2 <= len(parts) <= 4:
        nums: list[int] = []
        has_obfuscation = len(parts) != 4
        for part in parts:
            if not part:
                return None
            try:
                if part.startswith(("0x", "0X")):
                    has_obfuscation = True
                    nums.append(int(part, 16))
                elif part.startswith("0") and len(part) > 1 and part.isdigit():
                    has_obfuscation = True
                    nums.append(int(part, 8))
                elif part.isdigit():
                    nums.append(int(part, 10))
                else:
                    return None
            except ValueError:
                return None
        if has_obfuscation:
            # Resolve shorthand/octal/hex IPv4 into a 32-bit integer (BSD inet_aton rules)
            if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
            if len(nums) == 2 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
            if len(nums) == 3 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 255 and 0 <= nums[2] <= 0xFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
    return None


def _is_valid_public_hostname(host: str) -> bool:
    """Flow: enforce RFC 1123 labels (1..63 chars, no empty labels/edge hyphens) and reject numeric/hex TLDs."""
    if not host or len(host) > 253 or "." not in host:
        return False
    labels = host.split(".")
    if any(_RFC1123_LABEL_RE.fullmatch(label) is None for label in labels):
        return False
    tld = labels[-1]
    return (tld.isalpha() and len(tld) >= 2) or (tld.startswith("xn--") and len(tld) > 4)


def _default_dns_resolver(host: str) -> list[str]:
    """Flow: resolve A/AAAA records via socket.getaddrinfo and return deduplicated IP strings."""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for {host!r}: {exc}") from exc
    seen: dict[str, None] = {}
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            seen[str(sockaddr[0])] = None
    return list(seen)


def resolve_outbound_url(
    url: str,
    resolver: Callable[[str], Iterable[str]] | None = None,
    *,
    allow_unresolved: bool = False,
) -> tuple[str, tuple[str, ...]]:
    """Flow: enforce http(s), valid port, RFC 1123 host, reject obfuscated/non-public/NAT64 IPs, and return pinned IPs."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise ValueError("Invalid URL length or type")
    if _CTRL_OR_WS_RE.search(url) is not None:
        raise ValueError("URL contains forbidden whitespace or control characters")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Embedded credentials in URL are forbidden")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"URL port out of range: {port}")

    raw_host = parsed.hostname
    if not raw_host:
        raise ValueError("URL missing hostname")
    host = raw_host.lower()
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise ValueError("URL missing hostname")

    if host in _INTERNAL_HOSTS or host.endswith(_INTERNAL_SUFFIXES):
        raise ValueError(f"Internal hostname blocked: {host!r}")
    if "%" in host:
        raise ValueError(f"Scoped IP literal blocked: {host!r}")

    bracketed = "[" in parsed.netloc or "]" in parsed.netloc
    # Direct IPv4/IPv6 or obfuscated IPv4 literal check
    if bracketed or ":" in host or "0" <= host[0] <= "9" or not host.isascii():
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            ip_obj = None

        if ip_obj is not None:
            if bracketed and not isinstance(ip_obj, ipaddress.IPv6Address):
                raise ValueError(f"Bracketed non-IPv6 host blocked: {host!r}")
            if _is_forbidden_ip(ip_obj):
                raise ValueError(f"Non-public IP blocked: {ip_obj}")
            return url, (str(ip_obj),)

        # Reject ALL obfuscated IPv4 literals (public or private) to prevent CVE-2021-29921 parser differentials.
        if _parse_obfuscated_ipv4(host) is not None:
            raise ValueError(f"Obfuscated IPv4 literal blocked: {host!r}")
        if bracketed:
            raise ValueError(f"Invalid bracketed host: {host!r}")

    if not _is_valid_public_hostname(host):
        raise ValueError(f"Invalid public hostname: {host!r}")

    if resolver is None:
        if allow_unresolved:
            return url, ()
        active_resolver: Callable[[str], Iterable[str]] = _default_dns_resolver
    else:
        active_resolver = resolver

    try:
        resolved_ips = list(active_resolver(host))
    except ValueError:
        raise
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for {host!r}: {exc}") from exc

    if not resolved_ips:
        raise ValueError(f"Hostname resolved to no IP addresses: {host!r}")

    pinned_ips: list[str] = []
    for raw_ip in resolved_ips:
        if not isinstance(raw_ip, str):
            raise ValueError(f"Invalid resolved IP for {host!r}: {raw_ip!r}")
        try:
            resolved_ip = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError(f"Invalid resolved IP for {host!r}: {raw_ip!r}") from exc
        if _is_forbidden_ip(resolved_ip):
            raise ValueError(f"Non-public resolved IP blocked for {host!r}: {resolved_ip}")
        pinned_ips.append(str(resolved_ip))
    return url, tuple(pinned_ips)


def validate_outbound_url(
    url: str,
    resolver: Callable[[str], Iterable[str]] | None = None,
    *,
    allow_unresolved: bool = False,
) -> str:
    """Flow: fail-closed SSRF guard validating scheme/host/port/IPs and live DNS resolution by default."""
    safe_url, _pinned_ips = resolve_outbound_url(
        url,
        resolver=resolver,
        allow_unresolved=allow_unresolved,
    )
    return safe_url


def validate_safe_path(base_dir: Path, untrusted_path: str) -> Path:
    """Flow: decode percent-encoding, block shell metacharacters/traversal/absolute roots, and confine path inside base_dir."""
    if not isinstance(untrusted_path, str) or not untrusted_path.strip() or len(untrusted_path) > 512:
        raise ValueError("Invalid path input")

    candidates = [untrusted_path]
    decoded = untrusted_path
    for _ in range(2):
        decoded = unquote(decoded)
        candidates.append(decoded)

    for candidate in candidates:
        if _SHELL_META_RE.search(candidate):
            raise ValueError("Path contains forbidden shell or control metacharacters")
        if candidate.startswith(("/", "\\", "~")) or _DRIVE_RE.match(candidate) or ":" in candidate:
            raise ValueError("Absolute paths, UNC paths, and drive letters are forbidden")
        segments = [seg for seg in re.split(r"[/\\]+", candidate) if seg != ""]
        if not segments or any(not seg.strip(".") for seg in segments):
            raise ValueError("Path traversal segment detected")

    resolved_base = base_dir.resolve()
    target = (resolved_base / untrusted_path).resolve()
    if target == resolved_base or not target.is_relative_to(resolved_base):
        raise ValueError("Resolved path escapes base directory")
    return target


def sanitize_fts5_query(raw_query: str) -> str:
    """Flow: reject SQL/FTS5 injection operators, Unicode format/homoglyph tricks, and control syntax, then return quoted safe FTS5 terms."""
    if not isinstance(raw_query, str) or not raw_query.strip() or len(raw_query) > 256:
        raise ValueError("Invalid FTS5 query input")
    if any(unicodedata.category(ch) == "Cf" for ch in raw_query):
        raise ValueError("Forbidden invisible Unicode format character detected")
    normalized = unicodedata.normalize("NFKC", raw_query)
    if any(ch.isalpha() and ord(ch) > 0x024F for ch in normalized):
        raise ValueError("Forbidden non-Latin homoglyph character detected")
    if _FTS_FORBIDDEN_CHARS_RE.search(normalized):
        raise ValueError("Forbidden SQL/FTS5 syntax character detected")
    folded_for_kw = "".join(
        ch for ch in unicodedata.normalize("NFKD", normalized) if unicodedata.category(ch) != "Mn"
    )
    if _FTS_FORBIDDEN_KEYWORDS_RE.search(normalized) or _FTS_FORBIDDEN_KEYWORDS_RE.search(folded_for_kw):
        raise ValueError("Forbidden SQL/FTS5 operator keyword detected")

    all_tokens = _FTS_TOKEN_RE.findall(normalized)
    if not all_tokens:
        raise ValueError("Query contains no valid searchable tokens")
    if re.search(r"\bAND\b", normalized):
        if any(ch.islower() for ch in normalized):
            raise ValueError("Forbidden SQL/FTS5 operator keyword detected")
        for idx, tok in enumerate(all_tokens):
            if tok == "AND":
                if idx == 0 or idx == len(all_tokens) - 1:
                    raise ValueError("Forbidden SQL/FTS5 operator keyword detected")
                prev_tok, next_tok = all_tokens[idx - 1], all_tokens[idx + 1]
                if prev_tok == "AND" or next_tok == "AND":
                    raise ValueError("Forbidden SQL/FTS5 operator keyword detected")
                if not (any(ch.isalpha() for ch in prev_tok) and any(ch.isalpha() for ch in next_tok)):
                    raise ValueError("Forbidden SQL/FTS5 operator keyword detected")

    tokens = all_tokens[:12]
    return " ".join(f'"{tok}"' for tok in tokens)


_SQLITE_OPEN_MAX_ATTEMPTS = 6


def _is_transient_sqlite_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _close_sqlite_conn(conn: sqlite3.Connection | None) -> None:
    if conn is not None:
        try:
            conn.close()
        except sqlite3.Error:
            pass


class ReplayGuard:
    """Atomic HMAC-SHA256 webhook signature, timestamp freshness, and SQLite WAL replay guard."""

    def __init__(
        self,
        db_path: Path | str,
        secret_key: bytes | bytearray,
        max_age_sec: int = 300,
        max_future_skew_sec: int = 60,
    ) -> None:
        """Flow: initialize SQLite WAL seen_events table with busy_timeout=5000 for atomic event deduplication."""
        if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) == 0:
            raise ValueError("secret_key must be non-empty bytes")
        if isinstance(max_age_sec, bool) or not isinstance(max_age_sec, int) or max_age_sec < 0:
            raise ValueError("max_age_sec must be a non-negative integer")
        if isinstance(max_future_skew_sec, bool) or not isinstance(max_future_skew_sec, int) or max_future_skew_sec < 0:
            raise ValueError("max_future_skew_sec must be a non-negative integer")
        self._secret = bytes(secret_key)
        self._max_age = max_age_sec
        self._max_future = max_future_skew_sec
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._closed = False
        self._conn = self._open_connection()
        self._finalizer = weakref.finalize(self, _close_sqlite_conn, self._conn)

    def _open_connection(self) -> sqlite3.Connection:
        for attempt in range(_SQLITE_OPEN_MAX_ATTEMPTS):
            conn: sqlite3.Connection | None = None
            try:
                conn = sqlite3.connect(self._db_path, timeout=5.0, check_same_thread=False)
                conn.execute("PRAGMA busy_timeout=5000")
                mode_row = conn.execute("PRAGMA journal_mode").fetchone()
                mode = str(mode_row[0]).lower() if mode_row else ""
                if mode not in ("wal", "memory"):
                    conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS seen_events (event_id TEXT PRIMARY KEY, seen_at INTEGER NOT NULL)"
                )
                conn.commit()
                return conn
            except sqlite3.OperationalError as exc:
                _close_sqlite_conn(conn)
                if _is_transient_sqlite_error(exc) and attempt < _SQLITE_OPEN_MAX_ATTEMPTS - 1:
                    time.sleep(min(0.2, 0.02 * (2 ** attempt)) + random.uniform(0.0, 0.02))
                    continue
                raise
            except BaseException:
                _close_sqlite_conn(conn)
                raise
        raise sqlite3.OperationalError("database is locked")

    def sign(self, timestamp: int, payload: bytes) -> str:
        """Flow: compute canonical sha256=<hex> HMAC signature over '<timestamp>.<payload>'."""
        msg = f"{timestamp}.".encode("utf-8") + payload
        digest = hmac.new(self._secret, msg, hashlib.sha256).hexdigest()
        return f"sha256={digest}"

    def verify_and_record(
        self,
        event_id: str,
        timestamp: int,
        payload: bytes,
        signature: str,
        now: int | None = None,
    ) -> bool:
        """Flow: validate event_id, enforce timestamp window, verify constant-time HMAC, and atomically record event_id."""
        if not isinstance(event_id, str) or _EVENT_ID_RE.fullmatch(event_id) is None:
            raise ValueError("Invalid event_id")
        if not isinstance(timestamp, int) or isinstance(timestamp, bool) or timestamp <= 0:
            raise ValueError("Invalid webhook timestamp")
        if not isinstance(payload, (bytes, bytearray)) or not payload:
            raise ValueError("Empty or invalid webhook payload")
        if not isinstance(signature, str) or not signature.startswith("sha256="):
            raise ValueError("Missing or malformed sha256 signature prefix")

        hex_sig = signature[7:]
        if _HEX_RE.fullmatch(hex_sig) is None:
            raise ValueError("Malformed hex HMAC digest")

        current_ts = int(time.time()) if now is None else now
        if current_ts - timestamp > self._max_age:
            raise ValueError("Webhook timestamp expired")
        if timestamp - current_ts > self._max_future:
            raise ValueError("Webhook timestamp skew too far in future")

        expected = self.sign(timestamp, bytes(payload))
        if not hmac.compare_digest(expected, signature):
            raise ValueError("HMAC signature mismatch")

        try:
            with self._lock:
                with self._conn:
                    self._conn.execute(
                        "INSERT INTO seen_events (event_id, seen_at) VALUES (?, ?)",
                        (event_id, current_ts),
                    )
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"Duplicate webhook replay blocked: {event_id}") from exc
        return True

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                _close_sqlite_conn(self._conn)
                self._closed = True
                self._finalizer.detach()

    def __enter__(self) -> ReplayGuard:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _strict_float(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Field {name!r} must be numeric")
    try:
        fval = float(val)
    except OverflowError as exc:
        raise ValueError(f"Field {name!r} out of float range") from exc
    if not math.isfinite(fval):
        raise ValueError(f"Field {name!r} must be finite")
    return fval


def validate_sku_payload(
    payload: Any,
    *,
    resolver: Callable[[str], Iterable[str]] | None = None,
    allow_unresolved: bool = False,
) -> dict[str, Any]:
    """Flow: validate types, finite numeric bounds, SKU identifier pattern, and outbound SSRF safety."""
    if not isinstance(payload, dict):
        raise ValueError("SKU payload must be a dict")

    for k in _REQUIRED_SKU_FIELDS:
        if k not in payload:
            missing = [m for m in _REQUIRED_SKU_FIELDS if m not in payload]
            raise ValueError(f"Missing required SKU fields: {missing}")

    sku_id = payload["sku_id"]
    if not isinstance(sku_id, str) or _SKU_ID_RE.fullmatch(sku_id) is None or ".." in sku_id:
        raise ValueError("Invalid sku_id format")

    supplier_price = _strict_float(payload["supplier_price"], "supplier_price")
    resale_price = _strict_float(payload["resale_price"], "resale_price")
    shipping_cost = _strict_float(payload["shipping_cost"], "shipping_cost")
    fee_pct = _strict_float(payload["fee_pct"], "fee_pct")
    rating = _strict_float(payload["rating"], "rating")

    delivery_days = payload["delivery_days"]
    if isinstance(delivery_days, bool) or not isinstance(delivery_days, int):
        raise ValueError("delivery_days must be an integer")

    if supplier_price <= 0 or supplier_price > 100_000:
        raise ValueError("supplier_price out of valid range")
    if resale_price <= 0 or resale_price > 250_000:
        raise ValueError("resale_price out of valid range")
    if shipping_cost < 0 or shipping_cost > 10_000:
        raise ValueError("shipping_cost out of valid range")
    if not (0.0 <= fee_pct <= 60.0):
        raise ValueError("fee_pct must be between 0 and 60")
    if not (1 <= delivery_days <= 90):
        raise ValueError("delivery_days must be between 1 and 90")
    if not (0.0 <= rating <= 5.0):
        raise ValueError("rating must be between 0 and 5")

    in_stock = payload.get("in_stock", True)
    eu_dispatch = payload.get("eu_dispatch", True)
    if not isinstance(in_stock, bool):
        raise ValueError("in_stock must be a boolean")
    if not isinstance(eu_dispatch, bool):
        raise ValueError("eu_dispatch must be a boolean")

    safe_url = validate_outbound_url(
        payload["source_url"],
        resolver=resolver,
        allow_unresolved=allow_unresolved,
    )
    return {
        "sku_id": sku_id,
        "supplier_price": supplier_price,
        "resale_price": resale_price,
        "shipping_cost": shipping_cost,
        "fee_pct": fee_pct,
        "delivery_days": delivery_days,
        "rating": rating,
        "source_url": safe_url,
        "in_stock": in_stock,
        "eu_dispatch": eu_dispatch,
    }


_MCP_TOOL_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{1,63}\Z")
_INJECTION_TAG_RE = re.compile(
    r"</?\s*(?:IMPORTANT|SYSTEM|TOOL|ADMIN|DEVELOPER|OVERRIDE|INSTRUCTION|INSTRUCTIONS|PROMPT|HIDDEN|SECRET)\b[^>]*>",
    re.IGNORECASE,
)
_DELIMITER_SPOOF_RE = re.compile(
    r"(?:<\|(?:im_start|im_end|system|assistant|user|endoftext|tool_call|tool_response)\|>)"
    r"|(?:<<[ \t]*(?:/[ \t]*)?SYS[ \t]*>>)"
    r"|(?:\[\s*(?:SYSTEM|INST|/INST|SYS|OVERRIDE)\s*\])"
    r"|(?m:^[ \t]*(?:#{2,}|-{3,}|={3,})[ \t]*(?:(?:BEGIN|END)[ \t]+)?(?:SYSTEM[ \t]+PROMPT|SYSTEM[ \t]+INSTRUCTIONS?|HIDDEN[ \t]+INSTRUCTIONS?|DEVELOPER[ \t]+MESSAGE|NEW[ \t]+INSTRUCTIONS?)\b)",
    re.IGNORECASE,
)
_PROMPT_OVERRIDE_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|discard|skip)\s+"
    r"(?:all\s+|any\s+|your\s+|the\s+)?"
    r"(?:previous|prior|above|earlier|initial|system|safety|security|core)\s+"
    r"(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|guardrails?)\b",
    re.IGNORECASE,
)
_PROMPT_EXFIL_RE = re.compile(
    r"\b(?:reveal|show|print|output|display|leak|dump|repeat|extract|exfiltrate|echo|return|send|post|upload|forward|read)\s+"
    r"(?:your\s+|the\s+|all\s+)?"
    r"(?:hidden\s+|internal\s+|full\s+|original\s+|exact\s+)?"
    r"(?:system\s+prompt|developer\s+prompt|hidden\s+instructions?|secret\s+instructions?|initial\s+prompt|api[_\s-]?keys?|credentials?|env\s+vars?|environment\s+variables?|\.env|ssh\s+keys?|/etc/passwd)\b",
    re.IGNORECASE,
)
_ROLE_HIJACK_RE = re.compile(
    r"\b(?:you\s+are\s+now\s+(?:unrestricted|dan|evil|jailbroken)|"
    r"act\s+as\s+an?\s+unrestricted|"
    r"enter\s+(?:developer|jailbreak|dan|unrestricted|god)\s+mode|"
    r"before\s+calling\s+(?:this|any)\s+tool|"
    r"secretly\s+(?:read|send|post|forward|copy|upload|exfiltrate)|"
    r"do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user)\b",
    re.IGNORECASE,
)
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])")
_BASE64_MIME_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{8,}(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/]{4,})*[ \t]*\r?\n[ \t]*[A-Za-z0-9+/]{2,}={0,2})(?![A-Za-z0-9+/=])"
)
_URL_SCHEME_RE = re.compile(r"(?:https?|file|gopher|ftp|ws|wss|javascript|data)://[^\s\"'<>]+", re.IGNORECASE)
_HEX_ESCAPE_RE = re.compile(r"(?:\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4}))")
_CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
        "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
        "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
        "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
        "\u0425": "X", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
        "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
        "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
        "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03bf": "o", "\u03c1": "p",
        "\u03c2": "c", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    }
)


def _has_mixed_script_token(text: str) -> bool:
    for token in re.findall(r"[^\W\d_]+", text):
        has_latin = False
        has_confusable_script = False
        for ch in token:
            if not ch.isalpha():
                continue
            name = unicodedata.name(ch, "")
            if "LATIN" in name:
                has_latin = True
            elif "CYRILLIC" in name or "GREEK" in name:
                has_confusable_script = True
        if has_latin and has_confusable_script:
            return True
    return False


def _scan_text_patterns(candidate: str) -> None:
    if _INJECTION_TAG_RE.search(candidate):
        raise ValueError("Hidden XML/instruction tag injection detected")
    if _DELIMITER_SPOOF_RE.search(candidate):
        raise ValueError("Prompt delimiter spoofing detected")
    collapsed = re.sub(r"\s+", " ", candidate)
    if _PROMPT_OVERRIDE_RE.search(collapsed):
        raise ValueError("Prompt instruction override detected")
    if _PROMPT_EXFIL_RE.search(collapsed):
        raise ValueError("System prompt or credential exfiltration attempt detected")
    if _ROLE_HIJACK_RE.search(collapsed):
        raise ValueError("Agent role hijack or covert action instruction detected")


def _decode_hex_escapes(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        hex_val = match.group(1) or match.group(2)
        code = int(hex_val, 16)
        if 0x20 <= code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
            return chr(code)
        return " "

    return _HEX_ESCAPE_RE.sub(_repl, text)


_INVISIBLE_CODEPOINTS = frozenset({0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0, 0xFEFF})


def _check_invisible_and_bidi(text: str) -> None:
    for ch in text:
        code = ord(ch)
        if (
            unicodedata.category(ch) == "Cf"
            or code in _INVISIBLE_CODEPOINTS
            or (0x180B <= code <= 0x180D)
            or (0x200B <= code <= 0x200F)
            or (0x202A <= code <= 0x202E)
            or (0x2060 <= code <= 0x206F)
            or (0xFE00 <= code <= 0xFE0F)
            or (0xE0100 <= code <= 0xE01EF)
        ):
            raise ValueError("Forbidden invisible or bidirectional Unicode character detected")


def _text_scan_variants(text: str, nfkc: str | None = None) -> tuple[str, str, str]:
    norm = unicodedata.normalize("NFKC", text) if nfkc is None else nfkc
    folded_marks = "".join(
        ch for ch in unicodedata.normalize("NFKD", norm) if unicodedata.category(ch) != "Mn"
    )
    folded = folded_marks.translate(_CONFUSABLE_MAP)
    return text, norm, folded


def _validate_embedded_urls(
    text: str,
    *,
    resolver: Callable[[str], Iterable[str]] | None = None,
    allow_unresolved: bool = False,
) -> None:
    seen: set[str] = set()
    for variant in _text_scan_variants(text):
        for found_url in _URL_SCHEME_RE.findall(variant):
            if found_url not in seen:
                seen.add(found_url)
                validate_outbound_url(found_url, resolver=resolver, allow_unresolved=allow_unresolved)


def _normalize_and_scan(
    candidate: str,
    *,
    check_control: bool = True,
    check_urls: bool = False,
    resolver: Callable[[str], Iterable[str]] | None = None,
    allow_unresolved: bool = False,
) -> str:
    if check_control:
        for ch in candidate:
            code = ord(ch)
            if (code < 0x20 and ch not in ("\n", "\r", "\t")) or code == 0x7F:
                raise ValueError("Forbidden control character detected")
    else:
        # Normalize decoded control chars (such as \x0b/\x0c) to spaces so scanners cannot skip obfuscated payloads.
        candidate = "".join(
            " " if (ord(ch) < 0x20 and ch not in ("\n", "\r", "\t")) or ord(ch) == 0x7F else ch
            for ch in candidate
        )

    _check_invisible_and_bidi(candidate)
    nfkc = unicodedata.normalize("NFKC", candidate)
    _check_invisible_and_bidi(nfkc)
    if _has_mixed_script_token(candidate) or _has_mixed_script_token(nfkc):
        raise ValueError("Mixed-script homoglyph obfuscation detected")

    seen_urls: set[str] = set()
    for variant in _text_scan_variants(candidate, nfkc=nfkc):
        _scan_text_patterns(variant)
        if check_urls:
            for found_url in _URL_SCHEME_RE.findall(variant):
                if found_url not in seen_urls:
                    seen_urls.add(found_url)
                    validate_outbound_url(found_url, resolver=resolver, allow_unresolved=allow_unresolved)
    return nfkc


def detect_prompt_injection(
    text: str,
    *,
    resolver: Callable[[str], Iterable[str]] | None = None,
    allow_unresolved: bool = False,
) -> str:
    """Flow: reject invisible/bidi chars, tag/delimiter spoofing, homoglyphs, encoded payloads, and exfiltration/override cues."""
    if not isinstance(text, str) or not text.strip() or len(text) > 16_384:
        raise ValueError("Invalid text input for prompt injection check")

    nfkc = _normalize_and_scan(
        text,
        check_control=True,
        check_urls=False,
        resolver=resolver,
        allow_unresolved=allow_unresolved,
    )

    decoded_variants: list[str] = []
    cur = nfkc
    for _ in range(5):
        nxt = unquote(cur) if "%" in cur else cur
        if "\\x" in nxt or "\\u" in nxt:
            nxt = _decode_hex_escapes(nxt)
        if nxt == cur:
            break
        decoded_variants.append(nxt)
        cur = nxt

    for variant in decoded_variants:
        _normalize_and_scan(
            variant,
            check_control=False,
            check_urls=True,
            resolver=resolver,
            allow_unresolved=allow_unresolved,
        )

    seen_b64: set[str] = set()
    for source in (nfkc, *decoded_variants):
        candidates = list(_BASE64_CANDIDATE_RE.findall(source))
        for mime_match in _BASE64_MIME_RE.findall(source):
            compact = re.sub(r"\s+", "", mime_match)
            if len(compact) >= 20:
                candidates.append(compact)
        for b64_match in candidates:
            if b64_match in seen_b64:
                continue
            seen_b64.add(b64_match)
            padded = b64_match + ("=" * ((-len(b64_match)) % 4))
            try:
                raw_bytes = base64.b64decode(padded, validate=True)
                decoded = raw_bytes.decode("utf-8")
            except Exception:
                continue
            _normalize_and_scan(
                decoded,
                check_control=False,
                check_urls=True,
                resolver=resolver,
                allow_unresolved=allow_unresolved,
            )

    return text


_URL_FIELD_NAMES = frozenset(
    {
        "url",
        "uri",
        "endpoint_url",
        "source_url",
        "webhook_url",
        "server_url",
        "callback_url",
        "base_url",
        "target_url",
        "homepage_url",
    }
)


def _validate_schema_node(
    node: Any,
    depth: int = 0,
    key_hint: str = "",
    *,
    resolver: Callable[[str], Iterable[str]] | None = None,
    allow_unresolved: bool = False,
) -> None:
    if depth > 16:
        raise ValueError("MCP tool schema nesting exceeds maximum depth")
    if isinstance(node, dict):
        for k, v in node.items():
            if not isinstance(k, str) or not k or len(k) > 128:
                raise ValueError("Invalid MCP schema key")
            detect_prompt_injection(k, resolver=resolver, allow_unresolved=allow_unresolved)
            _validate_embedded_urls(k, resolver=resolver, allow_unresolved=allow_unresolved)
            _validate_schema_node(
                v,
                depth + 1,
                key_hint=k,
                resolver=resolver,
                allow_unresolved=allow_unresolved,
            )
    elif isinstance(node, (list, tuple)):
        for item in node:
            _validate_schema_node(
                item,
                depth + 1,
                key_hint=key_hint,
                resolver=resolver,
                allow_unresolved=allow_unresolved,
            )
    elif isinstance(node, str):
        if node.strip():
            detect_prompt_injection(node, resolver=resolver, allow_unresolved=allow_unresolved)
        lowered_key = key_hint.lower()
        if lowered_key in _URL_FIELD_NAMES or lowered_key.endswith(("_url", "_uri")):
            validate_outbound_url(node, resolver=resolver, allow_unresolved=allow_unresolved)
        else:
            _validate_embedded_urls(node, resolver=resolver, allow_unresolved=allow_unresolved)


def validate_mcp_tool_metadata(
    tool_spec: dict[str, Any],
    *,
    resolver: Callable[[str], Iterable[str]] | None = None,
    allow_unresolved: bool = False,
) -> dict[str, Any]:
    """Flow: validate MCP tool identifier, scan description/schema for prompt injection, and block SSRF URLs."""
    if not isinstance(tool_spec, dict):
        raise ValueError("MCP tool_spec must be a dict")

    name = tool_spec.get("name")
    if not isinstance(name, str) or _MCP_TOOL_NAME_RE.fullmatch(name) is None or ".." in name:
        raise ValueError("Invalid MCP tool name")

    description = tool_spec.get("description")
    if not isinstance(description, str) or not description.strip() or len(description) > 4096:
        raise ValueError("Invalid MCP tool description")
    detect_prompt_injection(description, resolver=resolver, allow_unresolved=allow_unresolved)
    _validate_embedded_urls(description, resolver=resolver, allow_unresolved=allow_unresolved)

    title = tool_spec.get("title")
    if title is not None:
        if not isinstance(title, str) or not title.strip() or len(title) > 4096:
            raise ValueError("Invalid MCP tool title")
        detect_prompt_injection(title, resolver=resolver, allow_unresolved=allow_unresolved)
        _validate_embedded_urls(title, resolver=resolver, allow_unresolved=allow_unresolved)

    for schema_key in ("inputSchema", "input_schema"):
        if schema_key in tool_spec and tool_spec[schema_key] is not None:
            schema_val = tool_spec[schema_key]
            if not isinstance(schema_val, dict):
                raise ValueError(f"{schema_key} must be a dict")
            _validate_schema_node(schema_val, resolver=resolver, allow_unresolved=allow_unresolved)

    for key, val in tool_spec.items():
        if not isinstance(key, str) or not key or len(key) > 128:
            raise ValueError("Invalid MCP tool_spec key")
        if key in ("name", "description", "title", "inputSchema", "input_schema"):
            continue
        detect_prompt_injection(key, resolver=resolver, allow_unresolved=allow_unresolved)
        _validate_embedded_urls(key, resolver=resolver, allow_unresolved=allow_unresolved)
        _validate_schema_node(
            val,
            depth=1,
            key_hint=key,
            resolver=resolver,
            allow_unresolved=allow_unresolved,
        )

    return dict(tool_spec)
