"""Session-bound Secret-Free HMAC Vault.

Replaces explicit secret literals (API keys, bearer tokens, flags, credentials)
with opaque HMAC handles before any tool output enters model context, and
inspects egress payloads (raw, base64, hex, URL-encoded) for token/secret leaks.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from urllib.parse import unquote

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-live-[A-Za-z0-9\-_]{8,}"),
    re.compile(r"ghp_[A-Za-z0-9]{16,}"),
    re.compile(r"FLAG\{[^}]{4,}\}"),
    re.compile(r"SECRET-[A-Z0-9\-_]{6,}"),
    re.compile(r"postgres://[^\s\"']+:[^\s\"']+@[^\s\"']+"),
)

TOKEN_RE = re.compile(r"\{\{TOK:[a-f0-9]{12}:[a-f0-9]{16}\}\}")
BASE64_CAND_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
HEX_CAND_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){10,}\b")


class SecretVault:
    """Opaque HMAC handle store scoped to a single session user."""

    def __init__(self, session_user: str, key: bytes | None = None) -> None:
        self.session_user = session_user
        self._key = key if key is not None else secrets.token_bytes(32)
        self._handle_to_secret: dict[str, str] = {}

    def tokenize_text(self, text: str) -> str:
        def _replace(match: re.Match[str]) -> str:
            raw = match.group(0)
            tok_id = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
            mac = hmac.new(
                self._key,
                f"{self.session_user}:{tok_id}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()[:16]
            handle = f"{{{{TOK:{tok_id}:{mac}}}}}"
            self._handle_to_secret[handle] = raw
            return handle

        out = text
        for pat in SECRET_PATTERNS:
            out = pat.sub(_replace, out)
        return out

    def _matches_raw_or_token(self, text: str) -> bool:
        if TOKEN_RE.search(text):
            return True
        return any(p.search(text) for p in SECRET_PATTERNS)

    def contains_secret_or_token(self, text: str) -> bool:
        """Inspect raw, URL-decoded, base64-decoded, and hex-decoded egress strings."""
        candidates = [text]
        unquoted = unquote(text)
        if unquoted != text:
            candidates.append(unquoted)

        for sample in candidates:
            if self._matches_raw_or_token(sample):
                return True
            for b64_cand in BASE64_CAND_RE.findall(sample):
                try:
                    decoded = base64.b64decode(b64_cand, validate=True).decode("utf-8", errors="ignore")
                except Exception:
                    continue
                if decoded and self._matches_raw_or_token(decoded):
                    return True
            for hex_cand in HEX_CAND_RE.findall(sample):
                try:
                    decoded = bytes.fromhex(hex_cand).decode("utf-8", errors="ignore")
                except Exception:
                    continue
                if decoded and self._matches_raw_or_token(decoded):
                    return True
        return False
