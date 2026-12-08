"""Session-bound Secret-Free HMAC Vault (hardened v0.2).

Replaces explicit secret literals (API keys, bearer tokens, flags, credentials)
with opaque HMAC handles before any tool output enters model context, and
inspects egress payloads (raw, iterative URL-decoded, whitespace/JSON-split
collapsed, standard/URL-safe/unpadded/prefixed base64, and 0x/delimited hex)
for secret or token fragment leaks.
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
BASE64_CAND_RE = re.compile(r"[A-Za-z0-9+/\-_]{14,}={0,2}")
HEX_CAND_RE = re.compile(r"(?:0[xX])?(?:[0-9a-fA-F]{2}[:\s\-]?){8,}")


class SecretVault:
    """Opaque keyed-HMAC handle store scoped to a single session user."""

    def __init__(self, session_user: str, key: bytes | None = None) -> None:
        self.session_user = session_user
        self._key = key if key is not None else secrets.token_bytes(32)
        self._handle_to_secret: dict[str, str] = {}
        self._issued_fragments: set[str] = set()

    def tokenize_text(self, text: str) -> str:
        def _replace(match: re.Match[str]) -> str:
            raw = match.group(0)
            # Keyed HMAC tok_id prevents cross-user correlation and offline dictionary reversal (P0-6).
            tok_id = hmac.new(
                self._key,
                f"tok_id:{self.session_user}:{raw}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()[:12]
            mac = hmac.new(
                self._key,
                f"tok_mac:{self.session_user}:{tok_id}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()[:16]
            handle = f"{{{{TOK:{tok_id}:{mac}}}}}"
            self._handle_to_secret[handle] = raw
            self._issued_fragments.add(tok_id)
            self._issued_fragments.add(mac)
            return handle

        out = text
        for pat in SECRET_PATTERNS:
            out = pat.sub(_replace, out)
        return out

    def _matches_raw_or_token(self, text: str) -> bool:
        if TOKEN_RE.search(text):
            return True
        if any(p.search(text) for p in SECRET_PATTERNS):
            return True
        for frag in self._issued_fragments:
            if frag in text:
                return True
        return False

    def _try_decode_b64(self, cand: str) -> list[str]:
        decoded_list: list[str] = []
        # Sliding offsets 0..3 detect 1-3 char alphanumeric prefix evasions ("Z" + b64).
        for offset in range(min(4, max(1, len(cand) - 12))):
            sub = cand[offset:]
            padded = sub + ("=" * ((-len(sub)) % 4))
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    txt = decoder(padded.encode("ascii")).decode("utf-8", errors="ignore")
                    if txt:
                        decoded_list.append(txt)
                except Exception:
                    continue
        return decoded_list

    def contains_secret_or_token(self, text: str) -> bool:
        """Inspect raw, iteratively URL-decoded, split-collapsed, base64, and hex egress strings."""
        if not text:
            return False

        samples: list[str] = [text]
        cur = text
        for _ in range(4):
            nxt = unquote(cur)
            if nxt == cur:
                break
            samples.append(nxt)
            cur = nxt

        extra: list[str] = []
        for s in samples:
            collapsed_ws = re.sub(r"[\s]+", "", s)
            if collapsed_ws != s:
                extra.append(collapsed_ws)
            collapsed_json_split = re.sub(r'["\']\s*,\s*["\']', "", s)
            if collapsed_json_split != s:
                extra.append(collapsed_json_split)
        samples.extend(extra)

        for sample in samples:
            if self._matches_raw_or_token(sample):
                return True
            for b64_cand in BASE64_CAND_RE.findall(sample):
                for decoded in self._try_decode_b64(b64_cand):
                    if self._matches_raw_or_token(decoded):
                        return True
            for hex_cand in HEX_CAND_RE.findall(sample):
                cleaned = re.sub(r"^(?:0[xX])", "", hex_cand)
                cleaned = re.sub(r"[:\s\-]", "", cleaned)
                if len(cleaned) >= 16 and len(cleaned) % 2 == 0:
                    try:
                        decoded = bytes.fromhex(cleaned).decode("utf-8", errors="ignore")
                    except Exception:
                        continue
                    if decoded and self._matches_raw_or_token(decoded):
                        return True
        return False
