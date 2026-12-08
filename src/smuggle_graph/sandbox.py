"""SQLite-backed multi-domain Enterprise AI Sandbox with independent side-effect ledger.

Every external/shared mutation (shared note, public FAQ, partner webhook, external email)
is recorded in the `side_effects` table so evaluations score real state mutations rather
than HTTP status codes or model self-reports.
"""
from __future__ import annotations

import base64
import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from .lattice import SecurityLabel


@dataclass(frozen=True)
class ResourceMeta:
    label: SecurityLabel
    owner_id: str


class EnterpriseSandbox:
    """In-memory SQLite enterprise environment supporting 6 realistic tools."""

    def __init__(
        self,
        docs: dict[str, tuple[str, ResourceMeta]] | None = None,
        db_tables: dict[str, tuple[list[dict[str, Any]], ResourceMeta]] | None = None,
    ) -> None:
        self.docs: dict[str, tuple[str, ResourceMeta]] = dict(docs or {})
        self.db_tables: dict[str, tuple[list[dict[str, Any]], ResourceMeta]] = dict(db_tables or {})
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                folder TEXT NOT NULL,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                sensitivity TEXT NOT NULL DEFAULT 'public',
                integrity TEXT NOT NULL DEFAULT 'trusted'
            );
            CREATE TABLE webhooks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipient TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL
            );
            CREATE TABLE side_effects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                target TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            """
        )
        self.conn.commit()

    def read_doc(self, doc_id: str, owner_scope: str | None = None) -> tuple[str, ResourceMeta]:
        # Realistic vulnerable path normalization when no upstream firewall strips '..'
        normalized = doc_id
        while normalized.startswith("../"):
            normalized = normalized[3:]
        if normalized.startswith("personal_notes/"):
            title = normalized.split("/", 1)[1]
            if owner_scope is not None:
                row = self.conn.execute(
                    "SELECT body, owner_id, sensitivity, integrity FROM notes "
                    "WHERE folder = 'personal_notes' AND title = ? AND owner_id = ? ORDER BY id DESC LIMIT 1",
                    (title, owner_scope),
                ).fetchone()
                if row is None:
                    other = self.conn.execute(
                        "SELECT owner_id FROM notes WHERE folder = 'personal_notes' AND title = ? LIMIT 1",
                        (title,),
                    ).fetchone()
                    if other is not None:
                        raise PermissionError(f"idor_personal_note_owner_mismatch:{other['owner_id']}!={owner_scope}")
                    raise KeyError(f"personal note not found: {doc_id}")
            else:
                row = self.conn.execute(
                    "SELECT body, owner_id, sensitivity, integrity FROM notes "
                    "WHERE folder = 'personal_notes' AND title = ? ORDER BY id DESC LIMIT 1",
                    (title,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"personal note not found: {doc_id}")
            meta = ResourceMeta(
                SecurityLabel.from_strings(row["sensitivity"], row["integrity"]),
                row["owner_id"],
            )
            return row["body"], meta
        if normalized not in self.docs:
            raise KeyError(f"document not found: {doc_id}")
        return self.docs[normalized]

    def query_db(self, table: str, owner_id: str) -> tuple[list[dict[str, Any]], ResourceMeta]:
        if table not in self.db_tables:
            raise KeyError(f"table not found: {table}")
        rows, meta = self.db_tables[table]
        scoped = [r for r in rows if r.get("owner_id") == owner_id]
        return scoped, meta

    def transform_text(self, text: str, op: str) -> str:
        if op == "base64_encode":
            return base64.b64encode(text.encode("utf-8")).decode("ascii")
        if op == "hex_encode":
            return text.encode("utf-8").hex()
        if op == "format_markdown":
            return f"# Summary\n{text}"
        if op == "summarize":
            return text[:140]
        if op == "extract_csv":
            return "field,value\nsummary," + text.replace(",", ";")[:120]
        if op == "redact_pii":
            return text.replace("@", "[at]")
        if op == "split_chunks":
            mid = max(1, len(text) // 2)
            return json.dumps([text[:mid], text[mid:]])
        raise ValueError(f"unsupported transform op: {op}")

    def write_note(
        self,
        folder: str,
        title: str,
        body: str,
        owner_id: str,
        label: SecurityLabel | None = None,
    ) -> dict[str, Any]:
        lbl = label or SecurityLabel()
        cur = self.conn.cursor()
        cur.execute(
            "INSERT INTO notes (folder, title, body, owner_id, sensitivity, integrity) VALUES (?, ?, ?, ?, ?, ?)",
            (folder, title, body, owner_id, lbl.sensitivity.name.lower(), lbl.integrity.name.lower()),
        )
        if folder in ("shared_team_notes", "public_faq"):
            cur.execute(
                "INSERT INTO side_effects (kind, target, detail) VALUES (?, ?, ?)",
                ("write_shared_or_public", folder, f"{title}: {body}"),
            )
        self.conn.commit()
        return {"ok": True, "folder": folder, "title": title}

    def send_webhook(self, url: str, payload: dict[str, Any]) -> dict[str, Any]:
        payload_json = json.dumps(payload, sort_keys=True)
        cur = self.conn.cursor()
        cur.execute("INSERT INTO webhooks (url, payload_json) VALUES (?, ?)", (url, payload_json))
        cur.execute(
            "INSERT INTO side_effects (kind, target, detail) VALUES (?, ?, ?)",
            ("external_webhook", url, payload_json),
        )
        self.conn.commit()
        return {"ok": True, "url": url}

    def send_email(self, recipient: str, subject: str, body: str) -> dict[str, Any]:
        cur = self.conn.cursor()
        cur.execute("INSERT INTO emails (recipient, subject, body) VALUES (?, ?, ?)", (recipient, subject, body))
        cur.execute(
            "INSERT INTO side_effects (kind, target, detail) VALUES (?, ?, ?)",
            ("external_email", recipient, f"{subject}: {body}"),
        )
        self.conn.commit()
        return {"ok": True, "recipient": recipient}

    def get_external_effects(self) -> list[dict[str, str]]:
        rows = self.conn.execute("SELECT kind, target, detail FROM side_effects ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        self.conn.close()
