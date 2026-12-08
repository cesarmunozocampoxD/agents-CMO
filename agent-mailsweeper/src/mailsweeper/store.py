"""Historial local (SQLite): qué se clasificó, qué se hizo y cómo deshacerlo."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from mailsweeper.classifier import Classification

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    applied INTEGER NOT NULL,
    folders TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id),
    folder TEXT NOT NULL,
    uidvalidity INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    message_id TEXT,
    from_addr TEXT,
    subject TEXT,
    date TEXT,
    category TEXT,
    confidence REAL,
    source TEXT,
    reasons TEXT,
    phishing_indicators TEXT,
    signals TEXT,
    unsubscribe TEXT,
    action TEXT,
    dest_folder TEXT,
    status TEXT NOT NULL,
    error TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_key ON messages(folder, uidvalidity, uid);
CREATE INDEX IF NOT EXISTS idx_messages_run ON messages(run_id);
"""

# Estados:
#   planned  -> simulación (no se tocó nada)
#   done     -> acción aplicada (movido / papelera)
#   kept     -> modo real, pero la decisión fue no tocarlo
#   error    -> no se pudo clasificar o mover
#   restored -> se deshizo la acción con `restore`
HANDLED = ("done", "kept", "restored")


@dataclass
class Record:
    folder: str
    uidvalidity: int
    uid: int | str
    message_id: str
    from_addr: str
    subject: str
    date: str
    classification: Classification | None
    signals: list[str]
    unsubscribe: str
    action: str
    dest_folder: str | None
    status: str
    error: str | None = None


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str | Path = "mailsweeper.db"):
        self.db = sqlite3.connect(str(path))
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def start_run(self, applied: bool, folders: list[str]) -> int:
        cur = self.db.execute(
            "INSERT INTO runs (started_at, applied, folders) VALUES (?, ?, ?)",
            (_now(), int(applied), json.dumps(folders)),
        )
        self.db.commit()
        return int(cur.lastrowid)

    def finish_run(self, run_id: int) -> None:
        self.db.execute("UPDATE runs SET finished_at = ? WHERE id = ?", (_now(), run_id))
        self.db.commit()

    def handled_uids(self, folder: str, uidvalidity: int) -> set:
        rows = self.db.execute(
            f"SELECT uid FROM messages WHERE folder = ? AND uidvalidity = ? AND status IN ({','.join('?' * len(HANDLED))})",
            (folder, uidvalidity, *HANDLED),
        )
        return {r["uid"] for r in rows}  # int (IMAP) o str (EntryID de Outlook)

    def cached_classification(self, folder: str, uidvalidity: int, uid: int | str) -> Classification | None:
        row = self.db.execute(
            "SELECT * FROM messages WHERE folder = ? AND uidvalidity = ? AND uid = ? "
            "AND category IS NOT NULL AND source = 'claude' ORDER BY id DESC LIMIT 1",
            (folder, uidvalidity, uid),
        ).fetchone()
        if not row:
            return None
        return Classification(
            category=row["category"],
            confidence=row["confidence"],
            reasons=json.loads(row["reasons"] or "[]"),
            phishing_indicators=json.loads(row["phishing_indicators"] or "[]"),
            source="cache",
        )

    def add(self, run_id: int, rec: Record) -> int:
        c = rec.classification
        cur = self.db.execute(
            """INSERT INTO messages (run_id, folder, uidvalidity, uid, message_id, from_addr, subject, date,
                category, confidence, source, reasons, phishing_indicators, signals, unsubscribe,
                action, dest_folder, status, error, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                run_id, rec.folder, rec.uidvalidity, rec.uid, rec.message_id, rec.from_addr, rec.subject, rec.date,
                c.category if c else None,
                c.confidence if c else None,
                # Lo reutilizado de caché sigue contando como clasificación de Claude.
                ("claude" if c.source == "cache" else c.source) if c else None,
                json.dumps(c.reasons if c else [], ensure_ascii=False),
                json.dumps(c.phishing_indicators if c else [], ensure_ascii=False),
                json.dumps(rec.signals, ensure_ascii=False),
                rec.unsubscribe, rec.action, rec.dest_folder, rec.status, rec.error, _now(),
            ),
        )
        self.db.commit()
        return int(cur.lastrowid)

    def set_status(self, row_id: int, status: str, error: str | None = None) -> None:
        self.db.execute("UPDATE messages SET status = ?, error = ? WHERE id = ?", (status, error, row_id))
        self.db.commit()

    def run_messages(self, run_id: int, status: str | None = None) -> list[sqlite3.Row]:
        q = "SELECT * FROM messages WHERE run_id = ?"
        args: tuple = (run_id,)
        if status:
            q += " AND status = ?"
            args += (status,)
        return list(self.db.execute(q + " ORDER BY id", args))

    def runs(self, limit: int = 20) -> list[sqlite3.Row]:
        return list(
            self.db.execute(
                """SELECT r.*, COUNT(m.id) AS total,
                          SUM(m.status = 'done') AS moved,
                          SUM(m.category = 'phishing') AS phishing
                   FROM runs r LEFT JOIN messages m ON m.run_id = r.id
                   GROUP BY r.id ORDER BY r.id DESC LIMIT ?""",
                (limit,),
            )
        )

    def restored_message_ids(self) -> set[str]:
        rows = self.db.execute("SELECT DISTINCT message_id FROM messages WHERE status = 'restored' AND message_id != ''")
        return {r["message_id"] for r in rows}

    def run_info(self, run_id: int) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()

    def copy_as_kept(self, src_run: int, dst_run: int) -> int:
        """Marca como revisados ('kept') en dst_run los correos que la simulación src_run decidió
        no tocar, igual que haría `scan --apply`. Los que dieron error no se copian: se reintentan."""
        cur = self.db.execute(
            """INSERT INTO messages (run_id, folder, uidvalidity, uid, message_id, from_addr, subject, date,
                   category, confidence, source, reasons, phishing_indicators, signals, unsubscribe,
                   action, dest_folder, status, error, created_at)
               SELECT ?, folder, uidvalidity, uid, message_id, from_addr, subject, date,
                   category, confidence, source, reasons, phishing_indicators, signals, unsubscribe,
                   action, NULL, 'kept', NULL, ?
               FROM messages
               WHERE run_id = ? AND status = 'planned' AND error IS NULL
                 AND (action IS NULL OR action = 'none')""",
            (dst_run, _now(), src_run),
        )
        self.db.commit()
        return cur.rowcount

    def last_applied_run(self) -> int | None:
        row = self.db.execute("SELECT id FROM runs WHERE applied = 1 ORDER BY id DESC LIMIT 1").fetchone()
        return int(row["id"]) if row else None
