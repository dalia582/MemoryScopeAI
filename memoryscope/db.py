"""Stockage SQLite : affaires, preuves, analyses et journal chaîné."""
import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, investigator TEXT,
  description TEXT, is_demo INTEGER DEFAULT 0, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES cases(id),
  filename TEXT NOT NULL, path TEXT, kind TEXT NOT NULL, size INTEGER,
  sha256 TEXT, md5 TEXT, added TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS analyses(
  id INTEGER PRIMARY KEY AUTOINCREMENT, evidence_id INTEGER NOT NULL REFERENCES evidence(id),
  status TEXT NOT NULL, progress INTEGER DEFAULT 0, step TEXT, started TEXT NOT NULL,
  finished TEXT, results TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS triage(
  analysis_id INTEGER NOT NULL, finding_id TEXT NOT NULL, status TEXT NOT NULL,
  note TEXT, updated TEXT NOT NULL, PRIMARY KEY(analysis_id, finding_id));
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, case_id INTEGER,
  action TEXT NOT NULL, details TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
"""


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class Database:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._audit_lock = threading.Lock()
        with self.connect() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def query(self, sql, args=()):
        with self.connect() as c:
            return [dict(r) for r in c.execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        rows = self.query(sql, args)
        return rows[0] if rows else None

    def execute(self, sql, args=()):
        with self.connect() as c:
            return c.execute(sql, args).lastrowid

    # --- Journal : chaque entrée contient l'empreinte de la précédente ---
    @staticmethod
    def _digest(prev, ts, case_id, action, details):
        blob = json.dumps([prev, ts, case_id, action, details], ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def log(self, action, details="", case_id=None):
        with self._audit_lock:
            last = self.one("SELECT hash FROM audit ORDER BY id DESC LIMIT 1")
            prev = last["hash"] if last else "0" * 64
            ts = now()
            digest = self._digest(prev, ts, case_id, action, details)
            self.execute(
                "INSERT INTO audit(ts,case_id,action,details,prev_hash,hash) VALUES(?,?,?,?,?,?)",
                (ts, case_id, action, details, prev, digest))

    def verify_audit(self):
        prev = "0" * 64
        for r in self.query("SELECT * FROM audit ORDER BY id"):
            expected = self._digest(prev, r["ts"], r["case_id"], r["action"], r["details"])
            if r["prev_hash"] != prev or r["hash"] != expected:
                return {"valid": False, "broken_at": r["id"]}
            prev = r["hash"]
        return {"valid": True, "broken_at": None}
