from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto import (
    InvalidMasterPasswordError,
    KdfConfig,
    decrypt_value,
    derive_key,
    encrypt_value,
    new_kdf_config,
)


VERIFIER_MESSAGE = "vault-unlocked"


@dataclass
class VaultEntry:
    id: int
    service: str
    username: str
    password: str
    notes: str
    created_at: str
    updated_at: str


class VaultNotInitializedError(RuntimeError):
    """Raised when a vault operation is attempted before initialization."""


class PasswordVault:
    def __init__(self, db_path: str | Path = "vault.db") -> None:
        self.db_path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _now() -> str:
        return datetime.now(tz=timezone.utc).isoformat()

    def _create_schema(self, conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service TEXT NOT NULL,
                username TEXT NOT NULL,
                password_encrypted TEXT NOT NULL,
                notes_encrypted TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )

    def exists(self) -> bool:
        if not self.db_path.exists():
            return False

        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='metadata'"
                ).fetchone()
                return row is not None
        except sqlite3.Error:
            return False

    def initialize(self, master_password: str) -> None:
        if self.exists():
            raise RuntimeError("Vault already initialized")

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        kdf = new_kdf_config()
        key = derive_key(master_password, kdf)
        verifier = encrypt_value(key, VERIFIER_MESSAGE)

        with self._connect() as conn:
            self._create_schema(conn)
            conn.executemany(
                "INSERT INTO metadata(key, value) VALUES (?, ?)",
                [
                    ("salt", kdf.salt.hex()),
                    ("iterations", str(kdf.iterations)),
                    ("verifier", verifier),
                ],
            )
            conn.commit()

    def _get_metadata(self, conn: sqlite3.Connection) -> dict[str, str]:
        rows = conn.execute("SELECT key, value FROM metadata").fetchall()
        if not rows:
            raise VaultNotInitializedError("Vault is not initialized")
        return {row["key"]: row["value"] for row in rows}

    def unlock(self, master_password: str) -> bytes:
        if not self.db_path.exists():
            raise VaultNotInitializedError("Vault is not initialized")

        with self._connect() as conn:
            metadata = self._get_metadata(conn)

        kdf = KdfConfig(
            salt=bytes.fromhex(metadata["salt"]),
            iterations=int(metadata["iterations"]),
        )
        key = derive_key(master_password, kdf)
        verifier = metadata["verifier"]
        if decrypt_value(key, verifier) != VERIFIER_MESSAGE:
            raise InvalidMasterPasswordError("Master password is invalid")
        return key

    def add_entry(
        self,
        key: bytes,
        service: str,
        username: str,
        password: str,
        notes: str = "",
    ) -> int:
        if not service or not username or not password:
            raise ValueError("Service, username, and password are required")

        now = self._now()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO entries(
                    service, username, password_encrypted, notes_encrypted, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    service.strip(),
                    username.strip(),
                    encrypt_value(key, password),
                    encrypt_value(key, notes),
                    now,
                    now,
                ),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def list_entries(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, service, username, created_at, updated_at FROM entries ORDER BY service"
            ).fetchall()
            return [dict(row) for row in rows]

    def get_entry(self, key: bytes, entry_id: int) -> VaultEntry:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, service, username, password_encrypted, notes_encrypted, created_at, updated_at
                FROM entries
                WHERE id = ?
                """,
                (entry_id,),
            ).fetchone()

        if row is None:
            raise KeyError(f"Entry {entry_id} not found")

        return VaultEntry(
            id=row["id"],
            service=row["service"],
            username=row["username"],
            password=decrypt_value(key, row["password_encrypted"]),
            notes=decrypt_value(key, row["notes_encrypted"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def update_entry(
        self,
        key: bytes,
        entry_id: int,
        service: str,
        username: str,
        password: str,
        notes: str,
    ) -> None:
        now = self._now()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE entries
                SET service = ?,
                    username = ?,
                    password_encrypted = ?,
                    notes_encrypted = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    service.strip(),
                    username.strip(),
                    encrypt_value(key, password),
                    encrypt_value(key, notes),
                    now,
                    entry_id,
                ),
            )
            conn.commit()

        if cursor.rowcount == 0:
            raise KeyError(f"Entry {entry_id} not found")

    def delete_entry(self, entry_id: int) -> None:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
            conn.commit()

        if cursor.rowcount == 0:
            raise KeyError(f"Entry {entry_id} not found")
