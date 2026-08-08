from __future__ import annotations

import os
import secrets
from typing import Any

from flask import Flask, jsonify, render_template, request

from .crypto import InvalidMasterPasswordError
from .storage import PasswordVault, VaultNotInitializedError


def create_app() -> Flask:
    app = Flask(__name__, template_folder="../templates", static_folder="../static")

    db_path = os.getenv("PM_DB_PATH", "vault.db")
    vault = PasswordVault(db_path)
    sessions: dict[str, bytes] = {}

    @app.get("/")
    def index() -> str:
        return render_template("index.html")

    @app.get("/api/status")
    def status() -> Any:
        token = request.headers.get("X-Session-Token", "")
        return jsonify(
            {
                "initialized": vault.exists(),
                "unlocked": token in sessions,
            }
        )

    @app.post("/api/init")
    def initialize() -> Any:
        payload = request.get_json(silent=True) or {}
        master_password = payload.get("master_password", "")
        if not master_password:
            return jsonify({"error": "master_password is required"}), 400

        try:
            vault.initialize(master_password)
            return jsonify({"message": "Vault initialized"})
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/unlock")
    def unlock() -> Any:
        payload = request.get_json(silent=True) or {}
        master_password = payload.get("master_password", "")
        if not master_password:
            return jsonify({"error": "master_password is required"}), 400

        try:
            key = vault.unlock(master_password)
        except (InvalidMasterPasswordError, VaultNotInitializedError) as exc:
            return jsonify({"error": str(exc)}), 401

        token = secrets.token_urlsafe(24)
        sessions[token] = key
        return jsonify({"token": token})

    @app.post("/api/lock")
    def lock() -> Any:
        token = request.headers.get("X-Session-Token", "")
        sessions.pop(token, None)
        return jsonify({"message": "Locked"})

    def require_key() -> tuple[bytes | None, Any | None]:
        token = request.headers.get("X-Session-Token", "")
        key = sessions.get(token)
        if key is None:
            return None, (jsonify({"error": "Vault is locked"}), 401)
        return key, None

    @app.get("/api/entries")
    def list_entries() -> Any:
        key, error = require_key()
        if error:
            return error
        _ = key
        return jsonify(vault.list_entries())

    @app.post("/api/entries")
    def add_entry() -> Any:
        key, error = require_key()
        if error:
            return error

        payload = request.get_json(silent=True) or {}
        try:
            entry_id = vault.add_entry(
                key=key,
                service=payload.get("service", ""),
                username=payload.get("username", ""),
                password=payload.get("password", ""),
                notes=payload.get("notes", ""),
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        return jsonify({"id": entry_id}), 201

    @app.get("/api/entries/<int:entry_id>")
    def get_entry(entry_id: int) -> Any:
        key, error = require_key()
        if error:
            return error

        try:
            entry = vault.get_entry(key, entry_id)
        except KeyError as exc:
            return jsonify({"error": str(exc)}), 404

        return jsonify(
            {
                "id": entry.id,
                "service": entry.service,
                "username": entry.username,
                "password": entry.password,
                "notes": entry.notes,
                "created_at": entry.created_at,
                "updated_at": entry.updated_at,
            }
        )

    @app.put("/api/entries/<int:entry_id>")
    def update_entry(entry_id: int) -> Any:
        key, error = require_key()
        if error:
            return error

        payload = request.get_json(silent=True) or {}
        try:
            vault.update_entry(
                key=key,
                entry_id=entry_id,
                service=payload.get("service", ""),
                username=payload.get("username", ""),
                password=payload.get("password", ""),
                notes=payload.get("notes", ""),
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except KeyError as exc:
            return jsonify({"error": str(exc)}), 404

        return jsonify({"message": "Entry updated"})

    @app.delete("/api/entries/<int:entry_id>")
    def delete_entry(entry_id: int) -> Any:
        key, error = require_key()
        if error:
            return error

        try:
            _ = key
            vault.delete_entry(entry_id)
        except KeyError as exc:
            return jsonify({"error": str(exc)}), 404

        return jsonify({"message": "Entry deleted"})

    return app
