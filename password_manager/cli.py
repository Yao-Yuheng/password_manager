from __future__ import annotations

import argparse
import getpass
import os
from typing import Any

from .crypto import InvalidMasterPasswordError
from .storage import PasswordVault, VaultNotInitializedError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Local password manager")
    parser.add_argument(
        "--db",
        default=os.getenv("PM_DB_PATH", "vault.db"),
        help="Path to vault database",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init", help="Initialize a new vault")

    add_parser = subparsers.add_parser("add", help="Add an entry")
    add_parser.add_argument("service")
    add_parser.add_argument("username")
    add_parser.add_argument("--notes", default="")

    list_parser = subparsers.add_parser("list", help="List entries")
    list_parser.add_argument("--show-passwords", action="store_true")

    get_parser = subparsers.add_parser("get", help="Get one entry")
    get_parser.add_argument("id", type=int)

    update_parser = subparsers.add_parser("update", help="Update an entry")
    update_parser.add_argument("id", type=int)
    update_parser.add_argument("service")
    update_parser.add_argument("username")
    update_parser.add_argument("--notes", default="")

    delete_parser = subparsers.add_parser("delete", help="Delete an entry")
    delete_parser.add_argument("id", type=int)

    return parser


def ask_master_password(confirm: bool = False) -> str:
    password = getpass.getpass("Master password: ")
    if confirm:
        second = getpass.getpass("Confirm master password: ")
        if password != second:
            raise ValueError("Master password confirmation does not match")
    return password


def unlock(vault: PasswordVault) -> bytes:
    master_password = ask_master_password()
    return vault.unlock(master_password)


def run_command(args: argparse.Namespace) -> int:
    vault = PasswordVault(args.db)

    try:
        if args.command == "init":
            master_password = ask_master_password(confirm=True)
            vault.initialize(master_password)
            print("Vault initialized.")
            return 0

        key = unlock(vault)

        if args.command == "add":
            secret = getpass.getpass("Password to store: ")
            entry_id = vault.add_entry(
                key=key,
                service=args.service,
                username=args.username,
                password=secret,
                notes=args.notes,
            )
            print(f"Saved entry with id {entry_id}.")
            return 0

        if args.command == "list":
            entries = vault.list_entries()
            if not entries:
                print("No entries found.")
                return 0

            for item in entries:
                line = f"{item['id']:>3} | {item['service']} | {item['username']}"
                if args.show_passwords:
                    detail = vault.get_entry(key, item["id"])
                    line += f" | {detail.password}"
                print(line)
            return 0

        if args.command == "get":
            entry = vault.get_entry(key, args.id)
            print(f"ID: {entry.id}")
            print(f"Service: {entry.service}")
            print(f"Username: {entry.username}")
            print(f"Password: {entry.password}")
            print(f"Notes: {entry.notes}")
            print(f"Created: {entry.created_at}")
            print(f"Updated: {entry.updated_at}")
            return 0

        if args.command == "update":
            secret = getpass.getpass("New password: ")
            vault.update_entry(
                key=key,
                entry_id=args.id,
                service=args.service,
                username=args.username,
                password=secret,
                notes=args.notes,
            )
            print("Entry updated.")
            return 0

        if args.command == "delete":
            vault.delete_entry(args.id)
            print("Entry deleted.")
            return 0

    except (ValueError, InvalidMasterPasswordError, VaultNotInitializedError, KeyError) as exc:
        print(f"Error: {exc}")
        return 1

    return 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return run_command(args)


if __name__ == "__main__":
    raise SystemExit(main())
