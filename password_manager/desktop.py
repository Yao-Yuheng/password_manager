from __future__ import annotations

import os
import tkinter as tk
import tkinter.font as tkfont
from tkinter import messagebox, ttk

from .crypto import InvalidMasterPasswordError
from .storage import PasswordVault, VaultNotInitializedError


class DesktopPasswordManagerApp:
    def __init__(self, root: tk.Tk, db_path: str) -> None:
        self.root = root
        self.root.title("Local Password Vault")
        self.root.geometry("980x620")
        self.root.minsize(860, 560)

        self.vault = PasswordVault(db_path)
        self.key: bytes | None = None

        self.master_password_var = tk.StringVar()
        self.service_var = tk.StringVar()
        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Starting...")

        self._build_ui()
        self.refresh_status()
        self.refresh_entries()

    def _build_ui(self) -> None:
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(2, weight=1)

        access = ttk.LabelFrame(self.root, text="Vault Access", padding=12)
        access.grid(row=0, column=0, sticky="ew", padx=12, pady=(12, 6))
        access.columnconfigure(1, weight=1)

        ttk.Label(access, text="Master Password").grid(row=0, column=0, sticky="w")
        master_entry = ttk.Entry(access, textvariable=self.master_password_var, show="*")
        master_entry.grid(row=0, column=1, sticky="ew", padx=8)

        ttk.Button(access, text="Initialize", command=self.initialize_vault).grid(
            row=0, column=2, padx=(4, 0)
        )
        ttk.Button(access, text="Unlock", command=self.unlock_vault).grid(row=0, column=3, padx=4)
        ttk.Button(access, text="Lock", command=self.lock_vault).grid(row=0, column=4, padx=4)

        status_bar = ttk.Label(
            self.root,
            textvariable=self.status_var,
            anchor="w",
            relief="groove",
            padding=6,
        )
        status_bar.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 6))

        content = ttk.Frame(self.root, padding=12)
        content.grid(row=2, column=0, sticky="nsew")
        content.columnconfigure(0, weight=3)
        content.columnconfigure(1, weight=2)
        content.rowconfigure(0, weight=1)

        left_panel = ttk.LabelFrame(content, text="Entries", padding=8)
        left_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        left_panel.rowconfigure(0, weight=1)
        left_panel.columnconfigure(0, weight=1)

        self.tree = ttk.Treeview(
            left_panel,
            columns=("id", "service", "username"),
            show="headings",
            selectmode="browse",
        )
        self.tree.heading("id", text="ID")
        self.tree.heading("service", text="Service")
        self.tree.heading("username", text="Username")
        self.tree.column("id", width=70, anchor="center")
        self.tree.column("service", width=220, anchor="w")
        self.tree.column("username", width=180, anchor="w")
        self.tree.grid(row=0, column=0, sticky="nsew")
        self.tree.bind("<<TreeviewSelect>>", self.on_entry_select)

        scrollbar = ttk.Scrollbar(left_panel, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscroll=scrollbar.set)
        scrollbar.grid(row=0, column=1, sticky="ns")

        actions = ttk.Frame(left_panel)
        actions.grid(row=1, column=0, sticky="ew", pady=(8, 0))
        actions.columnconfigure((0, 1, 2), weight=1)

        ttk.Button(actions, text="Refresh", command=self.refresh_entries).grid(row=0, column=0, sticky="ew")
        ttk.Button(actions, text="Delete", command=self.delete_selected).grid(
            row=0, column=1, sticky="ew", padx=6
        )
        ttk.Button(actions, text="Clear Form", command=self.clear_form).grid(row=0, column=2, sticky="ew")

        editor = ttk.LabelFrame(content, text="Entry Editor", padding=10)
        editor.grid(row=0, column=1, sticky="nsew")
        editor.columnconfigure(1, weight=1)

        ttk.Label(editor, text="Service").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(editor, textvariable=self.service_var).grid(row=0, column=1, sticky="ew", pady=4)

        ttk.Label(editor, text="Username").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(editor, textvariable=self.username_var).grid(row=1, column=1, sticky="ew", pady=4)

        ttk.Label(editor, text="Password").grid(row=2, column=0, sticky="w", pady=4)
        password_entry = ttk.Entry(editor, textvariable=self.password_var, show="*")
        password_entry.grid(row=2, column=1, sticky="ew", pady=4)

        self.show_password = tk.BooleanVar(value=False)

        def toggle_password() -> None:
            password_entry.configure(show="" if self.show_password.get() else "*")

        ttk.Checkbutton(
            editor,
            text="Show password",
            variable=self.show_password,
            command=toggle_password,
        ).grid(row=3, column=1, sticky="w", pady=(0, 8))

        ttk.Label(editor, text="Notes").grid(row=4, column=0, sticky="nw", pady=4)
        self.notes_text = tk.Text(editor, height=8, wrap="word")
        self.notes_text.grid(row=4, column=1, sticky="nsew", pady=4)
        editor.rowconfigure(4, weight=1)

        editor_actions = ttk.Frame(editor)
        editor_actions.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        editor_actions.columnconfigure((0, 1, 2), weight=1)

        ttk.Button(editor_actions, text="Add New", command=self.add_entry).grid(row=0, column=0, sticky="ew")
        ttk.Button(editor_actions, text="Update Selected", command=self.update_selected).grid(
            row=0, column=1, sticky="ew", padx=6
        )
        ttk.Button(editor_actions, text="Copy Password", command=self.copy_password).grid(
            row=0, column=2, sticky="ew"
        )

    def set_status(self, message: str) -> None:
        self.status_var.set(message)

    def refresh_status(self) -> None:
        if not self.vault.exists():
            self.set_status("Vault not initialized. Set master password and click Initialize.")
            return
        if self.key is None:
            self.set_status("Vault exists but is locked.")
            return
        self.set_status("Vault unlocked.")

    def require_unlocked(self) -> bool:
        if self.key is None:
            messagebox.showwarning("Vault Locked", "Unlock the vault first.")
            return False
        return True

    def initialize_vault(self) -> None:
        master_password = self.master_password_var.get()
        if not master_password:
            messagebox.showerror("Missing Password", "Enter a master password first.")
            return

        try:
            self.vault.initialize(master_password)
            self.key = self.vault.unlock(master_password)
            self.set_status("Vault initialized and unlocked.")
            self.refresh_entries()
        except RuntimeError as exc:
            messagebox.showerror("Initialize Error", str(exc))
        except Exception as exc:
            messagebox.showerror("Unexpected Error", str(exc))

    def unlock_vault(self) -> None:
        master_password = self.master_password_var.get()
        if not master_password:
            messagebox.showerror("Missing Password", "Enter your master password first.")
            return

        try:
            self.key = self.vault.unlock(master_password)
            self.set_status("Vault unlocked.")
            self.refresh_entries()
        except (InvalidMasterPasswordError, VaultNotInitializedError) as exc:
            messagebox.showerror("Unlock Error", str(exc))
            self.key = None
            self.refresh_status()

    def lock_vault(self) -> None:
        self.key = None
        self.clear_form()
        self.clear_entries()
        self.refresh_status()

    def clear_entries(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)

    def refresh_entries(self) -> None:
        self.clear_entries()
        if self.key is None:
            return

        try:
            for row in self.vault.list_entries():
                self.tree.insert("", "end", values=(row["id"], row["service"], row["username"]))
        except Exception as exc:
            messagebox.showerror("Load Error", str(exc))

    def selected_id(self) -> int | None:
        selection = self.tree.selection()
        if not selection:
            return None
        values = self.tree.item(selection[0], "values")
        if not values:
            return None
        return int(values[0])

    def on_entry_select(self, _event: object) -> None:
        if not self.require_unlocked():
            return

        entry_id = self.selected_id()
        if entry_id is None:
            return

        try:
            entry = self.vault.get_entry(self.key, entry_id)
        except Exception as exc:
            messagebox.showerror("Selection Error", str(exc))
            return

        self.service_var.set(entry.service)
        self.username_var.set(entry.username)
        self.password_var.set(entry.password)
        self.notes_text.delete("1.0", "end")
        self.notes_text.insert("1.0", entry.notes)

    def add_entry(self) -> None:
        if not self.require_unlocked():
            return

        service = self.service_var.get().strip()
        username = self.username_var.get().strip()
        password = self.password_var.get()
        notes = self.notes_text.get("1.0", "end").strip()

        try:
            self.vault.add_entry(self.key, service, username, password, notes)
            self.set_status("Entry added.")
            self.refresh_entries()
        except ValueError as exc:
            messagebox.showerror("Validation Error", str(exc))

    def update_selected(self) -> None:
        if not self.require_unlocked():
            return

        entry_id = self.selected_id()
        if entry_id is None:
            messagebox.showwarning("No Selection", "Select an entry to update.")
            return

        service = self.service_var.get().strip()
        username = self.username_var.get().strip()
        password = self.password_var.get()
        notes = self.notes_text.get("1.0", "end").strip()

        try:
            self.vault.update_entry(self.key, entry_id, service, username, password, notes)
            self.set_status("Entry updated.")
            self.refresh_entries()
        except (ValueError, KeyError) as exc:
            messagebox.showerror("Update Error", str(exc))

    def delete_selected(self) -> None:
        if not self.require_unlocked():
            return

        entry_id = self.selected_id()
        if entry_id is None:
            messagebox.showwarning("No Selection", "Select an entry to delete.")
            return

        if not messagebox.askyesno("Delete Entry", "Delete the selected entry?"):
            return

        try:
            self.vault.delete_entry(entry_id)
            self.set_status("Entry deleted.")
            self.refresh_entries()
            self.clear_form()
        except KeyError as exc:
            messagebox.showerror("Delete Error", str(exc))

    def copy_password(self) -> None:
        password = self.password_var.get()
        if not password:
            messagebox.showwarning("No Password", "No password in the form to copy.")
            return

        self.root.clipboard_clear()
        self.root.clipboard_append(password)
        self.set_status("Password copied to clipboard.")

    def clear_form(self) -> None:
        self.service_var.set("")
        self.username_var.set("")
        self.password_var.set("")
        self.notes_text.delete("1.0", "end")


def run_desktop_app() -> None:
    db_path = os.getenv("PM_DB_PATH", "vault.db")
    root = tk.Tk()
    for named_font in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
        tkfont.nametofont(named_font).configure(family="Segoe UI", size=10)
    app = DesktopPasswordManagerApp(root, db_path)
    _ = app
    root.mainloop()
