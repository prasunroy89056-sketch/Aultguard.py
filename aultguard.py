import hashlib
import json
import os
import secrets
import string
import tkinter as tk
from tkinter import messagebox
from cryptography.fernet import Fernet


# ── 1. LOGIC CLASS (Encryption, Strength Check & JSON Storage) ───────────────
class PasswordVault:
    def __init__(self, key_file="secret.key", data_file="vault.json"):
        self.key_file = key_file
        self.data_file = data_file
        self.fernet = Fernet(self._load_or_create_key())
        self.entries = self.load_entries()

    def _load_or_create_key(self):
        """Load secret key, or create a new one if it doesn't exist."""
        if not os.path.exists(self.key_file):
            with open(self.key_file, "wb") as f:
                f.write(Fernet.generate_key())
        with open(self.key_file, "rb") as f:
            return f.read()

    def encrypt(self, text):
        return self.fernet.encrypt(text.encode()).decode()

    def decrypt(self, token):
        return self.fernet.decrypt(token.encode()).decode()

    def check_strength(self, pwd):
        """Score password on 5 rules: length, upper, lower, digit, symbol."""
        score = sum([
            len(pwd) >= 8,
            any(c.isupper() for c in pwd),
            any(c.islower() for c in pwd),
            any(c.isdigit() for c in pwd),
            any(c in string.punctuation for c in pwd),
        ])
        if score <= 2:
            return "Weak", "#ef4444"
        if score <= 4:
            return "Medium", "#f59e0b"
        return "Strong", "#10b981"

    def generate_password(self, length=12):
        """Create a strong random password with all character types."""
        chars = [
            secrets.choice(string.ascii_uppercase),
            secrets.choice(string.ascii_lowercase),
            secrets.choice(string.digits),
            secrets.choice("!@#$%^&*"),
        ]
        pool = string.ascii_letters + string.digits + "!@#$%^&*"
        chars += [secrets.choice(pool) for _ in range(length - 4)]
        secrets.SystemRandom().shuffle(chars)
        return "".join(chars)

    def load_entries(self):
        if os.path.exists(self.data_file):
            with open(self.data_file, "r", encoding="utf-8") as f:
                return json.load(f)
        return []

    def save_entry(self, site, user, plain_pwd):
        self.entries.append({
            "site": site,
            "user": user,
            "password": self.encrypt(plain_pwd),  # Stored encrypted!
        })
        self._write_file()

    def delete_entry(self, index):
        self.entries.pop(index)
        self._write_file()

    def _write_file(self):
        with open(self.data_file, "w", encoding="utf-8") as f:
            json.dump(self.entries, f, indent=4)


# ── 2. GUI CLASS (Lock Screen + Dark-Mode Tkinter Window) ────────────────────
class VaultGuardApp:
    def __init__(self, root):
        self.root = root
        self.root.title("VaultGuard — Password Manager")
        self.root.geometry("560x520")
        self.root.configure(bg="#0f172a")
        self.master_file = "master.hash"
        self.vault = PasswordVault()

        # First show the Lock Screen instead of the main vault
        self._build_lock_screen()

    def _hash_password(self, pwd):
        return hashlib.sha256(pwd.encode()).hexdigest()

    def _build_lock_screen(self):
        self.lock_frame = tk.Frame(self.root, bg="#1e293b", padx=32, pady=36)
        self.lock_frame.place(relx=0.5, rely=0.5, anchor="center", width=380)

        is_new = not os.path.exists(self.master_file)
        heading = "Set Master Password" if is_new else "VaultGuard Locked"
        subtitle = (
            "Create a password to protect your vault"
            if is_new
            else "Enter your Master Password to unlock"
        )
        btn_text = "Set Password & Open" if is_new else "Unlock Vault"

        tk.Label(self.lock_frame, text="🔒", font=("Segoe UI", 32), bg="#1e293b", fg="#6366f1").pack()
        tk.Label(self.lock_frame, text=heading, font=("Segoe UI", 16, "bold"), fg="#f8fafc", bg="#1e293b").pack(pady=(6, 2))
        tk.Label(self.lock_frame, text=subtitle, font=("Segoe UI", 9), fg="#94a3b8", bg="#1e293b").pack(pady=(0, 18))

        self.master_entry = tk.Entry(
            self.lock_frame,
            show="*",
            bg="#0f172a",
            fg="white",
            insertbackground="white",
            relief="flat",
            font=("Segoe UI", 11),
            justify="center",
        )
        self.master_entry.pack(fill="x", ipady=8, pady=(0, 10))
        self.master_entry.focus()
        self.master_entry.bind("<Return>", lambda _: self._handle_unlock())

        self.lock_error = tk.Label(self.lock_frame, text="", font=("Segoe UI", 9), fg="#ef4444", bg="#1e293b")
        self.lock_error.pack(pady=(0, 10))

        tk.Button(
            self.lock_frame,
            text=btn_text,
            bg="#6366f1",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            pady=9,
            cursor="hand2",
            command=self._handle_unlock,
        ).pack(fill="x")

    def _handle_unlock(self):
        entered = self.master_entry.get().strip()
        if not entered:
            self.lock_error.config(text="Please enter a password.")
            return

        if not os.path.exists(self.master_file):
            # First time: save hashed master password
            with open(self.master_file, "w", encoding="utf-8") as f:
                f.write(self._hash_password(entered))
            self._open_main_vault()
        else:
            # Verify against saved hash
            with open(self.master_file, "r", encoding="utf-8") as f:
                saved_hash = f.read().strip()

            if self._hash_password(entered) == saved_hash:
                self._open_main_vault()
            else:
                self.lock_error.config(text="Wrong password! Try again.")
                self.master_entry.delete(0, tk.END)

    def _open_main_vault(self):
        self.lock_frame.destroy()
        self._build_ui()
        self.refresh_list()

    def _build_ui(self):
        card = tk.Frame(self.root, bg="#1e293b", padx=22, pady=18)
        card.pack(fill="both", expand=True, padx=20, pady=20)

        # Header
        tk.Label(card, text="VaultGuard", font=("Segoe UI", 18, "bold"), fg="#6366f1", bg="#1e293b").pack(anchor="w")
        tk.Label(card, text="Encrypted Password Manager & Strength Analyzer", font=("Segoe UI", 9), fg="#94a3b8", bg="#1e293b").pack(anchor="w", pady=(0, 12))

        # Input Fields
        self.site_entry = self._make_input(card, "Website")
        self.user_entry = self._make_input(card, "Username / Email")

        self.pwd_var = tk.StringVar()
        self.pwd_var.trace_add("write", self.update_strength)
        self.pwd_entry = self._make_input(card, "Password", var=self.pwd_var)

        # Live Strength Label
        self.strength_lbl = tk.Label(card, text="Strength: —", font=("Segoe UI", 9, "bold"), fg="#94a3b8", bg="#1e293b")
        self.strength_lbl.pack(anchor="w", pady=(4, 10))

        # Action Buttons (Generate & Save)
        btn_row = tk.Frame(card, bg="#1e293b")
        btn_row.pack(fill="x", pady=(0, 14))
        tk.Button(btn_row, text="Generate Password", bg="#334155", fg="white", relief="flat", pady=7, command=self.fill_random_pwd).pack(side="left", expand=True, fill="x", padx=(0, 6))
        tk.Button(btn_row, text="Save Encrypted", bg="#6366f1", fg="white", font=("Segoe UI", 9, "bold"), relief="flat", pady=7, command=self.save_login).pack(side="left", expand=True, fill="x")

        # Saved Vault List
        tk.Label(card, text="Saved Vault (Encrypted in vault.json)", font=("Segoe UI", 9, "bold"), fg="#e2e8f0", bg="#1e293b").pack(anchor="w", pady=(0, 5))
        self.listbox = tk.Listbox(card, bg="#0f172a", fg="#f8fafc", selectbackground="#312e81", relief="flat", font=("Consolas", 10), height=6)
        self.listbox.pack(fill="both", expand=True, pady=(0, 10))

        # Bottom Buttons (Copy & Delete)
        bottom = tk.Frame(card, bg="#1e293b")
        bottom.pack(fill="x")
        tk.Button(bottom, text="Copy Decrypted Password", bg="#10b981", fg="white", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, pady=7, command=self.copy_password).pack(side="left")
        tk.Button(bottom, text="Delete", bg="#ef4444", fg="white", font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=7, command=self.delete_login).pack(side="right")

    def _make_input(self, parent, label, var=None):
        tk.Label(parent, text=label, font=("Segoe UI", 9), fg="#cbd5e1", bg="#1e293b").pack(anchor="w")
        entry = tk.Entry(parent, textvariable=var, bg="#0f172a", fg="white", insertbackground="white", relief="flat", font=("Segoe UI", 10))
        entry.pack(fill="x", ipady=5, pady=(2, 8))
        return entry

    def update_strength(self, *_):
        pwd = self.pwd_var.get()
        if not pwd:
            self.strength_lbl.config(text="Strength: —", fg="#94a3b8")
            return
        label, color = self.vault.check_strength(pwd)
        self.strength_lbl.config(text=f"Strength: {label}", fg=color)

    def fill_random_pwd(self):
        self.pwd_var.set(self.vault.generate_password())

    def save_login(self):
        site = self.site_entry.get().strip()
        user = self.user_entry.get().strip()
        pwd = self.pwd_var.get().strip()
        if not (site and user and pwd):
            messagebox.showwarning("Missing Info", "Please fill Website, Username, and Password.")
            return
        self.vault.save_entry(site, user, pwd)
        self.site_entry.delete(0, tk.END)
        self.user_entry.delete(0, tk.END)
        self.pwd_var.set("")
        self.refresh_list()

    def refresh_list(self):
        self.listbox.delete(0, tk.END)
        for item in self.vault.entries:
            self.listbox.insert(tk.END, f" {item['site']:<14} | {item['user']:<20} | ••••••••••••")

    def copy_password(self):
        sel = self.listbox.curselection()
        if not sel:
            messagebox.showinfo("Select Item", "Click a saved account first.")
            return
        encrypted = self.vault.entries[sel[0]]["password"]
        plain = self.vault.decrypt(encrypted)
        self.root.clipboard_clear()
        self.root.clipboard_append(plain)
        messagebox.showinfo("Copied", "Decrypted password copied to clipboard!")

    def delete_login(self):
        sel = self.listbox.curselection()
        if sel:
            self.vault.delete_entry(sel[0])
            self.refresh_list()


if __name__ == "__main__":
    root = tk.Tk()
    VaultGuardApp(root)
    root.mainloop()