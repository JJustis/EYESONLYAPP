import customtkinter as ctk
import json
import hashlib
import os

import customtkinter as ctk
import json
import hashlib
import os
from utils import get_app_data_dir

class AuthHandler:
    def __init__(self, root):
        app_data_dir = get_app_data_dir()
        self.config_file = os.path.join(app_data_dir, "config.json")
        self.is_authenticated = False
        self.root = root # Parent window to center the dialog
        self._load_config()

    def _load_config(self):
        if not os.path.exists(self.config_file):
            self.config = None
        else:
            with open(self.config_file, 'r') as f:
                self.config = json.load(f)

    def _save_config(self, password_hash, salt):
        # In a real app, the token would be acquired from a server after purchase.
        # For the prototype, we generate a unique one for the instance.
        instance_token = hashlib.sha256(os.urandom(32)).hexdigest()
        
        config_data = {
            "password_hash": password_hash,
            "salt": salt,
            "instance_token": instance_token,
            "is_purchased": False,
            "messages_sent": 0
        }
        with open(self.config_file, 'w') as f:
            json.dump(config_data, f, indent=4)
        self.config = config_data

    def _hash_password(self, password, salt=None):
        if salt is None:
            salt = os.urandom(16).hex()
        
        pwd_hash = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            bytes.fromhex(salt),
            100000,
            dklen=128
        ).hex()
        return pwd_hash, salt

    def run_auth_flow(self):
        print("[AUTH] Starting authentication flow...")
        if self.config is None:
            print("[AUTH] No config found, showing setup dialog")
            self._show_setup_dialog()
        else:
            print("[AUTH] Config found, showing login dialog")
            self._show_login_dialog()
        print(f"[AUTH] Authentication result: {self.is_authenticated}")
        return self.is_authenticated

    def _show_setup_dialog(self):
        while not self.is_authenticated:
            dialog = AuthDialog(
                parent=self.root,
                title="Create Password",
                prompt="Welcome! Please create a strong password.",
                is_setup=True
            )
            password, password_confirm = dialog.get_input()

            if password is None: # User cancelled
                print("[AUTH] User cancelled setup")
                break
            if not password or not password_confirm:
                InfoDialog(self.root, "Error", "Password fields cannot be empty.").show()
                continue
            if password != password_confirm:
                InfoDialog(self.root, "Error", "Passwords do not match. Please try again.").show()
                continue

            password_hash, salt = self._hash_password(password)
            self._save_config(password_hash, salt)
            self.is_authenticated = True
            InfoDialog(self.root, "Success", "Setup complete. Welcome to EyesOnly!").show()

    def _show_login_dialog(self):
        while not self.is_authenticated:
            dialog = AuthDialog(parent=self.root, title="Login", prompt="Enter your password to unlock.")
            password = dialog.get_input()

            if password is None: # User cancelled
                print("[AUTH] User cancelled login")
                break
            if not password:
                InfoDialog(self.root, "Error", "Password cannot be empty.").show()
                continue

            password_hash, _ = self._hash_password(password, self.config["salt"])
            if password_hash == self.config["password_hash"]:
                print("[AUTH] Password correct, authenticated")
                self.is_authenticated = True
            else:
                print("[AUTH] Password incorrect")
                InfoDialog(self.root, "Login Failed", "Incorrect password. Please try again.").show()


class AuthDialog(ctk.CTkToplevel):
    def __init__(self, parent, title, prompt, is_setup=False):
        try:
            super().__init__(parent)
            self.title(title)
            self.transient(parent) # Draw on top of parent
            self.grab_set() # Modal

            self._user_input = None
            self._user_input_confirm = None
            self.is_setup = is_setup

            # Center the dialog on screen
            dialog_w = 400
            dialog_h = 220 if is_setup else 180

            # Get screen dimensions
            screen_width = self.winfo_screenwidth()
            screen_height = self.winfo_screenheight()

            # Calculate center position
            x = (screen_width - dialog_w) // 2
            y = (screen_height - dialog_h) // 2

            self.geometry(f"{dialog_w}x{dialog_h}+{x}+{y}")
            print(f"[AUTH] Dialog created: {dialog_w}x{dialog_h}+{x}+{y}")
        except Exception as e:
            print(f"[AUTH] [X] Error creating dialog: {e}")
            raise


        ctk.CTkLabel(self, text=prompt, wraplength=380).pack(pady=(20, 10), padx=10)
        
        self.entry = ctk.CTkEntry(self, show="*", width=360)
        self.entry.pack(pady=5, padx=20)

        if self.is_setup:
            self.entry_confirm = ctk.CTkEntry(self, show="*", placeholder_text="Confirm password", width=360)
            self.entry_confirm.pack(pady=5, padx=20)
            self.entry_confirm.bind("<Return>", self._ok_event)

        self.ok_button = ctk.CTkButton(self, text="OK", command=self._ok_event, width=150)
        self.ok_button.pack(pady=20, side="left", expand=True)
        ctk.CTkButton(self, text="Cancel", command=self._cancel_event, width=150).pack(pady=20, side="right", expand=True)
        
        self.entry.focus()
        self.protocol("WM_DELETE_WINDOW", self._cancel_event)
        self.entry.bind("<Return>", self._ok_event)

    def _ok_event(self, event=None):
        self._user_input = self.entry.get()
        if self.is_setup:
            self._user_input_confirm = self.entry_confirm.get()
        self.destroy()

    def _cancel_event(self):
        self._user_input = None
        if self.is_setup:
            self._user_input_confirm = None
        self.destroy()

    def get_input(self):
        self.master.wait_window(self)
        if self.is_setup:
            return self._user_input, self._user_input_confirm
        return self._user_input

class InfoDialog(ctk.CTkToplevel):
    def __init__(self, parent, title, message):
        super().__init__(parent)
        self.title(title)
        self.transient(parent)
        self.grab_set()

        dialog_w = 300
        dialog_h = 150

        # Center on screen
        screen_width = self.winfo_screenwidth()
        screen_height = self.winfo_screenheight()
        x = (screen_width - dialog_w) // 2
        y = (screen_height - dialog_h) // 2

        self.geometry(f"{dialog_w}x{dialog_h}+{x}+{y}")

        ctk.CTkLabel(self, text=message, wraplength=280).pack(pady=20, padx=10)
        ok_button = ctk.CTkButton(self, text="OK", command=self.destroy, width=120)
        ok_button.pack(pady=10)
        ok_button.focus()
        self.protocol("WM_DELETE_WINDOW", self.destroy)

    def show(self):
        self.master.wait_window(self)
