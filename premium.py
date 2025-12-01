import json
import hashlib
import webbrowser
import os
from pathlib import Path
from utils import get_app_data_dir

class PremiumManager:
    """
    Manages premium features, usage tracking, and licensing.
    Syncs with API token system - local cache only.
    """

    FREE_MESSAGE_LIMIT = 50
    PREMIUM_MESSAGE_LIMIT = 10000
    UPGRADE_URL = "https://eyesonly-messenger.com/upgrade"  # Placeholder URL

    def __init__(self):
        self.config_path = Path(get_app_data_dir()) / "license_cache.json"
        self.config = self._load_config()

    def _load_config(self):
        """Load configuration from disk."""
        try:
            if self.config_path.exists():
                with open(self.config_path, 'r') as f:
                    return json.load(f)
            else:
                # Create default config
                default_config = {
                    "is_purchased": False,
                    "messages_sent": 0,
                    "messages_remaining": 50,
                    "license_type": "demo",
                    "expires_at": None,
                    "token_id": None
                }
                self._save_config(default_config)
                return default_config
        except Exception as e:
            print(f"[PREMIUM] Error loading config: {e}")
            return {
                "is_purchased": False,
                "messages_sent": 0,
                "messages_remaining": 50,
                "license_type": "demo",
                "expires_at": None,
                "token_id": None
            }

    def _save_config(self, config=None):
        """Save configuration to disk."""
        if config:
            self.config = config
        try:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.config_path, 'w') as f:
                json.dump(self.config, f, indent=4)
        except Exception as e:
            print(f"[PREMIUM] Error saving config: {e}")

    def is_premium(self) -> bool:
        """Check if user has premium access."""
        return self.config.get("is_purchased", False)

    def get_messages_sent(self) -> int:
        """Get the number of messages sent."""
        return self.config.get("messages_sent", 0)

    def get_remaining_messages(self) -> int:
        """Get remaining messages from API data."""
        # Use API data if available
        if "messages_remaining" in self.config:
            return self.config.get("messages_remaining", 0)
        # Fallback to calculated value
        if self.is_premium():
            return self.PREMIUM_MESSAGE_LIMIT - self.get_messages_sent()
        return max(0, self.FREE_MESSAGE_LIMIT - self.get_messages_sent())

    def can_send_message(self) -> bool:
        """Check if user can send another message - uses API data."""
        # Use API messages_remaining if available
        if "messages_remaining" in self.config:
            return self.config.get("messages_remaining", 0) > 0
        # Fallback
        if self.is_premium():
            return self.get_messages_sent() < self.PREMIUM_MESSAGE_LIMIT
        return self.get_messages_sent() < self.FREE_MESSAGE_LIMIT

    def increment_usage(self) -> bool:
        """
        Increment message counter locally.
        NOTE: Usage is tracked on API side, this is just local cache.
        Returns True if successful, False if limit reached.
        """
        if not self.can_send_message():
            return False

        self.config["messages_sent"] = self.config.get("messages_sent", 0) + 1
        if "messages_remaining" in self.config:
            self.config["messages_remaining"] = max(0, self.config.get("messages_remaining", 0) - 1)
        self._save_config()
        return True

    def show_premium_offer(self):
        """Display premium upgrade prompt."""
        client_id = self.config.get("instance_token", "unknown")
        offer_url = f"{self.UPGRADE_URL}?client={client_id}"
        webbrowser.open(offer_url)

    def activate_premium(self, premium_token: str) -> bool:
        """
        Activate premium features with a token.
        In production, this would verify with a server.
        """
        # For prototype: accept any non-empty token
        if premium_token and len(premium_token) > 10:
            self.config["is_purchased"] = True
            self.config["premium_token"] = premium_token
            self._save_config()
            return True
        return False

    def verify_premium_token(self, token: str) -> bool:
        """
        Verify a premium token.
        In production, this would make a server request.
        """
        # Placeholder: just check if it matches stored token
        return token == self.config.get("premium_token")

    def get_usage_stats(self) -> dict:
        """Get usage statistics."""
        return {
            "messages_sent": self.get_messages_sent(),
            "remaining_messages": self.get_remaining_messages(),
            "is_premium": self.is_premium(),
            "limit": self.PREMIUM_MESSAGE_LIMIT if self.is_premium() else self.FREE_MESSAGE_LIMIT
        }
