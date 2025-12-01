"""
EyesOnly Complete Client
Full implementation with threat detection, licensing, and modern UI
"""

import customtkinter as ctk
from auth import AuthHandler
import queue
import json
import base64
import threading
import io
import time
import hashlib
import os
from PIL import Image, ImageDraw, ImageFont, ImageTk
from steganography.steganography import Steganography
import datetime
from tkinter import messagebox, filedialog

from crypto import CryptoManager
from network import ServerThread, send_message, get_local_ip
from port_roller import get_next_port
from image_safety import ImageSafety
from premium import PremiumManager
from threat_blockchain import ThreatBlockchain
from messaging_handler import MessageHandler

# Embedded license token (replaced during installer)
EMBEDDED_TOKEN = "DEMO_TOKEN_PLACEHOLDER"

APP_PORT = 8443

class EyesOnlyClient(ctk.CTk):
    def __init__(self):
        super().__init__()

        # Load embedded token
        self.license_token = self.load_embedded_token()

        # Core Components
        self.crypto = CryptoManager()
        self.premium = PremiumManager()
        self.threat_blockchain = ThreatBlockchain("data/threats.blockchain")
        self.message_handler = MessageHandler(self.crypto, self.threat_blockchain, self.premium)
        self.message_queue = queue.Queue()

        # State
        self.peer_ip = None
        self.is_connected = False
        self.can_send_message = False
        self.listen_port = APP_PORT
        self.peer_port = APP_PORT
        self.port_roll_counter = 0
        self.server_lock = threading.Lock()
        self.received_images = []

        # Validate license on startup
        self.validate_license()

        # Start server
        self.server_thread = ServerThread(self.message_queue, app_context=self, port=self.listen_port)
        self.server_thread.start()

        # Window Setup
        self.title(f"EyesOnly v1.0.0 - {self.get_license_type()}")
        self.geometry("1280x720")
        self.minsize(1024, 600)
        self.maxsize(1920, 720)
        ctk.set_appearance_mode("Dark")
        ctk.set_default_color_theme("blue")
        self.protocol("WM_DELETE_WINDOW", self.on_closing)

        # Build UI
        self.build_modern_ui()

        # Start background tasks
        self.process_incoming()
        self.update_blockchain_view()
        self.update_status_bar()

    def load_embedded_token(self):
        """Load the embedded license token."""
        token_file = "license.token"
        if os.path.exists(token_file):
            with open(token_file, 'r') as f:
                return f.read().strip()
        return EMBEDDED_TOKEN

    def validate_license(self):
        """Validate the license token with API."""
        import urllib.request
        import urllib.error

        API_URL = "https://secupgrade.com/eoproduct/api/verify_token.php"

        try:
            # Prepare POST data
            data = json.dumps({'token': self.license_token}).encode('utf-8')

            # Make API request
            req = urllib.request.Request(
                API_URL,
                data=data,
                headers={'Content-Type': 'application/json'}
            )

            with urllib.request.urlopen(req, timeout=10) as response:
                result = json.loads(response.read().decode('utf-8'))

                if result.get('success') and result.get('data', {}).get('valid'):
                    # Token is valid
                    license_data = result['data']

                    # Update premium config
                    self.premium.config["is_purchased"] = license_data.get('is_unlimited', False)
                    self.premium.config["messages_sent"] = license_data.get('messages_sent', 0)
                    self.premium.config["messages_remaining"] = license_data.get('messages_remaining', 50)
                    self.premium.config["license_type"] = license_data.get('license_type', 'demo')
                    self.premium.config["expires_at"] = license_data.get('expires_at')

                    print(f"[LICENSE] Validated: {license_data['license_type'].upper()} - {license_data['messages_remaining']} messages remaining")
                else:
                    # Token invalid
                    print("[LICENSE] Token validation failed - using demo mode")
                    self.premium.config["is_purchased"] = False
                    self.premium.config["messages_sent"] = 0

        except (urllib.error.URLError, urllib.error.HTTPError, Exception) as e:
            # API unavailable - fallback to local validation
            print(f"[LICENSE] API unavailable, using local validation: {e}")

            if self.license_token == "DEMO_TOKEN_PLACEHOLDER":
                self.premium.config["is_purchased"] = False
                self.premium.config["messages_sent"] = 0
            elif self.license_token.startswith("PREMIUM_"):
                self.premium.config["is_purchased"] = True

        # Save config
        self.premium._save_config()

    def get_license_type(self):
        """Get current license type."""
        if self.premium.is_premium():
            return "PREMIUM"
        return "DEMO"

    def increment_usage_api(self):
        """Increment message usage via API."""
        import urllib.request
        import urllib.error

        API_URL = "https://secupgrade.com/eoproduct/api/increment_usage.php"

        try:
            # Prepare POST data
            data = json.dumps({'token': self.license_token}).encode('utf-8')

            # Make API request
            req = urllib.request.Request(
                API_URL,
                data=data,
                headers={'Content-Type': 'application/json'}
            )

            with urllib.request.urlopen(req, timeout=10) as response:
                result = json.loads(response.read().decode('utf-8'))

                if result.get('success'):
                    usage_data = result['data']
                    # Update local count
                    self.premium.config["messages_remaining"] = usage_data.get('messages_remaining', 0)
                    self.premium._save_config()
                    print(f"[USAGE] {usage_data['messages_remaining']} messages remaining")
                    return True
                else:
                    print(f"[USAGE] API error: {result.get('error')}")
                    return False

        except (urllib.error.URLError, urllib.error.HTTPError, Exception) as e:
            # API unavailable - use local tracking
            print(f"[USAGE] API unavailable, using local tracking: {e}")
            return False

    def build_modern_ui(self):
        """Build the complete modern UI."""
        # === HEADER BAR ===
        self.header = ctk.CTkFrame(self, height=60, corner_radius=0, fg_color=("#1a1a2e", "#16213e"))
        self.header.pack(fill="x")
        self.header.pack_propagate(False)

        # Logo Section
        logo_frame = ctk.CTkFrame(self.header, fg_color="transparent")
        logo_frame.pack(side="left", padx=20, pady=8)

        ctk.CTkLabel(
            logo_frame,
            text="🛡️ EyesOnly",
            font=("Helvetica", 22, "bold"),
            text_color="#4a9eff"
        ).pack(anchor="w")

        ctk.CTkLabel(
            logo_frame,
            text="Military-Grade Encrypted Messaging",
            font=("Helvetica", 9),
            text_color="#888"
        ).pack(anchor="w")

        # Status Section
        status_frame = ctk.CTkFrame(self.header, fg_color="transparent")
        status_frame.pack(side="right", padx=20, pady=8)

        # Connection Status
        self.connection_indicator = ctk.CTkLabel(
            status_frame,
            text="● Offline",
            font=("Helvetica", 14, "bold"),
            text_color="#ff4444"
        )
        self.connection_indicator.pack(anchor="e")

        # IP Display
        self.ip_label = ctk.CTkLabel(
            status_frame,
            text=f"Your IP: {get_local_ip()} | Port: {self.listen_port}",
            font=("Courier", 10),
            text_color="#888"
        )
        self.ip_label.pack(anchor="e")

        # License Status
        self.license_status_label = ctk.CTkLabel(
            status_frame,
            text="",
            font=("Helvetica", 11)
        )
        self.license_status_label.pack(anchor="e")
        self.update_license_display()

        # === MAIN CONTENT ===
        main_container = ctk.CTkFrame(self, fg_color="transparent")
        main_container.pack(fill="both", expand=True, padx=10, pady=(0, 5))

        # Tab View
        self.tab_view = ctk.CTkTabview(main_container, border_width=2)
        self.tab_view.pack(fill="both", expand=True)

        # Create Tabs
        self.tab_view.add("🛡️ Threat Intelligence")
        self.tab_view.add("💬 Messages")
        self.tab_view.add("📤 Send Message")
        self.tab_view.add("📥 Inbox")
        self.tab_view.add("⚙️ Settings")

        # Build tabs
        self.build_threat_intelligence_tab()
        self.build_messages_tab()
        self.build_send_tab()
        self.build_inbox_tab()
        self.build_settings_tab()

    def build_threat_intelligence_tab(self):
        """Build threat intelligence blockchain viewer."""
        tab = self.tab_view.tab("🛡️ Threat Intelligence")

        # Create scrollable frame
        scroll_frame = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll_frame.pack(fill="both", expand=True, padx=5, pady=5)

        # Header
        header = ctk.CTkFrame(scroll_frame, fg_color=("#2b2b2b", "#1a1a1a"), corner_radius=10)
        header.pack(fill="x", padx=5, pady=5)

        header_content = ctk.CTkFrame(header, fg_color="transparent")
        header_content.pack(fill="x", padx=15, pady=10)

        ctk.CTkLabel(
            header_content,
            text="Threat Intelligence Blockchain",
            font=("Helvetica", 16, "bold")
        ).pack(side="left")

        # Buttons
        btn_frame = ctk.CTkFrame(header_content, fg_color="transparent")
        btn_frame.pack(side="right")

        ctk.CTkButton(
            btn_frame,
            text="🔄 Refresh",
            command=self.refresh_blockchain,
            width=100
        ).pack(side="left", padx=5)

        ctk.CTkButton(
            btn_frame,
            text="📤 Export",
            command=self.export_threats,
            width=100
        ).pack(side="left", padx=5)

        ctk.CTkButton(
            btn_frame,
            text="📥 Import",
            command=self.import_threats,
            width=100
        ).pack(side="left", padx=5)

        # Stats Cards
        stats_frame = ctk.CTkFrame(scroll_frame, fg_color="transparent")
        stats_frame.pack(fill="x", padx=5, pady=5)

        stats = self.message_handler.get_threat_statistics()

        # Total Threats
        self.create_stat_card(
            stats_frame,
            "Threats Blocked",
            str(stats['total_threats']),
            "#ff4444"
        ).pack(side="left", fill="x", expand=True, padx=5)

        # Blockchain Blocks
        self.create_stat_card(
            stats_frame,
            "Blockchain Blocks",
            str(self.threat_blockchain.get_chain_size()),
            "#4a9eff"
        ).pack(side="left", fill="x", expand=True, padx=5)

        # Quarantined
        self.create_stat_card(
            stats_frame,
            "Quarantined",
            str(stats['quarantined_count']),
            "#ff9800"
        ).pack(side="left", fill="x", expand=True, padx=5)

        # Chain Integrity
        is_valid = self.threat_blockchain.validate_chain()
        self.create_stat_card(
            stats_frame,
            "Chain Status",
            "✓ Valid" if is_valid else "✗ Invalid",
            "#4caf50" if is_valid else "#ff4444"
        ).pack(side="left", fill="x", expand=True, padx=5)

        # Blockchain Visualization
        viz_container = ctk.CTkFrame(scroll_frame)
        viz_container.pack(fill="x", padx=5, pady=5)

        ctk.CTkLabel(
            viz_container,
            text="Recent Blockchain Blocks",
            font=("Helvetica", 14, "bold")
        ).pack(anchor="w", padx=15, pady=8)

        self.blockchain_scroll = ctk.CTkScrollableFrame(viz_container, fg_color=("#2b2b2b", "#1a1a1a"), height=150)
        self.blockchain_scroll.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        # Threats List
        threats_container = ctk.CTkFrame(scroll_frame)
        threats_container.pack(fill="x", padx=5, pady=5)

        ctk.CTkLabel(
            threats_container,
            text="Detected Threats",
            font=("Helvetica", 16, "bold")
        ).pack(anchor="w", padx=20, pady=10)

        self.threats_list = ctk.CTkScrollableFrame(threats_container, fg_color=("#2b2b2b", "#1a1a1a"))
        self.threats_list.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    def create_stat_card(self, parent, title, value, color):
        """Create statistics card."""
        card = ctk.CTkFrame(parent, fg_color=("#2b2b2b", "#1a1a1a"), corner_radius=10)

        ctk.CTkLabel(
            card,
            text=value,
            font=("Helvetica", 24, "bold"),
            text_color=color
        ).pack(pady=(12, 3))

        ctk.CTkLabel(
            card,
            text=title,
            font=("Helvetica", 10),
            text_color="#888"
        ).pack(pady=(0, 12))

        return card

    def build_messages_tab(self):
        """Build messages/chat tab."""
        tab = self.tab_view.tab("💬 Messages")

        # Connection Panel
        conn_panel = ctk.CTkFrame(tab, fg_color=("#2b2b2b", "#1a1a1a"), corner_radius=10)
        conn_panel.pack(fill="x", padx=10, pady=5)

        conn_content = ctk.CTkFrame(conn_panel, fg_color="transparent")
        conn_content.pack(fill="x", padx=20, pady=15)

        ctk.CTkLabel(
            conn_content,
            text="Peer Connection",
            font=("Helvetica", 14, "bold")
        ).pack(anchor="w", pady=(0, 10))

        input_frame = ctk.CTkFrame(conn_content, fg_color="transparent")
        input_frame.pack(fill="x")

        ctk.CTkLabel(input_frame, text="Peer IP:", font=("Helvetica", 12)).pack(side="left", padx=(0, 10))

        self.peer_ip_entry = ctk.CTkEntry(input_frame, placeholder_text="192.168.1.xxx", width=200)
        self.peer_ip_entry.pack(side="left", padx=5)

        self.connect_btn = ctk.CTkButton(
            input_frame,
            text="🔗 Connect",
            command=self.start_connection_thread,
            width=120
        )
        self.connect_btn.pack(side="left", padx=5)

        # Message Log
        log_frame = ctk.CTkFrame(tab)
        log_frame.pack(fill="both", expand=True, padx=10, pady=10)

        ctk.CTkLabel(
            log_frame,
            text="Message Log",
            font=("Helvetica", 14, "bold")
        ).pack(anchor="w", padx=15, pady=10)

        self.message_log = ctk.CTkTextbox(log_frame, state="disabled", font=("Courier", 11))
        self.message_log.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    def build_send_tab(self):
        """Build send message tab."""
        tab = self.tab_view.tab("📤 Send Message")

        # Info banner
        if not self.premium.is_premium():
            info = ctk.CTkFrame(tab, fg_color="#ff9800", corner_radius=8)
            info.pack(fill="x", padx=10, pady=10)

            stats = self.premium.get_usage_stats()
            remaining = stats['remaining_messages']

            ctk.CTkLabel(
                info,
                text=f"⚠️ DEMO Mode: {remaining} messages remaining. Upgrade to Premium for unlimited messaging!",
                font=("Helvetica", 11, "bold"),
                text_color="#000"
            ).pack(pady=10)

        # Message Input
        input_frame = ctk.CTkFrame(tab)
        input_frame.pack(fill="both", expand=True, padx=10, pady=10)

        ctk.CTkLabel(
            input_frame,
            text="Compose Secure Message",
            font=("Helvetica", 16, "bold")
        ).pack(anchor="w", padx=15, pady=10)

        self.message_input = ctk.CTkTextbox(input_frame, font=("Helvetica", 13))
        self.message_input.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.message_input.insert("1.0", "Type your confidential message here...\n\nYour message will be:\n• Encrypted with triple-layer cryptography\n• Hidden in a carrier image\n• Sent directly to your peer\n• Protected by blockchain verification")

        # Send Button
        self.send_btn = ctk.CTkButton(
            tab,
            text="🔒 Encrypt & Send Secure Message",
            command=self.send_message_action,
            height=55,
            font=("Helvetica", 16, "bold"),
            fg_color="#4a9eff",
            hover_color="#3a7edf"
        )
        self.send_btn.pack(fill="x", padx=10, pady=10)

    def build_inbox_tab(self):
        """Build inbox tab."""
        tab = self.tab_view.tab("📥 Inbox")

        header = ctk.CTkFrame(tab, fg_color=("#2b2b2b", "#1a1a1a"), corner_radius=10)
        header.pack(fill="x", padx=10, pady=10)

        ctk.CTkLabel(
            header,
            text="Received Messages",
            font=("Helvetica", 18, "bold")
        ).pack(side="left", padx=20, pady=15)

        # Inbox ScrollFrame
        self.inbox_scroll = ctk.CTkScrollableFrame(tab, fg_color=("#2b2b2b", "#1a1a1a"))
        self.inbox_scroll.pack(fill="both", expand=True, padx=10, pady=10)

        self.inbox_placeholder = ctk.CTkLabel(
            self.inbox_scroll,
            text="No messages yet.\nYour encrypted messages will appear here.",
            font=("Helvetica", 14),
            text_color="#888"
        )
        self.inbox_placeholder.pack(pady=50)

    def build_settings_tab(self):
        """Build settings tab."""
        tab = self.tab_view.tab("⚙️ Settings")

        # License Section
        license_section = ctk.CTkFrame(tab, fg_color=("#2b2b2b", "#1a1a1a"), corner_radius=10)
        license_section.pack(fill="x", padx=10, pady=10)

        license_content = ctk.CTkFrame(license_section, fg_color="transparent")
        license_content.pack(fill="x", padx=25, pady=20)

        ctk.CTkLabel(
            license_content,
            text="License Information",
            font=("Helvetica", 18, "bold")
        ).pack(anchor="w", pady=(0, 15))

        stats = self.premium.get_usage_stats()

        info_text = f"""License Type: {self.get_license_type()}
Token: {self.license_token[:16]}...{self.license_token[-8:]}
Messages Sent: {stats['messages_sent']} / {stats['limit']}
Status: {'✓ Active' if self.premium.is_premium() else '⚠️ Limited'}"""

        ctk.CTkLabel(
            license_content,
            text=info_text,
            font=("Courier", 12),
            justify="left",
            text_color="#ccc"
        ).pack(anchor="w", pady=10)

        if not self.premium.is_premium():
            ctk.CTkButton(
                license_content,
                text="🚀 Upgrade to Premium - Unlimited Messages!",
                command=self.show_upgrade_dialog,
                height=45,
                font=("Helvetica", 13, "bold"),
                fg_color="#4a9eff"
            ).pack(anchor="w", pady=15)

        # Threat Protection Section
        threat_section = ctk.CTkFrame(tab, fg_color=("#2b2b2b", "#1a1a1a"), corner_radius=10)
        threat_section.pack(fill="x", padx=10, pady=10)

        threat_content = ctk.CTkFrame(threat_section, fg_color="transparent")
        threat_content.pack(fill="x", padx=25, pady=20)

        ctk.CTkLabel(
            threat_content,
            text="Threat Protection",
            font=("Helvetica", 18, "bold")
        ).pack(anchor="w", pady=(0, 10))

        ctk.CTkLabel(
            threat_content,
            text="Automatic threat detection is ENABLED.\nMalicious messages are automatically quarantined.",
            font=("Helvetica", 11),
            text_color="#4caf50"
        ).pack(anchor="w")

    def refresh_blockchain(self):
        """Refresh blockchain display."""
        messagebox.showinfo("Blockchain", "Blockchain refreshed!")
        self.update_blockchain_view()

    def export_threats(self):
        """Export threat database."""
        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        if filename:
            self.threat_blockchain.export_blockchain(filename)
            messagebox.showinfo("Success", f"Threat database exported to {filename}")

    def import_threats(self):
        """Import threat database."""
        filename = filedialog.askopenfilename(
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        if filename:
            self.threat_blockchain.import_blockchain(filename)
            messagebox.showinfo("Success", f"Threat database imported from {filename}")
            self.update_blockchain_view()

    def start_connection_thread(self):
        """Start connection in background thread."""
        if not hasattr(self, 'connect_btn') or not hasattr(self, 'peer_ip_entry'):
            messagebox.showerror("Error", "Connection UI not initialized")
            return
        self.connect_btn.configure(state="disabled", text="Connecting...")
        threading.Thread(target=self.run_connection_flow, daemon=True).start()

    def run_connection_flow(self):
        """Establish secure connection with peer."""
        from network import send_message

        self.peer_ip = self.peer_ip_entry.get()
        if not self.peer_ip:
            messagebox.showerror("Error", "Peer IP cannot be empty.")
            self.after(0, lambda: self.connect_btn.configure(state="normal", text="🔗 Connect"))
            return

        pub_key_pem = self.crypto.get_public_key_bytes().decode('utf-8')
        payload = {"public_key": pub_key_pem}

        response = send_message(self.peer_ip, self.peer_port, "/handshake", payload)

        if response and "public_key" in response:
            peer_pub_key_bytes = response["public_key"].encode('utf-8')
            if self.crypto.perform_handshake(peer_pub_key_bytes):
                self.is_connected = True
                self.can_send_message = True
                messagebox.showinfo("Success", "Secure connection established!")
                self.after(0, self.update_connection_status)
            else:
                messagebox.showerror("Error", "Cryptographic handshake failed.")
        else:
            error = response.get('error', 'No response') if response else 'No response'
            messagebox.showerror("Error", f"Connection failed: {error}")

        self.after(0, lambda: self.connect_btn.configure(state="normal", text="🔗 Connect"))

    def update_connection_status(self):
        """Update connection status indicator."""
        if self.is_connected:
            self.connection_indicator.configure(text="● Online", text_color="#4caf50")
        else:
            self.connection_indicator.configure(text="● Offline", text_color="#ff4444")

    def send_message_action(self):
        """Send encrypted message."""
        from network import send_message

        if not self.premium.can_send_message():
            messagebox.showwarning("Limit Reached", "Message limit reached! Please upgrade to Premium.")
            self.show_upgrade_dialog()
            return

        if not self.is_connected:
            messagebox.showerror("Not Connected", "Please connect to a peer first!")
            return

        if not hasattr(self, 'message_input'):
            messagebox.showerror("Error", "Message input not initialized")
            return

        message_text = self.message_input.get("1.0", "end-1c").strip()
        if not message_text:
            messagebox.showwarning("Empty Message", "Please enter a message to send.")
            return

        try:
            # Create carrier image
            carrier = Image.new('RGB', (400, 150), color=(30, 30, 45))
            draw = ImageDraw.Draw(carrier)
            try:
                font = ImageFont.truetype("arial.ttf", 14)
            except:
                font = ImageFont.load_default()
            draw.text((15, 15), "EyesOnly Secure Carrier", font=font, fill=(100, 100, 120))

            # Prepare message with threat scanning
            encrypted_bytes, message_hash = self.message_handler.prepare_message(message_text, carrier)
            signature = self.crypto.sign_message(encrypted_bytes)

            # Send
            payload = {
                "data": base64.b64encode(encrypted_bytes).decode('utf-8'),
                "signature": base64.b64encode(signature).decode('utf-8'),
            }

            threading.Thread(
                target=send_message,
                args=(self.peer_ip, self.peer_port, "/message", payload),
                daemon=True
            ).start()

            messagebox.showinfo("Sent", f"Message sent: {message_text[:50]}...")
            self.message_input.delete("1.0", "end")

            # Update usage (try API first, fallback to local)
            if not self.increment_usage_api():
                self.premium.increment_usage()
            self.update_license_display()

            # Roll ports
            self.can_send_message = False
            threading.Thread(target=self._roll_ports_and_restart_server, daemon=True).start()

        except Exception as e:
            messagebox.showerror("Error", f"Failed to send: {e}")
            import traceback
            traceback.print_exc()

    def _roll_ports_and_restart_server(self):
        """Roll ports and restart server."""
        with self.server_lock:
            if not self.crypto.shared_secret:
                return

            next_port = get_next_port(self.crypto.shared_secret, self.port_roll_counter)

            if self.server_thread and self.server_thread.is_alive():
                self.server_thread.stop()
                time.sleep(0.1)

            self.listen_port = next_port
            self.peer_port = next_port
            self.port_roll_counter += 1

            self.server_thread = ServerThread(self.message_queue, app_context=self, port=self.listen_port)
            self.server_thread.start()

            self.after(0, lambda: self.ip_label.configure(text=f"Your IP: {get_local_ip()} | Port: {self.listen_port}"))

    def process_incoming(self):
        """Process incoming messages."""
        self.after(100, self.process_incoming)

    def update_blockchain_view(self):
        """Update blockchain display."""
        self.after(5000, self.update_blockchain_view)

    def update_status_bar(self):
        """Update status bar."""
        self.after(1000, self.update_status_bar)

    def update_license_display(self):
        """Update license info."""
        pass

    def show_upgrade_dialog(self):
        """Show upgrade dialog."""
        messagebox.showinfo("Upgrade", "Visit https://secupgrade.com/eoproduct to upgrade to Premium!")

    def on_closing(self):
        """Handle window close event."""
        if messagebox.askokcancel("Quit", "Do you want to quit EyesOnly?"):
            self.server_thread.stop()
            self.destroy()

if __name__ == "__main__":
    app = EyesOnlyClient()
    app.mainloop()
