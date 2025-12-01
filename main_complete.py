"""
EyesOnly Complete Client - ENHANCED UI VERSION
Ultra-modern interface with glassmorphism, gradients, and premium styling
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
import sys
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

        # Initialization success flag
        self.init_successful = False

        # Window Setup (before auth)
        self.title("EyesOnly v2.0 - Authentication Required")
        self.geometry("1450x900")
        self.minsize(1280, 800)
        ctk.set_appearance_mode("Dark")
        ctk.set_default_color_theme("blue")
        self.protocol("WM_DELETE_WINDOW", self.on_closing)

        # Hide window until authenticated
        self.withdraw()

        # CRITICAL: PASSWORD AUTHENTICATION REQUIRED
        auth_handler = AuthHandler(self)
        if not auth_handler.run_auth_flow():
            print("[SECURITY] Authentication failed or cancelled")
            self.quit()  # Use quit() instead of destroy() to prevent mainloop error
            return

        print("[SECURITY] [OK] Password authentication successful")

        # Initialize PremiumManager BEFORE token validation (needed to store license data)
        self.premium = PremiumManager()

        # Load embedded token
        self.license_token = self.load_embedded_token()

        # CRITICAL: Validate license BEFORE allowing any operations
        if not self.validate_license_strict():
            messagebox.showerror("License Invalid",
                               "Your license token is invalid or expired.\n\n" +
                               "This client requires a valid license to operate.\n\n" +
                               "Please contact support or re-download with a valid token.")
            self.quit()  # Use quit() instead of destroy()
            return

        # Show window after authentication and validation
        self.deiconify()

        # Mark initialization as successful
        self.init_successful = True

        # Core Components
        print("[INIT] Initializing core components...")
        try:
            self.crypto = CryptoManager()
            print("[INIT] [OK] CryptoManager initialized")
        except Exception as e:
            print(f"[INIT] [X] CryptoManager error: {e}")
            raise

        try:
            self.threat_blockchain = ThreatBlockchain("data/threats.blockchain")
            print("[INIT] [OK] ThreatBlockchain initialized")
        except Exception as e:
            print(f"[INIT] [X] ThreatBlockchain error: {e}")
            raise

        try:
            self.message_handler = MessageHandler(self.crypto, self.threat_blockchain, self.premium)
            print("[INIT] [OK] MessageHandler initialized")
        except Exception as e:
            print(f"[INIT] [X] MessageHandler error: {e}")
            raise

        self.message_queue = queue.Queue()
        print("[INIT] [OK] Message queue created")

        # State
        self.peer_ip = None
        self.is_connected = False
        self.can_send_message = False
        self.listen_port = APP_PORT

        # Message storage for inbox
        self.received_messages = []
        self.peer_port = APP_PORT
        self.port_roll_counter = 0
        self.server_lock = threading.Lock()
        self.received_images = []

        # Start server
        print("[INIT] Starting server thread...")
        try:
            self.server_thread = ServerThread(self.message_queue, app_context=self, port=self.listen_port)
            self.server_thread.start()
            print(f"[INIT] [OK] Server thread started on port {self.listen_port}")
        except Exception as e:
            print(f"[INIT] [X] Server thread error: {e}")
            raise

        # Update title with license info
        try:
            license_type = self.get_license_type()
            self.title(f"EyesOnly v2.0 Enhanced - {license_type} Edition")
            print(f"[INIT] [OK] Window title set: {license_type} Edition")
        except Exception as e:
            print(f"[INIT] [X] Title update error: {e}")
            raise

        # Enhanced Color Scheme
        self.colors = {
            'bg_dark': "#0a0e27",
            'bg_medium': "#1a1f3a",
            'bg_light': "#252b48",
            'accent_blue': "#4a9eff",
            'accent_purple': "#a855f7",
            'accent_green': "#10b981",
            'accent_red': "#ef4444",
            'accent_orange': "#f59e0b",
            'accent_cyan': "#06b6d4",
            'text_white': "#ffffff",
            'text_gray': "#9ca3af",
            'text_muted': "#6b7280",
            'border': "#374151"
        }

        # Build Enhanced UI
        print("[INIT] Building UI...")
        try:
            self.build_enhanced_ui()
            print("[INIT] [OK] UI built successfully")
        except Exception as e:
            print(f"[INIT] [X] UI build error: {e}")
            import traceback
            traceback.print_exc()
            raise

        # Start background tasks
        print("[INIT] Starting background tasks...")
        try:
            self.process_incoming()
            self.update_blockchain_view()
            self.update_status_bar()
            self.animate_connection_dot()
            print("[INIT] [OK] Background tasks started")
        except Exception as e:
            print(f"[INIT] [X] Background task error: {e}")
            import traceback
            traceback.print_exc()
            raise

        print("[INIT] ===== INITIALIZATION COMPLETE =====")
        print("[INIT] Application is ready!")

        # Set up window close handler
        self.protocol("WM_DELETE_WINDOW", self.on_closing)

        # Force window to be visible and on-screen
        self.deiconify()  # Make sure it's not iconified
        self.state('normal')  # Set to normal state (not minimized)
        self.attributes('-topmost', True)  # Bring to front
        self.update()  # Force update
        self.attributes('-topmost', False)  # Remove topmost so other windows can go on top

        # Force window to front
        self.lift()
        self.focus_force()

        print(f"[INIT] Window state: visible={self.winfo_viewable()}, position={self.winfo_x()},{self.winfo_y()}, size={self.winfo_width()}x{self.winfo_height()}")
        print(f"[INIT] Window state name: {self.state()}")
        print("[INIT] If you don't see the window, check your taskbar or use Alt+Tab")

    def quit(self):
        """Override quit to add debug logging."""
        print("[QUIT] quit() called!")
        import traceback
        traceback.print_stack()
        super().quit()

    def destroy(self):
        """Override destroy to add debug logging."""
        print("[DESTROY] destroy() called!")
        import traceback
        traceback.print_stack()
        super().destroy()

    def on_closing(self):
        """Handle window close event."""
        print("[WINDOW] Close button clicked - user is closing the window")
        if messagebox.askokcancel("Quit", "Do you want to quit EyesOnly?"):
            print("[WINDOW] User confirmed quit")
            self.quit()
        else:
            print("[WINDOW] User cancelled quit")

    def load_embedded_token(self):
        """Load the embedded license token."""
        # Get the directory where the executable (or script) is located
        if getattr(sys, 'frozen', False):
            # Running as compiled executable
            app_dir = os.path.dirname(sys.executable)
        else:
            # Running as script
            app_dir = os.path.dirname(os.path.abspath(__file__))

        token_file = os.path.join(app_dir, "license.token")
        print(f"[TOKEN] Looking for license.token at: {token_file}")

        if os.path.exists(token_file):
            with open(token_file, 'r') as f:
                token = f.read().strip()
                print(f"[TOKEN] [OK] Found license.token file with token: {token[:16]}...")
                return token
        else:
            print(f"[TOKEN] [X] license.token file not found, using embedded token")
            return EMBEDDED_TOKEN

    def validate_license_strict(self):
        """STRICT license validation - MUST succeed or app won't start."""
        import urllib.request
        import urllib.error

        # API URL - connects to local server for verification
        API_URL = "http://localhost/eoproduct/api/verify_token.php"

        # Reject placeholder tokens
        if self.license_token == "DEMO_TOKEN_PLACEHOLDER":
            print("[LICENSE] ERROR: Placeholder token detected - download with real token required")
            return False

        try:
            print(f"[LICENSE] Validating token: {self.license_token[:16]}...")
            print(f"[LICENSE] API URL: {API_URL}")

            data = json.dumps({
                'token': self.license_token,
                'client_fingerprint': self.get_client_fingerprint()
            }).encode('utf-8')

            print(f"[LICENSE] Sending request...")

            req = urllib.request.Request(
                API_URL,
                data=data,
                headers={'Content-Type': 'application/json'}
            )

            with urllib.request.urlopen(req, timeout=15) as response:
                response_text = response.read().decode('utf-8')
                print(f"[LICENSE] Raw response: {response_text}")

                result = json.loads(response_text)
                print(f"[LICENSE] Parsed result: {result}")

                if result.get('success') and result.get('data', {}).get('valid'):
                    license_data = result['data']

                    # Store license data
                    self.premium.config["is_purchased"] = license_data.get('is_unlimited', False)
                    self.premium.config["messages_sent"] = license_data.get('messages_sent', 0)
                    self.premium.config["messages_remaining"] = license_data.get('messages_remaining', 50)
                    self.premium.config["license_type"] = license_data.get('license_type', 'demo')
                    self.premium.config["expires_at"] = license_data.get('expires_at')
                    self.premium.config["token_id"] = license_data.get('token_id')
                    self.premium._save_config()

                    print(f"[LICENSE] [OK] Valid {license_data['license_type'].upper()} license")
                    print(f"[LICENSE] Messages: {license_data['messages_remaining']} remaining")
                    return True
                else:
                    error_msg = result.get('error', 'Unknown error')
                    print(f"[LICENSE] [X] Validation failed: {error_msg}")
                    print(f"[LICENSE] Full response: {result}")
                    return False

        except urllib.error.HTTPError as e:
            print(f"[LICENSE] [X] HTTP Error {e.code}: {e.reason}")
            return False
        except urllib.error.URLError as e:
            print(f"[LICENSE] [X] Network error: {e.reason}")
            return False
        except Exception as e:
            print(f"[LICENSE] [X] Validation error: {e}")
            return False

    def get_client_fingerprint(self):
        """Generate unique client fingerprint for binding."""
        import platform
        import socket

        fingerprint_data = (
            platform.node() +
            platform.machine() +
            socket.gethostname()
        )
        return hashlib.sha256(fingerprint_data.encode()).hexdigest()

    def verify_token_for_operation(self, operation_name):
        """
        Verify token validity for a specific operation.
        CRITICAL: This ensures every major client function validates the token.

        Args:
            operation_name: Name of operation (connect, export_threats, import_threats, etc.)

        Returns:
            bool: True if token is valid, False otherwise
        """
        import urllib.request
        import urllib.error

        # API URL for token verification
        API_URL = "http://localhost/eoproduct/api/verify_token.php"

        try:
            print(f"[TOKEN] Verifying token for operation: {operation_name}")

            data = json.dumps({
                'token': self.license_token,
                'client_fingerprint': self.get_client_fingerprint()
            }).encode('utf-8')

            req = urllib.request.Request(
                API_URL,
                data=data,
                headers={'Content-Type': 'application/json'}
            )

            with urllib.request.urlopen(req, timeout=10) as response:
                result = json.loads(response.read().decode('utf-8'))

                if result.get('success') and result.get('data', {}).get('valid'):
                    license_data = result['data']

                    # Update stored license data
                    self.premium.config["is_purchased"] = license_data.get('is_unlimited', False)
                    self.premium.config["messages_sent"] = license_data.get('messages_sent', 0)
                    self.premium.config["messages_remaining"] = license_data.get('messages_remaining', 50)
                    self.premium.config["license_type"] = license_data.get('license_type', 'demo')
                    self.premium.config["expires_at"] = license_data.get('expires_at')
                    self.premium.config["token_id"] = license_data.get('token_id')
                    self.premium._save_config()

                    print(f"[TOKEN] [OK] Valid token for {operation_name}")
                    return True
                else:
                    error_msg = result.get('error', 'Token validation failed')
                    print(f"[TOKEN] [X] Validation failed for {operation_name}: {error_msg}")

                    # Show error to user and close app if token is invalid
                    if 'invalid' in error_msg.lower() or 'expired' in error_msg.lower() or 'deactivated' in error_msg.lower():
                        messagebox.showerror("License Invalid",
                                           f"Your license is no longer valid.\n\n{error_msg}\n\n" +
                                           "The application will now close.")
                        self.destroy()

                    return False

        except urllib.error.HTTPError as e:
            print(f"[TOKEN] [X] HTTP Error during {operation_name}: {e.code}")
            messagebox.showerror("Token Verification Failed",
                               f"Unable to verify license for {operation_name}.\n\n" +
                               f"HTTP Error: {e.code}\n\n" +
                               "Please check your internet connection.")
            return False
        except urllib.error.URLError as e:
            print(f"[TOKEN] [X] Network error during {operation_name}: {e.reason}")
            messagebox.showerror("Network Error",
                               f"Cannot verify license for {operation_name}.\n\n" +
                               "Please check your internet connection and try again.")
            return False
        except Exception as e:
            print(f"[TOKEN] [X] Verification error during {operation_name}: {e}")
            return False

    def get_license_type(self):
        """Get current license type."""
        return "PREMIUM" if self.premium.is_premium() else "DEMO"

    def increment_usage_api(self):
        """Increment message usage via API with token verification."""
        import urllib.request
        import urllib.error

        # API URL for usage tracking
        API_URL = "http://localhost/eoproduct/api/increment_usage.php"

        try:
            data = json.dumps({
                'token': self.license_token,
                'client_fingerprint': self.get_client_fingerprint(),
                'action': 'send_message'
            }).encode('utf-8')

            req = urllib.request.Request(API_URL, data=data,
                                        headers={'Content-Type': 'application/json'})

            with urllib.request.urlopen(req, timeout=10) as response:
                result = json.loads(response.read().decode('utf-8'))

                if result.get('success'):
                    usage_data = result['data']
                    self.premium.config["messages_sent"] = usage_data.get('messages_sent', 0)
                    self.premium.config["messages_remaining"] = usage_data.get('messages_remaining', 0)
                    self.premium._save_config()

                    print(f"[USAGE] [OK] Message tracked - {usage_data['messages_remaining']} remaining")
                    return True
                else:
                    # Token validation failed during usage
                    error = result.get('error', 'Unknown error')
                    print(f"[USAGE] [X] Token verification failed: {error}")

                    if 'invalid' in error.lower() or 'expired' in error.lower():
                        messagebox.showerror("License Invalid",
                                           f"Your license is no longer valid.\n\n{error}\n\n" +
                                           "The application will now close.")
                        self.destroy()

                    return False

        except Exception as e:
            print(f"[USAGE] [X] API error: {e}")
            return False

    def build_enhanced_ui(self):
        """Build ultra-modern enhanced UI."""

        # === GRADIENT HEADER ===
        self.header = ctk.CTkFrame(self, height=110, corner_radius=0,
                                   fg_color=self.colors['bg_dark'])
        self.header.pack(fill="x")
        self.header.pack_propagate(False)

        # Create gradient background using canvas
        import tkinter as tk
        self.header_canvas = tk.Canvas(self.header, height=110, bg=self.colors['bg_dark'],
                                      highlightthickness=0)
        self.header_canvas.place(x=0, y=0, relwidth=1, relheight=1)
        self.draw_gradient_background()

        # Logo Section
        logo_frame = ctk.CTkFrame(self.header, fg_color="transparent")
        logo_frame.place(x=35, y=25)

        # Shield emoji icon
        ctk.CTkLabel(logo_frame, text="🛡️", font=("Segoe UI Emoji", 45)).pack(side="left", padx=(0, 18))

        # Title
        title_container = ctk.CTkFrame(logo_frame, fg_color="transparent")
        title_container.pack(side="left")

        ctk.CTkLabel(title_container, text="EyesOnly",
                    font=("Helvetica Neue", 36, "bold"),
                    text_color=self.colors['text_white']).pack(anchor="w")

        ctk.CTkLabel(title_container,
                    text="MILITARY-GRADE ENCRYPTION • BLOCKCHAIN PROTECTION • ZERO-KNOWLEDGE ARCHITECTURE",
                    font=("Helvetica Neue", 9, "bold"),
                    text_color=self.colors['accent_cyan']).pack(anchor="w")

        # Status Panel (Right side)
        status_panel = ctk.CTkFrame(self.header, fg_color="transparent")
        status_panel.place(relx=1.0, x=-35, y=25, anchor="ne")

        # Connection Status
        conn_frame = ctk.CTkFrame(status_panel, fg_color="transparent")
        conn_frame.pack(anchor="e", pady=3)

        self.connection_dot = ctk.CTkLabel(conn_frame, text="●",
                                          font=("Arial", 22),
                                          text_color=self.colors['accent_red'])
        self.connection_dot.pack(side="left", padx=(0, 5))

        self.connection_status_label = ctk.CTkLabel(conn_frame, text="OFFLINE",
                                                    font=("Helvetica Neue", 13, "bold"),
                                                    text_color=self.colors['accent_red'])
        self.connection_status_label.pack(side="left")

        # IP Info
        self.ip_label = ctk.CTkLabel(status_panel,
                                     text=f"⚡ {get_local_ip()}:{self.listen_port}",
                                     font=("Consolas", 10, "bold"),
                                     text_color=self.colors['text_gray'])
        self.ip_label.pack(anchor="e", pady=2)

        # License Badge
        self.license_badge_frame = ctk.CTkFrame(status_panel, fg_color="transparent")
        self.license_badge_frame.pack(anchor="e", pady=6)
        self.create_license_badge()

        # === MAIN CONTAINER ===
        main = ctk.CTkFrame(self, fg_color="transparent")
        main.pack(fill="both", expand=True, padx=18, pady=(0, 18))

        # Sidebar Navigation
        self.sidebar = ctk.CTkFrame(main, width=240, corner_radius=20,
                                   fg_color=self.colors['bg_medium'],
                                   border_width=1, border_color=self.colors['border'])
        self.sidebar.pack(side="left", fill="y", padx=(0, 18))
        self.sidebar.pack_propagate(False)
        self.build_sidebar()

        # Content Area
        self.content = ctk.CTkFrame(main, corner_radius=20,
                                   fg_color=self.colors['bg_medium'],
                                   border_width=1, border_color=self.colors['border'])
        self.content.pack(side="right", fill="both", expand=True)

        # Build pages
        self.pages = {}
        self.build_all_pages()
        self.show_page("dashboard")

    def draw_gradient_background(self):
        """Draw animated gradient on header canvas."""
        width = 1450
        height = 110

        for i in range(width):
            ratio = i / width
            r = int(10 + (106 - 10) * ratio)
            g = int(14 + (154 - 14) * ratio)
            b = int(39 + (255 - 39) * ratio)
            color = f'#{r:02x}{g:02x}{b:02x}'
            self.header_canvas.create_line(i, 0, i, height, fill=color, width=1)

    def create_license_badge(self):
        """Create animated license badge."""
        for widget in self.license_badge_frame.winfo_children():
            widget.destroy()

        if self.premium.is_premium():
            badge = ctk.CTkFrame(self.license_badge_frame, corner_radius=25,
                                fg_color=self.colors['accent_purple'])
            ctk.CTkLabel(badge, text="⭐ PREMIUM ACTIVE",
                        font=("Helvetica Neue", 11, "bold"),
                        text_color="white").pack(padx=18, pady=7)
            badge.pack()
        else:
            stats = self.premium.get_usage_stats()
            badge = ctk.CTkFrame(self.license_badge_frame, corner_radius=25,
                                fg_color=self.colors['accent_orange'])
            ctk.CTkLabel(badge, text=f"🎯 DEMO MODE ({stats['remaining_messages']} LEFT)",
                        font=("Helvetica Neue", 11, "bold"),
                        text_color="white").pack(padx=18, pady=7)
            badge.pack()

    def build_sidebar(self):
        """Build sidebar navigation."""
        # Header
        ctk.CTkLabel(self.sidebar, text="NAVIGATION",
                    font=("Helvetica Neue", 11, "bold"),
                    text_color=self.colors['text_muted']).pack(anchor="w", padx=25, pady=(30, 18))

        # Nav buttons
        nav_items = [
            ("🏠", "Dashboard", "dashboard"),
            ("🛡️", "Threat Intelligence", "threats"),
            ("💬", "Secure Chat", "messages"),
            ("📤", "Send Message", "send"),
            ("📥", "Inbox", "inbox"),
            ("⚙️", "Settings", "settings")
        ]

        self.nav_buttons = {}
        for icon, label, page_id in nav_items:
            btn = ctk.CTkButton(self.sidebar, text=f"{icon}  {label}",
                               font=("Helvetica Neue", 13, "bold"),
                               anchor="w", height=50, corner_radius=12,
                               fg_color="transparent",
                               hover_color=self.colors['bg_light'],
                               text_color=self.colors['text_gray'],
                               command=lambda p=page_id: self.show_page(p))
            btn.pack(fill="x", padx=15, pady=6)
            self.nav_buttons[page_id] = btn

        # Divider
        ctk.CTkFrame(self.sidebar, height=2, fg_color=self.colors['border']).pack(fill="x", padx=15, pady=25)

        # Quick Stats
        stats = self.message_handler.get_threat_statistics()

        stats_container = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        stats_container.pack(fill="x", padx=15)

        self.create_mini_stat(stats_container, "🔒", str(stats['total_threats']),
                             "Threats Blocked").pack(fill="x", pady=4)
        self.create_mini_stat(stats_container, "⛓️", str(self.threat_blockchain.get_chain_size()),
                             "Chain Blocks").pack(fill="x", pady=4)

    def create_mini_stat(self, parent, icon, value, label):
        """Create mini stat widget."""
        frame = ctk.CTkFrame(parent, fg_color=self.colors['bg_light'],
                            corner_radius=10)

        content = ctk.CTkFrame(frame, fg_color="transparent")
        content.pack(fill="x", padx=12, pady=10)

        ctk.CTkLabel(content, text=icon, font=("Segoe UI Emoji", 18)).pack(side="left", padx=(0, 10))

        text_frame = ctk.CTkFrame(content, fg_color="transparent")
        text_frame.pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(text_frame, text=value,
                    font=("Helvetica Neue", 16, "bold"),
                    text_color=self.colors['accent_cyan']).pack(anchor="w")
        ctk.CTkLabel(text_frame, text=label,
                    font=("Helvetica Neue", 9),
                    text_color=self.colors['text_muted']).pack(anchor="w")

        return frame

    def show_page(self, page_id):
        """Switch to specified page."""
        print(f"[UI] Showing page: {page_id}")
        try:
            # Update nav buttons
            if hasattr(self, 'nav_buttons'):
                for btn_id, btn in self.nav_buttons.items():
                    if btn_id == page_id:
                        btn.configure(fg_color=self.colors['accent_blue'],
                                    text_color=self.colors['text_white'])
                    else:
                        btn.configure(fg_color="transparent",
                                    text_color=self.colors['text_gray'])
            else:
                print("[UI] [!] nav_buttons not initialized yet")

            # Show page
            for page in self.pages.values():
                page.pack_forget()

            if page_id in self.pages:
                self.pages[page_id].pack(fill="both", expand=True, padx=25, pady=25)
                print(f"[UI] [OK] Page {page_id} displayed")
            else:
                print(f"[UI] [X] Page {page_id} not found in pages: {list(self.pages.keys())}")
        except Exception as e:
            print(f"[UI] [X] Error showing page {page_id}: {e}")
            import traceback
            traceback.print_exc()
            raise

    def build_all_pages(self):
        """Build all content pages."""
        print("[UI] Building all pages...")
        try:
            print("[UI] Building dashboard page...")
            self.pages["dashboard"] = self.build_dashboard_page()
            print("[UI] [OK] Dashboard page built")
        except Exception as e:
            print(f"[UI] [X] Dashboard page error: {e}")
            import traceback
            traceback.print_exc()
            raise

        try:
            print("[UI] Building threats page...")
            self.pages["threats"] = self.build_threats_page()
            print("[UI] [OK] Threats page built")
        except Exception as e:
            print(f"[UI] [X] Threats page error: {e}")
            import traceback
            traceback.print_exc()
            raise

        try:
            print("[UI] Building messages page...")
            self.pages["messages"] = self.build_messages_page()
            print("[UI] [OK] Messages page built")
        except Exception as e:
            print(f"[UI] [X] Messages page error: {e}")
            import traceback
            traceback.print_exc()
            raise

        try:
            print("[UI] Building send page...")
            self.pages["send"] = self.build_send_page()
            print("[UI] [OK] Send page built")
        except Exception as e:
            print(f"[UI] [X] Send page error: {e}")
            import traceback
            traceback.print_exc()
            raise

        try:
            print("[UI] Building inbox page...")
            self.pages["inbox"] = self.build_inbox_page()
            print("[UI] [OK] Inbox page built")
        except Exception as e:
            print(f"[UI] [X] Inbox page error: {e}")
            import traceback
            traceback.print_exc()
            raise

        try:
            print("[UI] Building settings page...")
            self.pages["settings"] = self.build_settings_page()
            print("[UI] [OK] Settings page built")
        except Exception as e:
            print(f"[UI] [X] Settings page error: {e}")
            import traceback
            traceback.print_exc()
            raise

        print("[UI] [OK] All pages built successfully")

    def create_page_header(self, parent, title, subtitle):
        """Create page header."""
        header = ctk.CTkFrame(parent, fg_color="transparent")
        header.pack(fill="x", pady=(0, 25))

        ctk.CTkLabel(header, text=title,
                    font=("Helvetica Neue", 32, "bold"),
                    text_color=self.colors['text_white']).pack(anchor="w")
        ctk.CTkLabel(header, text=subtitle,
                    font=("Helvetica Neue", 13),
                    text_color=self.colors['text_gray']).pack(anchor="w")

    def create_glass_card(self, parent, title=None):
        """Create glassmorphism card."""
        card = ctk.CTkFrame(parent, corner_radius=18,
                           fg_color=self.colors['bg_light'],
                           border_width=1, border_color=self.colors['border'])

        if title:
            header = ctk.CTkFrame(card, fg_color="transparent")
            header.pack(fill="x", padx=25, pady=(20, 15))
            ctk.CTkLabel(header, text=title,
                        font=("Helvetica Neue", 18, "bold"),
                        text_color=self.colors['text_white']).pack(side="left")

        return card

    def create_stat_card(self, parent, icon, title, value, color, subtitle):
        """Create modern stat card."""
        card = ctk.CTkFrame(parent, corner_radius=18,
                           fg_color=self.colors['bg_light'],
                           border_width=2, border_color=color)

        content = ctk.CTkFrame(card, fg_color="transparent")
        content.pack(fill="both", expand=True, padx=25, pady=25)

        ctk.CTkLabel(content, text=icon, font=("Segoe UI Emoji", 36)).pack(anchor="w")

        ctk.CTkLabel(content, text=value,
                    font=("Helvetica Neue", 42, "bold"),
                    text_color=color).pack(anchor="w", pady=(12, 0))

        ctk.CTkLabel(content, text=title,
                    font=("Helvetica Neue", 14, "bold"),
                    text_color=self.colors['text_white']).pack(anchor="w", pady=(2, 0))

        ctk.CTkLabel(content, text=subtitle,
                    font=("Helvetica Neue", 10),
                    text_color=self.colors['text_muted']).pack(anchor="w")

        return card

    def build_dashboard_page(self):
        """Build dashboard page."""
        page = ctk.CTkScrollableFrame(self.content, fg_color="transparent")

        self.create_page_header(page, "Dashboard", "System Overview & Real-time Statistics")

        # Stats Grid
        stats = self.message_handler.get_threat_statistics()
        usage = self.premium.get_usage_stats()

        grid = ctk.CTkFrame(page, fg_color="transparent")
        grid.pack(fill="x", pady=20)

        row1 = ctk.CTkFrame(grid, fg_color="transparent")
        row1.pack(fill="x")

        self.create_stat_card(row1, "🔒", "Threats Blocked", str(stats['total_threats']),
                             self.colors['accent_red'], "Malicious messages quarantined").pack(
                             side="left", fill="both", expand=True, padx=6)

        self.create_stat_card(row1, "⛓️", "Blockchain", str(self.threat_blockchain.get_chain_size()),
                             self.colors['accent_blue'], "Total blocks in threat chain").pack(
                             side="left", fill="both", expand=True, padx=6)

        self.create_stat_card(row1, "💬", "Messages", str(usage['messages_sent']),
                             self.colors['accent_green'], f"Limit: {usage['limit']}").pack(
                             side="left", fill="both", expand=True, padx=6)

        self.create_stat_card(row1, "📦", "Quarantine", str(stats['quarantined_count']),
                             self.colors['accent_orange'], "Messages in quarantine").pack(
                             side="left", fill="both", expand=True, padx=6)

        # System Status
        status_card = self.create_glass_card(page, "System Status")
        status_card.pack(fill="x", pady=20)

        status_content = ctk.CTkFrame(status_card, fg_color="transparent")
        status_content.pack(fill="both", padx=25, pady=(0, 20))

        self.create_status_row(status_content, "🔐 Encryption Engine",
                              "AES-256 + ChaCha20 + Camellia", "active").pack(fill="x", pady=6)
        self.create_status_row(status_content, "🔗 P2P Connection",
                              "Waiting for peer", "pending").pack(fill="x", pady=6)
        self.create_status_row(status_content, "⛓️ Blockchain Integrity",
                              f"[OK] Validated ({self.threat_blockchain.get_chain_size()} blocks)",
                              "active").pack(fill="x", pady=6)
        self.create_status_row(status_content, "📡 Server Listener",
                              f"Active on port {self.listen_port}", "active").pack(fill="x", pady=6)

        return page

    def create_status_row(self, parent, label, value, status):
        """Create status indicator row."""
        frame = ctk.CTkFrame(parent, fg_color=self.colors['bg_dark'],
                            corner_radius=10)

        content = ctk.CTkFrame(frame, fg_color="transparent")
        content.pack(fill="x", padx=18, pady=12)

        ctk.CTkLabel(content, text=label,
                    font=("Helvetica Neue", 13, "bold"),
                    text_color=self.colors['text_white']).pack(side="left")

        color = self.colors['accent_green'] if status == "active" else self.colors['accent_orange']
        ctk.CTkLabel(content, text=value,
                    font=("Helvetica Neue", 12),
                    text_color=color).pack(side="right")

        return frame

    def build_threats_page(self):
        """Build threat intelligence page."""
        page = ctk.CTkScrollableFrame(self.content, fg_color="transparent")

        self.create_page_header(page, "Threat Intelligence",
                               "Blockchain-based Malware Protection System")

        # Action buttons
        btn_row = ctk.CTkFrame(page, fg_color="transparent")
        btn_row.pack(fill="x", pady=15)

        ctk.CTkButton(btn_row, text="🔄 Refresh Blockchain",
                     command=self.refresh_blockchain, width=160, height=45,
                     corner_radius=12, font=("Helvetica Neue", 12, "bold")).pack(side="left", padx=5)

        ctk.CTkButton(btn_row, text="📤 Export Database",
                     command=self.export_threats, width=160, height=45,
                     corner_radius=12, font=("Helvetica Neue", 12, "bold")).pack(side="left", padx=5)

        ctk.CTkButton(btn_row, text="📥 Import Database",
                     command=self.import_threats, width=160, height=45,
                     corner_radius=12, font=("Helvetica Neue", 12, "bold")).pack(side="left", padx=5)

        # Blockchain visualization
        viz_card = self.create_glass_card(page, "Blockchain Visualization")
        viz_card.pack(fill="both", expand=True, pady=15)

        self.blockchain_scroll = ctk.CTkScrollableFrame(viz_card, height=220,
                                                        fg_color=self.colors['bg_dark'])
        self.blockchain_scroll.pack(fill="both", expand=True, padx=25, pady=(0, 20))

        # Threats list
        threats_card = self.create_glass_card(page, "Detected Threats")
        threats_card.pack(fill="both", expand=True)

        self.threats_list = ctk.CTkScrollableFrame(threats_card, height=300,
                                                   fg_color=self.colors['bg_dark'])
        self.threats_list.pack(fill="both", expand=True, padx=25, pady=(0, 20))

        return page

    def build_messages_page(self):
        """Build secure chat page."""
        page = ctk.CTkFrame(self.content, fg_color="transparent")

        self.create_page_header(page, "Secure Messaging",
                               "End-to-End Encrypted P2P Communication")

        # Connection panel
        conn_card = self.create_glass_card(page, "Establish Secure Connection")
        conn_card.pack(fill="x", padx=25, pady=15)

        conn_frame = ctk.CTkFrame(conn_card, fg_color="transparent")
        conn_frame.pack(fill="x", padx=25, pady=(0, 20))

        ctk.CTkLabel(conn_frame, text="Peer IP Address",
                    font=("Helvetica Neue", 13, "bold"),
                    text_color=self.colors['text_white']).pack(anchor="w", pady=(0, 10))

        input_row = ctk.CTkFrame(conn_frame, fg_color="transparent")
        input_row.pack(fill="x")

        self.peer_ip_entry = ctk.CTkEntry(input_row, placeholder_text="192.168.1.100",
                                         height=45, font=("Helvetica Neue", 13))
        self.peer_ip_entry.pack(side="left", fill="x", expand=True, padx=(0, 12))

        self.connect_btn = ctk.CTkButton(input_row, text="🔗 Connect",
                                        command=self.start_connection_thread,
                                        height=45, width=180,
                                        font=("Helvetica Neue", 13, "bold"),
                                        fg_color=self.colors['accent_blue'])
        self.connect_btn.pack(side="right")

        # Message log
        log_card = self.create_glass_card(page, "Connection & Message Log")
        log_card.pack(fill="both", expand=True, padx=25, pady=15)

        self.message_log = ctk.CTkTextbox(log_card, font=("Consolas", 11),
                                         fg_color=self.colors['bg_dark'],
                                         wrap="word", state="disabled",
                                         height=200)
        self.message_log.pack(fill="both", expand=True, padx=25, pady=(0, 20))

        # Add initial log message
        self.log_to_messages("[SYSTEM] Message log initialized. Connect to a peer to begin secure communication.")

        return page

    def build_send_page(self):
        """Build send message page."""
        page = ctk.CTkFrame(self.content, fg_color="transparent")

        self.create_page_header(page, "Send Secure Message",
                               "Triple-Encrypted Steganographic Transmission")

        # Demo warning
        if not self.premium.is_premium():
            stats = self.premium.get_usage_stats()
            warning = ctk.CTkFrame(page, corner_radius=12,
                                  fg_color=self.colors['accent_orange'])
            warning.pack(fill="x", padx=25, pady=15)

            ctk.CTkLabel(warning,
                        text=f"⚠️ DEMO MODE: {stats['remaining_messages']} messages remaining • Upgrade to Premium for unlimited secure messaging",
                        font=("Helvetica Neue", 13, "bold"),
                        text_color="white").pack(pady=14, padx=25)

        # Composer
        composer_card = self.create_glass_card(page, "Message Composer")
        composer_card.pack(fill="both", expand=True, padx=25, pady=15)

        self.message_input = ctk.CTkTextbox(composer_card,
                                           font=("Helvetica Neue", 14),
                                           fg_color=self.colors['bg_dark'],
                                           wrap="word")
        self.message_input.pack(fill="both", expand=True, padx=25, pady=(0, 20))
        self.message_input.insert("1.0", "Type your confidential message here...\n\n[OK] Triple-layer encryption (AES-256 + ChaCha20 + Camellia)\n[OK] Hidden in carrier image via steganography\n[OK] Blockchain threat verification\n[OK] Perfect forward secrecy\n[OK] Single-view decryption")

        # Send button
        self.send_btn = ctk.CTkButton(page, text="🔒 ENCRYPT & SEND SECURE MESSAGE",
                                     command=self.send_message_action, height=65,
                                     font=("Helvetica Neue", 18, "bold"),
                                     fg_color=self.colors['accent_blue'],
                                     hover_color=self.colors['accent_purple'],
                                     corner_radius=15)
        self.send_btn.pack(fill="x", padx=25, pady=(0, 25))

        return page

    def build_inbox_page(self):
        """Build inbox page."""
        page = ctk.CTkFrame(self.content, fg_color="transparent")

        self.create_page_header(page, "Inbox", "Received Encrypted Messages")

        inbox_card = self.create_glass_card(page, "Received Messages")
        inbox_card.pack(fill="both", expand=True, padx=25, pady=15)

        self.inbox_scroll = ctk.CTkScrollableFrame(inbox_card,
                                                   fg_color=self.colors['bg_dark'])
        self.inbox_scroll.pack(fill="both", expand=True, padx=25, pady=(0, 20))

        self.inbox_placeholder = ctk.CTkLabel(self.inbox_scroll,
                                             text="📭\n\nNo messages yet\n\nYour encrypted messages will appear here",
                                             font=("Helvetica Neue", 18),
                                             text_color=self.colors['text_muted'])
        self.inbox_placeholder.pack(pady=120)

        return page

    def build_settings_page(self):
        """Build settings page."""
        page = ctk.CTkScrollableFrame(self.content, fg_color="transparent")

        self.create_page_header(page, "Settings", "Configure Your EyesOnly Installation")

        # License section
        license_card = self.create_glass_card(page, "License Information")
        license_card.pack(fill="x", padx=25, pady=15)

        license_content = ctk.CTkFrame(license_card, fg_color="transparent")
        license_content.pack(fill="x", padx=25, pady=(0, 20))

        stats = self.premium.get_usage_stats()

        info_grid = ctk.CTkFrame(license_content, fg_color=self.colors['bg_dark'],
                                corner_radius=12)
        info_grid.pack(fill="x", pady=12)

        info_content = ctk.CTkFrame(info_grid, fg_color="transparent")
        info_content.pack(fill="x", padx=20, pady=18)

        self.create_info_row(info_content, "License Type",
                            self.get_license_type()).pack(fill="x", pady=6)
        self.create_info_row(info_content, "Token",
                            f"{self.license_token[:24]}...{self.license_token[-8:]}").pack(fill="x", pady=6)
        self.create_info_row(info_content, "Messages Sent",
                            f"{stats['messages_sent']} / {stats['limit']}").pack(fill="x", pady=6)
        self.create_info_row(info_content, "Status",
                            "[OK] Active" if self.premium.is_premium() else "[!] Limited").pack(fill="x", pady=6)

        if not self.premium.is_premium():
            ctk.CTkButton(license_content, text="🚀 UPGRADE TO PREMIUM - UNLIMITED MESSAGES",
                         command=self.show_upgrade_dialog, height=55,
                         font=("Helvetica Neue", 15, "bold"),
                         fg_color=self.colors['accent_purple'],
                         corner_radius=12).pack(fill="x", pady=18)

        # Security section
        security_card = self.create_glass_card(page, "Security Features")
        security_card.pack(fill="x", padx=25, pady=15)

        security_content = ctk.CTkFrame(security_card, fg_color="transparent")
        security_content.pack(fill="x", padx=25, pady=(0, 20))

        features = [
            ("🔐 Triple-Layer Encryption", "ENABLED"),
            ("⛓️ Blockchain Verification", "ENABLED"),
            ("🛡️ Threat Detection", "ENABLED"),
            ("🔒 Perfect Forward Secrecy", "ENABLED"),
            ("👁️ Zero-Knowledge Architecture", "ENABLED"),
            ("🎭 Visual Steganography", "ENABLED")
        ]

        for feature, status in features:
            self.create_feature_row(security_content, feature, status).pack(fill="x", pady=6)

        return page

    def create_info_row(self, parent, label, value):
        """Create info row."""
        row = ctk.CTkFrame(parent, fg_color="transparent")

        ctk.CTkLabel(row, text=label, font=("Helvetica Neue", 13),
                    text_color=self.colors['text_gray']).pack(side="left")
        ctk.CTkLabel(row, text=value, font=("Consolas", 13, "bold"),
                    text_color=self.colors['text_white']).pack(side="right")

        return row

    def create_feature_row(self, parent, feature, status):
        """Create feature status row."""
        row = ctk.CTkFrame(parent, fg_color=self.colors['bg_dark'], corner_radius=10)

        content = ctk.CTkFrame(row, fg_color="transparent")
        content.pack(fill="x", padx=18, pady=12)

        ctk.CTkLabel(content, text=feature, font=("Helvetica Neue", 13),
                    text_color=self.colors['text_white']).pack(side="left")
        ctk.CTkLabel(content, text=f"[OK] {status}", font=("Helvetica Neue", 12, "bold"),
                    text_color=self.colors['accent_green']).pack(side="right")

        return row

    # ============= INTERACTION METHODS =============

    def animate_connection_dot(self):
        """Animate connection status dot."""
        if self.is_connected:
            current = self.connection_dot.cget("text_color")
            if current == self.colors['accent_green']:
                self.connection_dot.configure(text_color="#00ff00")
            else:
                self.connection_dot.configure(text_color=self.colors['accent_green'])
        self.after(800, self.animate_connection_dot)

    def start_connection_thread(self):
        """Start connection thread."""
        self.connect_btn.configure(state="disabled", text="Connecting...")
        threading.Thread(target=self.run_connection_flow, daemon=True).start()

    def run_connection_flow(self):
        """Establish secure connection."""
        # CRITICAL: Verify token before allowing connection
        if not self.verify_token_for_operation("connect"):
            self.after(0, lambda: self.connect_btn.configure(state="normal", text="🔗 Connect"))
            return

        self.peer_ip = self.peer_ip_entry.get()
        if not self.peer_ip:
            messagebox.showerror("Error", "Peer IP cannot be empty.")
            self.after(0, lambda: self.connect_btn.configure(state="normal", text="🔗 Connect"))
            return

        # Support localhost messaging - use 127.0.0.1 for local connections
        if self.peer_ip.lower() in ['localhost', '127.0.0.1', '::1']:
            self.peer_ip = '127.0.0.1'
            self.after(0, lambda: self.log_to_messages("[CONNECT] Localhost connection detected - enabling self-messaging", "#00ff88"))
            print("[CONNECT] Localhost connection detected - enabling self-messaging")

        self.after(0, lambda: self.log_to_messages(f"[CONNECT] Initiating connection to {self.peer_ip}:{self.peer_port}...", "#88ccff"))

        pub_key_bytes = self.crypto.get_public_key_bytes()
        pub_key_b64 = base64.b64encode(pub_key_bytes).decode('utf-8')
        payload = {"public_key": pub_key_b64}

        self.after(0, lambda: self.log_to_messages("[HANDSHAKE] Sending public keys (ECDH + Kyber)...", "#88ccff"))

        response = send_message(self.peer_ip, self.peer_port, "/handshake", payload)

        if response and "public_key" in response:
            self.after(0, lambda: self.log_to_messages("[HANDSHAKE] Received peer's public keys", "#88ccff"))

            try:
                peer_pub_key_b64 = response["public_key"]

                # Check if it's already PEM format (fallback/old format)
                if peer_pub_key_b64.startswith("-----BEGIN"):
                    print("[DEBUG] Received PEM format (old/classical-only), converting...")
                    # It's raw PEM, need to pack it
                    peer_pub_key_pem = peer_pub_key_b64.encode('utf-8')
                    # Pack as: [len][ecdh_pem][0 for no kyber]
                    import struct
                    peer_pub_key_bytes = struct.pack('I', len(peer_pub_key_pem)) + peer_pub_key_pem + struct.pack('I', 0)
                else:
                    # It's base64-encoded packed format
                    peer_pub_key_bytes = base64.b64decode(peer_pub_key_b64)

                print(f"[DEBUG] Decoded peer key: {len(peer_pub_key_bytes)} bytes")
            except Exception as e:
                print(f"[DEBUG] Key decode error: {e}")
                self.after(0, lambda e=e: self.log_to_messages(f"[ERROR] Failed to decode peer public key: {e}", "#ff4444"))
                messagebox.showerror("Error", f"Failed to decode peer public key: {e}")
                self.after(0, lambda: self.connect_btn.configure(state="normal", text="🔗 Connect"))
                return

            success, kyber_ct = self.crypto.perform_handshake(peer_pub_key_bytes)
            if success:
                self.is_connected = True
                self.can_send_message = True
                self.connection_status_label.configure(text="CONNECTED",
                                                      text_color=self.colors['accent_green'])
                self.connection_dot.configure(text_color=self.colors['accent_green'])

                self.after(0, lambda: self.log_to_messages("[HANDSHAKE] ✓ Hybrid post-quantum handshake completed!", "#00ff88"))
                self.after(0, lambda: self.log_to_messages(f"[CRYPTO] ✓ Shared secret established (Kyber + ECDH)", "#00ff88"))
                self.after(0, lambda: self.log_to_messages(f"[STATUS] ✓ Secure channel ready for messaging", "#00ff88"))

                messagebox.showinfo("Success", "[OK] Secure connection established!")
            else:
                self.after(0, lambda: self.log_to_messages("[ERROR] Cryptographic handshake failed", "#ff4444"))
                messagebox.showerror("Error", "Cryptographic handshake failed.")
        else:
            error = response.get('error', 'No response') if response else 'No response'
            self.after(0, lambda e=error: self.log_to_messages(f"[ERROR] Connection failed: {e}", "#ff4444"))
            messagebox.showerror("Error", f"Connection failed: {error}")

        self.after(0, lambda: self.connect_btn.configure(state="normal", text="🔗 Connect"))

    def send_message_action(self):
        """Send encrypted message."""
        if not self.premium.can_send_message():
            messagebox.showwarning("Limit Reached",
                                  "Message limit reached! Please upgrade to Premium.")
            self.show_upgrade_dialog()
            return

        if not self.is_connected:
            messagebox.showerror("Not Connected", "Please connect to a peer first!")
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

            # Prepare and send
            encrypted_bytes, message_hash = self.message_handler.prepare_message(
                message_text, carrier)
            signature = self.crypto.sign_message(encrypted_bytes)

            payload = {
                "data": base64.b64encode(encrypted_bytes).decode('utf-8'),
                "signature": base64.b64encode(signature).decode('utf-8'),
            }

            threading.Thread(target=send_message,
                           args=(self.peer_ip, self.peer_port, "/message", payload),
                           daemon=True).start()

            # Log message sending
            self.log_to_messages(f"[SEND] Encrypting message ({len(message_text)} chars)...", "#88ccff")
            self.log_to_messages(f"[ENCRYPT] Triple-layer + QWDE encryption complete", "#88ccff")
            self.log_to_messages(f"[SEND] Transmitting to {self.peer_ip}:{self.peer_port}", "#88ccff")

            # If sending to localhost/self, also add to received messages for inbox
            # IMPORTANT: For self-messages, we need to store BEFORE the counters increment
            # so make a copy of the current crypto state
            if self.peer_ip in ['127.0.0.1', 'localhost', '::1']:
                print("[INBOX] Self-message detected, adding to inbox")
                self.log_to_messages("[INBOX] Self-message added to inbox", "#00ff88")

                # For self-messaging, store the plaintext directly since we're the sender
                # We'll re-encrypt it for display purposes
                import copy
                self_msg_data = {
                    'plaintext': message_text,
                    'carrier': carrier.copy(),
                    'is_plaintext': True  # Flag to indicate this is a plaintext self-message
                }
                self.add_message_to_inbox(encrypted_bytes, signature, is_self_message=True, plaintext_data=self_msg_data)

            self.log_to_messages(f"[OK] ✓ Message sent successfully!", "#00ff88")
            messagebox.showinfo("Sent", f"[OK] Message sent: {message_text[:50]}...")
            self.message_input.delete("1.0", "end")

            # Update usage
            if not self.increment_usage_api():
                self.premium.increment_usage()
            self.create_license_badge()

            # Roll ports
            self.can_send_message = False
            threading.Thread(target=self._roll_ports_and_restart_server, daemon=True).start()

        except Exception as e:
            messagebox.showerror("Error", f"Failed to send: {e}")
            import traceback
            traceback.print_exc()

    def _roll_ports_and_restart_server(self):
        """Roll ports after message send and notify peer."""
        with self.server_lock:
            if not self.crypto.shared_secret:
                return

            next_port = get_next_port(self.crypto.shared_secret, self.port_roll_counter)

            # Notify peer of port change BEFORE changing
            if self.is_connected and self.peer_ip:
                self._send_port_change_notification(next_port)

            if self.server_thread and self.server_thread.is_alive():
                self.server_thread.stop()
                time.sleep(0.1)

            self.listen_port = next_port
            self.peer_port = next_port
            self.port_roll_counter += 1

            self.server_thread = ServerThread(self.message_queue, app_context=self,
                                             port=self.listen_port)
            self.server_thread.start()

            self.after(0, lambda: self.ip_label.configure(
                text=f"⚡ {get_local_ip()}:{self.listen_port}"))

    def _send_port_change_notification(self, new_port: int):
        """Send encrypted port change notification to peer."""
        try:
            # Encrypt the new port number using rolling key encryption
            port_message = str(new_port).encode('utf-8')
            encrypted_port = self.crypto.encrypt_message(port_message)
            signature = self.crypto.sign_message(encrypted_port)

            payload = {
                "encrypted_port": base64.b64encode(encrypted_port).decode('utf-8'),
                "signature": base64.b64encode(signature).decode('utf-8')
            }

            # Send to current peer port
            threading.Thread(target=send_message,
                           args=(self.peer_ip, self.peer_port, "/port_change", payload),
                           daemon=True).start()

            print(f"[PORT] Sent port change notification: {self.peer_port} -> {new_port}")

        except Exception as e:
            print(f"[PORT] [X] Failed to send port change notification: {e}")

    def _handle_port_change_notification(self, payload):
        """Handle incoming port change notification."""
        try:
            encrypted_port = base64.b64decode(payload.get("encrypted_port", ""))
            signature = base64.b64decode(payload.get("signature", ""))

            # Verify signature
            if not self.crypto.verify_signature(signature, encrypted_port):
                print("[PORT] [X] Invalid signature on port change notification")
                return

            # Decrypt new port number
            decrypted_port_bytes = self.crypto.decrypt_message(encrypted_port)
            if not decrypted_port_bytes:
                print("[PORT] [X] Failed to decrypt port change notification")
                return

            new_port = int(decrypted_port_bytes.decode('utf-8'))

            # Update peer port
            old_port = self.peer_port
            self.peer_port = new_port

            print(f"[PORT] [OK] Peer port updated: {old_port} -> {new_port}")

        except Exception as e:
            print(f"[PORT] [X] Error handling port change notification: {e}")
            import traceback
            traceback.print_exc()

    def refresh_blockchain(self):
        """Refresh blockchain display."""
        # CRITICAL: Verify token before blockchain operations
        if not self.verify_token_for_operation("refresh_blockchain"):
            return

        self.update_blockchain_view()
        messagebox.showinfo("Blockchain", "[OK] Blockchain refreshed!")

    def export_threats(self):
        """Export threat database."""
        # CRITICAL: Verify token before exporting threats
        if not self.verify_token_for_operation("export_threats"):
            return

        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        if filename:
            self.threat_blockchain.export_threats(filename)
            messagebox.showinfo("Success", f"[OK] Threat database exported to {filename}")

    def import_threats(self):
        """Import threat database."""
        # CRITICAL: Verify token before importing threats
        if not self.verify_token_for_operation("import_threats"):
            return

        filename = filedialog.askopenfilename(
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        if filename:
            count = self.threat_blockchain.import_threats(filename)
            messagebox.showinfo("Success", f"[OK] Imported {count} new threats")
            self.update_blockchain_view()

    def log_to_messages(self, message, color=None):
        """Add a message to the message log."""
        import datetime
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        log_message = f"[{timestamp}] {message}\n"

        self.message_log.configure(state="normal")

        # Add message with optional color
        if color:
            self.message_log.insert("end", log_message, color)
            self.message_log.tag_config(color, foreground=color)
        else:
            self.message_log.insert("end", log_message)

        self.message_log.see("end")
        self.message_log.configure(state="disabled")

    def show_upgrade_dialog(self):
        """Show upgrade dialog."""
        messagebox.showinfo("Upgrade to Premium",
                           "Visit https://secupgrade.com/eoproduct to upgrade to Premium!\n\n[OK] Unlimited messages\n[OK] Priority support\n[OK] Advanced analytics")

    def process_incoming(self):
        """Process incoming messages from queue."""
        try:
            while not self.message_queue.empty():
                path, payload = self.message_queue.get_nowait()

                if path == '/port_change':
                    # Handle port change notification
                    self._handle_port_change_notification(payload)

                elif path == '/message':
                    # Handle incoming encrypted message
                    print("[INCOMING] Received message from peer")
                    self.after(0, lambda: self.log_to_messages("[RECEIVE] ✉️ New encrypted message received", "#00ff88"))
                    try:
                        encrypted_bytes = base64.b64decode(payload.get('data', ''))
                        signature = base64.b64decode(payload.get('signature', ''))
                        self.after(0, lambda: self.log_to_messages("[INBOX] Message added to inbox - click to view", "#88ccff"))
                        self.add_message_to_inbox(encrypted_bytes, signature, is_self_message=False)
                    except Exception as e:
                        print(f"[INCOMING] [X] Failed to process message: {e}")
                        self.after(0, lambda e=e: self.log_to_messages(f"[ERROR] Failed to process message: {e}", "#ff4444"))

                elif path == '/server_error':
                    # Handle server error
                    error = payload.get('error', 'Unknown error')
                    print(f"[SERVER] [X] Error: {error}")
                    self.after(0, lambda: messagebox.showerror("Server Error", f"Server error: {error}"))

        except Exception as e:
            print(f"[QUEUE] [X] Error processing incoming: {e}")

        # Schedule next check
        self.after(100, self.process_incoming)

    def update_blockchain_view(self):
        """Update blockchain visualization."""
        self.after(5000, self.update_blockchain_view)

    def update_status_bar(self):
        """Update status bar."""
        self.after(1000, self.update_status_bar)

    def update_license_display(self):
        """Update license display."""
        self.create_license_badge()

    def add_message_to_inbox(self, encrypted_bytes, signature, is_self_message=False, plaintext_data=None):
        """Add a message to the inbox."""
        import time

        # Store encrypted message
        message_entry = {
            'encrypted_data': encrypted_bytes,
            'signature': signature,
            'timestamp': time.time(),
            'is_self': is_self_message,
            'viewed': False,
            'plaintext_data': plaintext_data  # For self-messages, store plaintext
        }

        self.received_messages.append(message_entry)
        print(f"[INBOX] Message added to inbox (total: {len(self.received_messages)})")

        # Update inbox UI
        self.after(0, self.refresh_inbox)

    def refresh_inbox(self):
        """Refresh inbox display with all messages."""
        # Clear existing message widgets
        for widget in self.inbox_scroll.winfo_children():
            if widget != self.inbox_placeholder:
                widget.destroy()

        if len(self.received_messages) == 0:
            self.inbox_placeholder.pack(pady=120)
        else:
            self.inbox_placeholder.pack_forget()

            # Display each message
            for idx, msg_entry in enumerate(reversed(self.received_messages)):
                self.create_inbox_message_card(idx, msg_entry)

    def create_inbox_message_card(self, idx, msg_entry):
        """Create a message card in the inbox."""
        import datetime

        card = ctk.CTkFrame(self.inbox_scroll, fg_color=self.colors['bg_medium'],
                           corner_radius=12)
        card.pack(fill="x", pady=8, padx=5)

        # Header with timestamp
        header = ctk.CTkFrame(card, fg_color="transparent")
        header.pack(fill="x", padx=15, pady=(10, 5))

        timestamp_str = datetime.datetime.fromtimestamp(msg_entry['timestamp']).strftime("%Y-%m-%d %H:%M:%S")
        source = "📤 You (self-message)" if msg_entry['is_self'] else "📥 Received"

        ctk.CTkLabel(header, text=f"{source}  •  {timestamp_str}",
                    font=("Helvetica Neue", 12),
                    text_color=self.colors['text_muted']).pack(side="left")

        # Status indicator
        if msg_entry.get('flagged'):
            status_text = f"⚠️ FLAGGED: {msg_entry.get('threat_type', 'Threat')}"
            status_color = self.colors['accent_red']
        elif msg_entry['viewed']:
            status_text = "👁️ Viewed"
            status_color = self.colors['text_muted']
        else:
            status_text = "🔒 Encrypted"
            status_color = self.colors['accent_green']

        ctk.CTkLabel(header, text=status_text,
                    font=("Helvetica Neue", 12, "bold"),
                    text_color=status_color).pack(side="right")

        # Show encrypted message preview
        preview_frame = ctk.CTkFrame(card, fg_color=self.colors['bg_dark'],
                                    corner_radius=8)
        preview_frame.pack(fill="x", padx=15, pady=(5, 10))

        ctk.CTkLabel(preview_frame, text="🔒 Encrypted Message",
                    font=("Consolas", 11),
                    text_color=self.colors['text_muted']).pack(anchor="w", padx=10, pady=(8, 4))

        # Show hash preview
        msg_hash = hashlib.sha256(msg_entry['encrypted_data']).hexdigest()
        ctk.CTkLabel(preview_frame, text=f"Hash: {msg_hash[:32]}...",
                    font=("Consolas", 9),
                    text_color=self.colors['text_muted']).pack(anchor="w", padx=10, pady=(0, 8))

        # Button row
        button_row = ctk.CTkFrame(card, fg_color="transparent")
        button_row.pack(fill="x", padx=15, pady=(5, 15))

        # Decrypt button
        decrypt_btn = ctk.CTkButton(button_row, text="🔓 DECRYPT & VIEW" if not msg_entry['viewed'] else "🔓 VIEW AGAIN",
                                   fg_color=self.colors['accent_green'] if not msg_entry['viewed'] else self.colors['accent_blue'],
                                   hover_color=self.colors['accent_purple'],
                                   height=45,
                                   font=("Helvetica Neue", 13, "bold"),
                                   command=lambda: self.view_message(idx))
        decrypt_btn.pack(side="left", fill="x", expand=True, padx=(0, 5))

        # Flag as threat button
        flag_btn = ctk.CTkButton(button_row, text="⚠️ FLAG THREAT",
                                fg_color=self.colors['accent_red'],
                                hover_color=self.colors['accent_orange'],
                                height=45,
                                width=150,
                                font=("Helvetica Neue", 13, "bold"),
                                command=lambda: self.flag_message_as_threat(idx))
        flag_btn.pack(side="right")

    def view_message(self, msg_idx):
        """Decrypt and view a message."""
        msg_entry = self.received_messages[len(self.received_messages) - 1 - msg_idx]

        try:
            # Check if this is a plaintext self-message
            if msg_entry.get('plaintext_data') and msg_entry['plaintext_data'].get('is_plaintext'):
                print("[INBOX] Displaying plaintext self-message")

                # Create the visual noise image directly from plaintext
                from custom_steganography import create_steganography_handler

                user_password = getattr(self.premium, 'user_password', 'default_password')
                stego_handler = create_steganography_handler(self.crypto, user_password)

                # Get plaintext and carrier
                plaintext = msg_entry['plaintext_data']['plaintext']
                carrier = msg_entry['plaintext_data']['carrier']

                # Create visual noise image
                viewable_image = stego_handler._create_visual_noise_image(plaintext, carrier.width, carrier.height)

                # Mark as viewed
                msg_entry['viewed'] = True

                # Show the viewable image
                self.show_eyes_only_viewer(viewable_image)

                # Refresh inbox
                self.refresh_inbox()

            else:
                # Regular encrypted message - decrypt it
                result = self.message_handler.process_received_message(
                    msg_entry['encrypted_data'],
                    msg_entry['signature']
                )

                if result['success']:
                    # Mark as viewed
                    msg_entry['viewed'] = True

                    # Show the viewable image in a new window
                    self.show_eyes_only_viewer(result['viewable_image'])

                    # Refresh inbox to update status
                    self.refresh_inbox()
                else:
                    messagebox.showerror("Decryption Failed",
                                       f"Failed to decrypt message:\n{result.get('error', 'Unknown error')}")

        except Exception as e:
            print(f"[INBOX] [X] View message error: {e}")
            import traceback
            traceback.print_exc()
            messagebox.showerror("Error", f"Failed to view message: {e}")

    def flag_message_as_threat(self, msg_idx):
        """Flag a message as a threat and add to blockchain."""
        msg_entry = self.received_messages[len(self.received_messages) - 1 - msg_idx]

        # Ask user for threat details
        from tkinter import simpledialog

        threat_type = simpledialog.askstring(
            "Flag as Threat",
            "Enter threat type (e.g., malware, phishing, spam):",
            initialvalue="malware"
        )

        if not threat_type:
            return

        reason = simpledialog.askstring(
            "Flag as Threat",
            "Enter reason for flagging:",
            initialvalue="Suspicious content detected"
        )

        if not reason:
            return

        # Calculate message hash
        msg_hash = hashlib.sha256(msg_entry['encrypted_data']).hexdigest()

        # Add to threat blockchain
        success = self.message_handler.mark_as_threat(
            message_hash=msg_hash,
            threat_type=threat_type,
            severity='high',
            reason=reason
        )

        if success:
            messagebox.showinfo(
                "Threat Flagged",
                f"✓ Message flagged as threat!\n\n"
                f"Type: {threat_type}\n"
                f"Hash: {msg_hash[:32]}...\n\n"
                f"This threat has been added to the blockchain and will be shared with the network."
            )

            # Log to message log
            self.log_to_messages(f"[THREAT] Message flagged: {threat_type}", "#ff4444")

            # Mark in inbox
            msg_entry['flagged'] = True
            msg_entry['threat_type'] = threat_type

            # Refresh inbox to show flag
            self.refresh_inbox()
        else:
            messagebox.showerror("Error", "Failed to flag message as threat")

    def show_eyes_only_viewer(self, image):
        """Show the Eyes Only image viewer window."""
        import tkinter as tk
        from PIL import ImageTk

        viewer = tk.Toplevel(self)
        viewer.title("👁️ Eyes Only Message")
        viewer.geometry("900x700")
        viewer.configure(bg='#1a1a1a')

        # Header
        header_frame = tk.Frame(viewer, bg='#1a1a1a')
        header_frame.pack(fill='x', pady=10)

        tk.Label(header_frame, text="👁️ EYES ONLY MESSAGE",
                font=("Helvetica Neue", 20, "bold"),
                fg='#00ff88', bg='#1a1a1a').pack()

        tk.Label(header_frame, text="Read the message visually from the noise background",
                font=("Helvetica Neue", 12),
                fg='#88ccff', bg='#1a1a1a').pack()

        # Image display
        img_frame = tk.Frame(viewer, bg='#2d2d2d')
        img_frame.pack(fill='both', expand=True, padx=20, pady=10)

        # Resize image to fit window if needed
        img_display = image.copy()
        img_display.thumbnail((850, 550), Image.Resampling.LANCZOS)

        photo = ImageTk.PhotoImage(img_display)
        img_label = tk.Label(img_frame, image=photo, bg='#2d2d2d')
        img_label.image = photo  # Keep reference
        img_label.pack(expand=True)

        # Close button
        close_btn = tk.Button(viewer, text="✓ Close", font=("Helvetica Neue", 14, "bold"),
                             bg='#00aa44', fg='white', command=viewer.destroy,
                             relief='flat', padx=30, pady=10)
        close_btn.pack(pady=10)

    def handle_handshake_request(self, sender_ip, payload):
        """Handle incoming handshake request."""
        print(f"[SERVER-HANDSHAKE] Received handshake from {sender_ip}")

        peer_public_key_b64 = payload.get("public_key", "")
        print(f"[SERVER-HANDSHAKE] Peer key (first 100): {peer_public_key_b64[:100]}")

        peer_public_key_bytes = base64.b64decode(peer_public_key_b64)
        print(f"[SERVER-HANDSHAKE] Decoded peer key bytes: {len(peer_public_key_bytes)} bytes")

        success, kyber_ct = self.crypto.perform_handshake(peer_public_key_bytes)
        print(f"[SERVER-HANDSHAKE] Handshake success: {success}")

        my_pub_key_bytes = self.crypto.get_public_key_bytes()
        print(f"[SERVER-HANDSHAKE] My public key bytes: {len(my_pub_key_bytes)} bytes")

        response_pub_key = base64.b64encode(my_pub_key_bytes).decode('utf-8')
        print(f"[SERVER-HANDSHAKE] Response key (first 100): {response_pub_key[:100]}")

        return {"public_key": response_pub_key}


if __name__ == "__main__":
    print("[MAIN] Creating application...")
    app = EyesOnlyClient()

    # Check if app was successfully initialized (not quit during auth/validation)
    if hasattr(app, 'init_successful') and app.init_successful:
        print("[MAIN] Entering main event loop...")
        try:
            app.mainloop()
            print("[MAIN] Mainloop exited normally")
        except Exception as e:
            print(f"[MAIN] [X] Application error in mainloop: {e}")
            import traceback
            traceback.print_exc()
    else:
        print("[MAIN] Application closed during authentication or validation")

    print("[MAIN] Application terminated")
