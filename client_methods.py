"""
Client Methods for EyesOnly
All messaging, connection, and UI update methods
"""

def add_client_methods_to_class():
    """
    These methods should be added to the EyesOnlyClient class.
    Copy and paste into main_complete.py after the build_settings_tab method.
    """
    pass

# === CONNECTION METHODS ===

def start_connection_thread(self):
    """Start connection in background thread."""
    self.connect_btn.configure(state="disabled", text="Connecting...")
    threading.Thread(target=self.run_connection_flow, daemon=True).start()

def run_connection_flow(self):
    """Establish secure connection with peer."""
    self.peer_ip = self.peer_ip_entry.get()
    if not self.peer_ip:
        self.log_message("[ERROR] Peer IP cannot be empty.", "red")
        self.after(0, lambda: self.connect_btn.configure(state="normal", text="🔗 Connect"))
        return

    self.log_message(f"[INFO] Initiating secure handshake with {self.peer_ip}:{self.peer_port}...", "blue")

    pub_key_pem = self.crypto.get_public_key_bytes().decode('utf-8')
    payload = {"public_key": pub_key_pem}

    response = send_message(self.peer_ip, self.peer_port, "/handshake", payload)

    if response and "public_key" in response:
        peer_pub_key_bytes = response["public_key"].encode('utf-8')
        if self.crypto.perform_handshake(peer_pub_key_bytes):
            self.is_connected = True
            self.can_send_message = True
            self.log_message("[SUCCESS] Secure connection established! ✓", "green")
            self.after(0, self.update_connection_status)
        else:
            self.log_message("[ERROR] Cryptographic handshake failed.", "red")
    else:
        error = response.get('error', 'No response') if response else 'No response'
        self.log_message(f"[ERROR] Connection failed: {error}", "red")

    self.after(0, lambda: self.connect_btn.configure(state="normal", text="🔗 Connect"))

def handle_handshake_request(self, sender_ip, payload):
    """Handle incoming handshake request."""
    self.peer_ip = sender_ip
    self.log_message(f"[INFO] Incoming connection from {sender_ip}...", "blue")

    peer_pub_key_bytes = payload["public_key"].encode('utf-8')
    if self.crypto.perform_handshake(peer_pub_key_bytes):
        self.is_connected = True
        self.can_send_message = False
        self.log_message("[SUCCESS] Peer connected! ✓", "green")
        self.after(0, self.update_connection_status)

        our_pub_key_pem = self.crypto.get_public_key_bytes().decode('utf-8')
        return {"public_key": our_pub_key_pem}
    else:
        self.log_message("[ERROR] Handshake failed.", "red")
        return {"error": "Handshake failed"}

# === MESSAGING METHODS ===

def send_message_action(self):
    """Send encrypted message with threat scanning."""
    # Check license
    if not self.premium.can_send_message():
        self.log_message("[LICENSE] Message limit reached! Please upgrade to Premium.", "orange")
        self.show_upgrade_dialog()
        return

    if not self.is_connected:
        messagebox.showerror("Not Connected", "Please connect to a peer first!")
        return

    message_text = self.message_input.get("1.0", "end-1c").strip()
    if not message_text or message_text.startswith("Type your"):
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

        self.log_message(f"[YOU] {message_text}", "#4a9eff")
        self.message_input.delete("1.0", "end")

        # Update usage (try API first, fallback to local)
        if not self.increment_usage_api():
            self.premium.increment_usage()
        self.update_license_display()

        # Roll ports
        self.can_send_message = False
        threading.Thread(target=self._roll_ports_and_restart_server, daemon=True).start()

    except Exception as e:
        self.log_message(f"[ERROR] Failed to send: {e}", "red")
        import traceback
        traceback.print_exc()

def process_incoming(self):
    """Process incoming messages from queue."""
    try:
        while not self.message_queue.empty():
            path, payload = self.message_queue.get_nowait()

            if path == "/message":
                encrypted_data = base64.b64decode(payload['data'])
                signature = base64.b64decode(payload['signature'])

                # Process with threat detection
                result = self.message_handler.process_received_message(encrypted_data, signature)

                if result['success']:
                    # Safe message
                    self.log_message(f"[PEER] {result['message']}", "#4caf50")
                    self.add_to_inbox(result['image'], result['message'])
                    self.can_send_message = True
                    threading.Thread(target=self._roll_ports_and_restart_server, daemon=True).start()

                elif result['threat_detected']:
                    # Threat detected!
                    self.log_message(
                        f"[🚨 THREAT BLOCKED] {result['error']} - Message quarantined!",
                        "#ff4444"
                    )
                    self.show_threat_alert(result)
                else:
                    self.log_message(f"[WARNING] {result.get('error', 'Unknown error')}", "orange")

    finally:
        self.after(100, self.process_incoming)

def _roll_ports_and_restart_server(self):
    """Roll ports and restart server."""
    with self.server_lock:
        if not self.crypto.shared_secret:
            return

        next_port = get_next_port(self.crypto.shared_secret, self.port_roll_counter)
        self.log_message(f"[PORT ROLL] {self.listen_port} → {next_port}", "blue")

        if self.server_thread and self.server_thread.is_alive():
            self.server_thread.stop()
            time.sleep(0.1)

        self.listen_port = next_port
        self.peer_port = next_port
        self.port_roll_counter += 1

        self.server_thread = ServerThread(self.message_queue, app_context=self, port=self.listen_port)
        self.server_thread.start()

        self.after(0, lambda: self.ip_label.configure(text=f"Your IP: {get_local_ip()} | Port: {self.listen_port}"))

# === UI UPDATE METHODS ===

def log_message(self, message, color=None):
    """Log message to message log."""
    self.message_log.configure(state="normal")
    timestamp = datetime.datetime.now().strftime("%H:%M:%S")
    full_message = f"[{timestamp}] {message}\n"

    if color:
        tag_name = f"color_{color.replace('#', '')}"
        self.message_log.tag_config(tag_name, foreground=color)
        self.message_log.insert("end", full_message, tag_name)
    else:
        self.message_log.insert("end", full_message)

    self.message_log.configure(state="disabled")
    self.message_log.see("end")

def add_to_inbox(self, pil_image, message_text):
    """Add received message to inbox."""
    if self.inbox_placeholder:
        self.inbox_placeholder.destroy()
        self.inbox_placeholder = None

    # Create message card
    card = ctk.CTkFrame(self.inbox_scroll, fg_color=("#2b2b2b", "#1a1a1a"), corner_radius=10)
    card.pack(fill="x", padx=10, pady=10)

    # Header
    header = ctk.CTkFrame(card, fg_color="transparent")
    header.pack(fill="x", padx=15, pady=10)

    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ctk.CTkLabel(
        header,
        text=f"📨 Received: {timestamp}",
        font=("Helvetica", 12, "bold"),
        text_color="#4a9eff"
    ).pack(side="left")

    # Image
    try:
        ctk_image = ctk.CTkImage(light_image=pil_image, dark_image=pil_image, size=(350, 130))
        img_label = ctk.CTkLabel(card, image=ctk_image, text="")
        img_label.pack(padx=15, pady=10)
    except:
        pass

    # Message
    msg_frame = ctk.CTkFrame(card, fg_color=("#1a1a1a", "#0a0a0a"), corner_radius=6)
    msg_frame.pack(fill="x", padx=15, pady=(0, 15))

    ctk.CTkLabel(
        msg_frame,
        text=message_text,
        font=("Helvetica", 11),
        wraplength=600,
        justify="left"
    ).pack(padx=15, pady=15)

def update_connection_status(self):
    """Update connection status indicator."""
    if self.is_connected:
        self.connection_indicator.configure(
            text="● Connected",
            text_color="#4caf50"
        )
    else:
        self.connection_indicator.configure(
            text="● Offline",
            text_color="#ff4444"
        )

def update_license_display(self):
    """Update license status display."""
    stats = self.premium.get_usage_stats()
    license_type = "👑 PREMIUM" if stats['is_premium'] else "🆓 DEMO"
    text = f"{license_type} | {stats['messages_sent']}/{stats['limit']} messages"
    color = "#4a9eff" if stats['is_premium'] else "#ffa500"

    self.license_status_label.configure(text=text, text_color=color)

def update_blockchain_view(self):
    """Update blockchain visualization."""
    # Clear
    for widget in self.blockchain_scroll.winfo_children():
        widget.destroy()

    # Show recent blocks
    chain_size = self.threat_blockchain.get_chain_size()
    start = max(0, chain_size - 6)

    for i in range(start, chain_size):
        block = self.threat_blockchain.get_block_by_index(i)
        if block:
            self.create_block_visual(block)

    # Update threats list
    self.update_threats_list()

    # Schedule next
    self.after(10000, self.update_blockchain_view)

def create_block_visual(self, block):
    """Create block visualization widget."""
    frame = ctk.CTkFrame(self.blockchain_scroll, fg_color=("#1a1a1a", "#0a0a0a"), corner_radius=8, border_width=2, border_color="#4a9eff")
    frame.pack(fill="x", padx=8, pady=6)

    header = ctk.CTkFrame(frame, fg_color="transparent")
    header.pack(fill="x", padx=12, pady=8)

    ctk.CTkLabel(header, text=f"Block #{block.index}", font=("Courier", 14, "bold"), text_color="#4a9eff").pack(side="left")

    timestamp = datetime.datetime.fromtimestamp(block.timestamp).strftime("%H:%M:%S")
    ctk.CTkLabel(header, text=timestamp, font=("Courier", 10), text_color="#888").pack(side="right")

    details = ctk.CTkFrame(frame, fg_color="transparent")
    details.pack(fill="x", padx=12, pady=(0, 8))

    ctk.CTkLabel(details, text=f"Hash: {block.hash[:40]}...", font=("Courier", 9), text_color="#888", anchor="w").pack(fill="x")
    ctk.CTkLabel(details, text=f"Prev: {block.previous_hash[:40]}...", font=("Courier", 9), text_color="#666", anchor="w").pack(fill="x")
    ctk.CTkLabel(details, text=f"Threats: {len(block.threat_hashes)} | Nonce: {block.nonce}", font=("Courier", 10, "bold"), text_color="#4caf50").pack(fill="x")

def update_threats_list(self):
    """Update threats list."""
    for widget in self.threats_list.winfo_children():
        widget.destroy()

    threats = self.threat_blockchain.get_all_threats()
    recent = threats[-15:] if threats else []
    recent.reverse()

    for threat in recent:
        self.create_threat_visual(threat)

    if not recent:
        ctk.CTkLabel(
            self.threats_list,
            text="✓ No threats detected. All messages are secure!",
            font=("Helvetica", 13),
            text_color="#4caf50"
        ).pack(pady=30)

def create_threat_visual(self, threat):
    """Create threat entry visual."""
    colors = {'critical': '#ff4444', 'high': '#ff9800', 'medium': '#ffa500', 'low': '#4a9eff'}
    severity = threat.get('severity', 'medium')
    color = colors.get(severity, '#888')

    frame = ctk.CTkFrame(self.threats_list, fg_color=("#2b2b2b", "#1a1a1a"), corner_radius=6)
    frame.pack(fill="x", padx=5, pady=4)

    indicator = ctk.CTkFrame(frame, width=5, fg_color=color)
    indicator.pack(side="left", fill="y")

    content = ctk.CTkFrame(frame, fg_color="transparent")
    content.pack(side="left", fill="both", expand=True, padx=12, pady=10)

    header_text = f"🚨 {threat.get('type', 'Unknown').upper()} - {severity.upper()}"
    ctk.CTkLabel(content, text=header_text, font=("Helvetica", 11, "bold"), text_color=color, anchor="w").pack(fill="x")

    hash_text = f"Hash: {threat.get('hash', '')[:52]}..."
    ctk.CTkLabel(content, text=hash_text, font=("Courier", 9), text_color="#888", anchor="w").pack(fill="x")

    timestamp = datetime.datetime.fromtimestamp(threat.get('timestamp', time.time())).strftime("%Y-%m-%d %H:%M:%S")
    ctk.CTkLabel(content, text=f"Detected: {timestamp}", font=("Helvetica", 9), text_color="#666", anchor="w").pack(fill="x")

# === UTILITY METHODS ===

def update_status_bar(self):
    """Periodic status updates."""
    self.update_license_display()
    self.after(5000, self.update_status_bar)

def refresh_blockchain(self):
    """Refresh blockchain display."""
    self.update_blockchain_view()

def export_threats(self):
    """Export threat database."""
    filepath = filedialog.asksaveasfilename(
        defaultextension=".json",
        filetypes=[("JSON files", "*.json")]
    )
    if filepath:
        self.threat_blockchain.export_threats(filepath)
        messagebox.showinfo("Exported", f"Threat database exported to:\n{filepath}")

def import_threats(self):
    """Import threat database."""
    filepath = filedialog.askopenfilename(filetypes=[("JSON files", "*.json")])
    if filepath:
        count = self.threat_blockchain.import_threats(filepath)
        messagebox.showinfo("Imported", f"Imported {count} new threats from database.")
        self.update_blockchain_view()

def show_threat_alert(self, result):
    """Show threat detection alert."""
    messagebox.showerror(
        "🚨 Threat Detected!",
        f"A malicious message was blocked!\n\n"
        f"Threat Type: {result['threat_info']['type']}\n"
        f"Severity: {result['threat_info']['severity']}\n\n"
        f"The message has been quarantined for your protection."
    )

def show_upgrade_dialog(self):
    """Show upgrade to premium dialog."""
    dialog = ctk.CTkToplevel(self)
    dialog.title("Upgrade to Premium")
    dialog.geometry("550x400")
    dialog.transient(self)
    dialog.grab_set()

    # Content
    content = ctk.CTkFrame(dialog, fg_color="transparent")
    content.pack(fill="both", expand=True, padx=30, pady=30)

    ctk.CTkLabel(
        content,
        text="🚀 Unlock Unlimited Messaging!",
        font=("Helvetica", 24, "bold")
    ).pack(pady=(0, 20))

    benefits = [
        "✓ Unlimited secure messages",
        "✓ Priority support",
        "✓ Advanced analytics",
        "✓ No restrictions",
        "✓ Lifetime updates"
    ]

    for benefit in benefits:
        ctk.CTkLabel(
            content,
            text=benefit,
            font=("Helvetica", 14),
            anchor="w"
        ).pack(fill="x", pady=5)

    ctk.CTkLabel(
        content,
        text="Only $9.99/month",
        font=("Helvetica", 20, "bold"),
        text_color="#4a9eff"
    ).pack(pady=20)

    ctk.CTkButton(
        content,
        text="Visit Purchase Page",
        command=lambda: os.system("start https://eyesonly.com/purchase"),
        height=45,
        font=("Helvetica", 14, "bold")
    ).pack(pady=10)

    ctk.CTkButton(
        content,
        text="Close",
        command=dialog.destroy,
        fg_color="gray"
    ).pack()

def on_closing(self):
    """Handle application close."""
    if self.server_thread:
        self.server_thread.stop()
    self.destroy()
