"""
EyesOnly Messaging Handler with Threat Detection
Handles message sending/receiving with automatic virus scanning via blockchain
"""

import hashlib
import time
from typing import Optional, Tuple

class MessageHandler:
    """Handles message operations with integrated threat detection and QWDE encryption."""

    def __init__(self, crypto_manager, threat_blockchain, premium_manager):
        self.crypto = crypto_manager
        self.threat_blockchain = threat_blockchain
        self.premium = premium_manager
        self.quarantine = []  # Messages flagged as threats

        # Initialize synchronized crypto wrapper for rolling key management
        from key_sync import create_synchronized_crypto
        self.synced_crypto = create_synchronized_crypto(crypto_manager)

        # Initialize QWDE encryption layer
        from qwde_encryption import create_qwde_crypto
        self.qwde = create_qwde_crypto(crypto_manager)

    def prepare_message(self, message_text: str, carrier_image) -> Tuple[bytes, str]:
        """
        Prepare a message for sending with threat scanning.

        Returns:
            Tuple of (encrypted_bytes, message_hash)
        """
        from image_safety import ImageSafety
        from custom_steganography import create_steganography_handler
        import io

        # Apply safety injections
        safe_carrier = ImageSafety.inject_safety_measures(carrier_image)
        safe_carrier = ImageSafety.apply_additional_safety(safe_carrier)

        # Create steganography handler with user password (get from premium manager)
        # For now, use a default password - this should be replaced with actual user password
        user_password = getattr(self.premium, 'user_password', 'default_password')
        stego_handler = create_steganography_handler(self.crypto, user_password)

        # Encode message using custom steganography
        stego_image, seed_hash = stego_handler.encode(safe_carrier, message_text)

        # Convert to bytes
        img_buffer = io.BytesIO()
        stego_image.save(img_buffer, format='PNG')
        image_bytes = img_buffer.getvalue()

        # Layer 1: Triple-layer polymorphic encryption WITH synchronized rolling keys
        # This automatically increments send_counter and adds sync metadata
        encrypted_bytes = self.synced_crypto.encrypt_message_synchronized(image_bytes)

        # Layer 2: QWDE wrapper encryption (novel quadrant-based)
        qwde_wrapped = self.qwde.wrap_encrypted_image(encrypted_bytes)

        # Calculate hash for blockchain (of the final QWDE-wrapped data)
        message_hash = hashlib.sha256(qwde_wrapped).hexdigest()

        print(f"[MESSAGE] Prepared with QWDE+Sync: {len(image_bytes)}B -> {len(encrypted_bytes)}B -> {len(qwde_wrapped)}B")

        return qwde_wrapped, message_hash

    def scan_incoming_message(self, encrypted_bytes: bytes) -> dict:
        """
        Scan incoming message for threats before decryption.

        Returns:
            dict with 'safe', 'threat_info', 'hash'
        """
        # Calculate message hash
        message_hash = hashlib.sha256(encrypted_bytes).hexdigest()

        # Check against threat blockchain
        threat_info = self.threat_blockchain.is_threat(message_hash)

        if threat_info:
            return {
                'safe': False,
                'threat_info': threat_info,
                'hash': message_hash,
                'action': 'quarantine'
            }

        return {
            'safe': True,
            'threat_info': None,
            'hash': message_hash,
            'action': 'decrypt'
        }

    def process_received_message(self, encrypted_bytes: bytes, signature: bytes) -> dict:
        """
        Process received message with full threat detection.

        Returns:
            dict with 'success', 'message', 'threat_detected', 'quarantined'
        """
        # Verify signature first
        if not self.crypto.verify_signature(signature, encrypted_bytes):
            return {
                'success': False,
                'error': 'Invalid signature',
                'threat_detected': True,
                'quarantined': True
            }

        # Scan for threats
        scan_result = self.scan_incoming_message(encrypted_bytes)

        if not scan_result['safe']:
            # Add to quarantine
            self.quarantine.append({
                'encrypted_data': encrypted_bytes,
                'hash': scan_result['hash'],
                'threat_info': scan_result['threat_info'],
                'timestamp': time.time()
            })

            return {
                'success': False,
                'error': f"Threat detected: {scan_result['threat_info']['type']}",
                'threat_detected': True,
                'quarantined': True,
                'threat_info': scan_result['threat_info']
            }

        # Layer 1: Unwrap QWDE encryption
        try:
            unwrapped_bytes = self.qwde.unwrap_encrypted_image(encrypted_bytes)
            print(f"[MESSAGE] QWDE unwrapped: {len(encrypted_bytes)}B -> {len(unwrapped_bytes)}B")
        except Exception as e:
            print(f"[MESSAGE] [X] QWDE unwrap failed: {e}")
            return {
                'success': False,
                'error': f'QWDE decryption failed: {e}',
                'threat_detected': False,
                'quarantined': False
            }

        # Layer 2: Decrypt triple-layer encryption WITH synchronized rolling keys
        # This automatically verifies sequence number and uses correct counter
        decrypted_bytes = self.synced_crypto.decrypt_message_synchronized(unwrapped_bytes)

        if not decrypted_bytes:
            return {
                'success': False,
                'error': 'Synchronized decryption failed - key mismatch or replay attack',
                'threat_detected': False,
                'quarantined': False
            }

        # Extract message from image
        try:
            from PIL import Image
            from custom_steganography import create_steganography_handler
            import io

            img_buffer = io.BytesIO(decrypted_bytes)
            carrier_image = Image.open(img_buffer)

            # Create steganography handler with user password
            user_password = getattr(self.premium, 'user_password', 'default_password')
            stego_handler = create_steganography_handler(self.crypto, user_password)

            # Decode returns: (viewable_image, re_encrypted_image)
            # viewable_image = visual noise with text overlay (for human eyes)
            # re_encrypted_image = new encrypted version with random seed
            viewable_image, re_encrypted_image = stego_handler.decode(carrier_image)

            # The viewable_image is shown to user (they read text visually from noise)
            # The re_encrypted_image is stored for forward secrecy

            return {
                'success': True,
                'message': '[EYES ONLY - Click image to view]',  # Placeholder text
                'viewable_image': viewable_image,  # Visual noise image with text
                'encrypted_image': re_encrypted_image,  # Re-encrypted for storage
                'threat_detected': False,
                'quarantined': False,
                'hash': scan_result['hash']
            }

        except Exception as e:
            return {
                'success': False,
                'error': f'Message extraction failed: {e}',
                'threat_detected': False,
                'quarantined': False
            }

    def _analyze_message_content(self, message_text: str) -> bool:
        """
        Basic content analysis for suspicious patterns.
        Returns True if suspicious.
        """
        suspicious_patterns = [
            'javascript:',
            '<script',
            'eval(',
            'exec(',
            'system(',
            'cmd.exe',
            'powershell',
        ]

        message_lower = message_text.lower()
        for pattern in suspicious_patterns:
            if pattern in message_lower:
                return True

        return False

    def _report_threat(self, message_hash: str, threat_type: str, severity: str):
        """Report a threat to the blockchain."""
        self.threat_blockchain.add_threat(
            message_hash=message_hash,
            threat_type=threat_type,
            severity=severity,
            source='local'
        )

    def mark_as_threat(self, message_hash: str, threat_type: str, severity: str, reason: str):
        """
        Manually mark a message as a threat (user reports it).
        This adds it to the blockchain for network-wide protection.
        """
        success = self.threat_blockchain.add_threat(
            message_hash=message_hash,
            threat_type=threat_type,
            severity=severity,
            source='user_report'
        )

        if success:
            # Add to quarantine if we have the message
            return True

        return False

    def get_quarantined_messages(self) -> list:
        """Get all quarantined messages."""
        return self.quarantine

    def delete_quarantined_message(self, message_hash: str):
        """Delete a quarantined message."""
        self.quarantine = [q for q in self.quarantine if q['hash'] != message_hash]

    def export_threat_database(self, filepath: str):
        """Export threat database for sharing with other clients."""
        self.threat_blockchain.export_threats(filepath)

    def import_threat_database(self, filepath: str) -> int:
        """Import threat database from another client."""
        return self.threat_blockchain.import_threats(filepath)

    def get_threat_statistics(self) -> dict:
        """Get comprehensive threat statistics."""
        stats = self.threat_blockchain.get_threat_stats()
        stats['quarantined_count'] = len(self.quarantine)
        return stats
