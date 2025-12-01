"""
Rolling Key Synchronization System
Ensures both sender and receiver stay synchronized with rolling encryption keys
Uses cryptographically secure sequence numbers embedded in each message
"""

import struct
import hashlib
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class KeySyncManager:
    """
    Manages rolling key synchronization between peers.

    Flow:
    1. Sender encrypts with current send_counter
    2. Sender includes encrypted sequence number in message
    3. Sender increments send_counter
    4. Receiver extracts and verifies sequence number
    5. Receiver decrypts with that specific counter
    6. Receiver updates receive_counter to next expected value
    """

    def __init__(self, crypto_manager):
        self.crypto = crypto_manager

        # Track expected sequence numbers
        self.next_send_seq = 0
        self.next_receive_seq = 0

        # Track last successfully received sequence to detect replays
        self.last_received_seq = -1

        # Sequence window for out-of-order tolerance (small window)
        self.sequence_window = 10

    def prepare_message_with_sync(self, encrypted_message: bytes) -> bytes:
        """
        Wrap encrypted message with synchronization metadata.

        Format:
        [encrypted_seq(40)][hmac_seq(32)][encrypted_message]

        Args:
            encrypted_message: Already encrypted message bytes

        Returns:
            Message with sync metadata prepended
        """
        # Check if handshake is complete
        if not self.crypto.shared_secret:
            # No handshake - skip sync metadata for now
            print("[SYNC] [!] No handshake, skipping sync metadata")
            return encrypted_message

        # Get current sequence number
        current_seq = self.next_send_seq

        # Encrypt the sequence number with a derived key
        seq_key = self._derive_sequence_key(current_seq)
        encrypted_seq = self._encrypt_sequence_number(current_seq, seq_key)

        # Create HMAC of encrypted sequence to prevent tampering
        seq_hmac = self._hmac_sequence(encrypted_seq, seq_key)

        # Construct final message
        sync_message = encrypted_seq + seq_hmac + encrypted_message

        # Increment send counter (this happens AFTER encryption)
        self.next_send_seq += 1

        print(f"[SYNC] Message prepared with seq={current_seq}, next_send_seq={self.next_send_seq}")

        return sync_message

    def extract_and_verify_sync(self, sync_message: bytes) -> tuple:
        """
        Extract and verify synchronization metadata from received message.

        Args:
            sync_message: Message with sync metadata

        Returns:
            tuple: (sequence_number, encrypted_message) or (None, None) if invalid
        """
        # Check if handshake is complete
        if not self.crypto.shared_secret:
            # No handshake - assume no sync metadata
            print("[SYNC] [!] No handshake, skipping sync verification")
            return 0, sync_message

        if len(sync_message) < 72:  # 40 + 32 minimum
            print("[SYNC] [!] Message too short for sync metadata, assuming no sync header")
            return 0, sync_message

        # Extract components
        encrypted_seq = sync_message[:40]
        seq_hmac = sync_message[40:72]
        encrypted_message = sync_message[72:]

        # Try to decrypt sequence number using expected sequence
        # We need to try a window of sequence numbers in case of packet loss
        for seq_candidate in range(self.next_receive_seq, self.next_receive_seq + self.sequence_window):
            seq_key = self._derive_sequence_key(seq_candidate)

            # Verify HMAC first
            expected_hmac = self._hmac_sequence(encrypted_seq, seq_key)
            if hmac.compare_digest(expected_hmac, seq_hmac):
                # HMAC matches, decrypt sequence number
                decrypted_seq = self._decrypt_sequence_number(encrypted_seq, seq_key)

                if decrypted_seq == seq_candidate:
                    # Sequence number matches expectations

                    # Check for replay attack
                    if decrypted_seq <= self.last_received_seq:
                        print(f"[SYNC] [X] Replay detected: seq={decrypted_seq} <= last_received={self.last_received_seq}")
                        return None, None

                    # Update tracking
                    self.last_received_seq = decrypted_seq
                    self.next_receive_seq = decrypted_seq + 1

                    print(f"[SYNC] [OK] Verified seq={decrypted_seq}, next_receive_seq={self.next_receive_seq}")

                    return decrypted_seq, encrypted_message

        print(f"[SYNC] [X] Failed to verify sequence number, expected around {self.next_receive_seq}")
        return None, None

    def _derive_sequence_key(self, sequence: int) -> bytes:
        """
        Derive a unique key for encrypting/authenticating a specific sequence number.

        Uses the shared secret as base, mixed with sequence number.
        """
        if not self.crypto.shared_secret:
            raise RuntimeError("No shared secret available")

        # Derive key using HKDF
        info = b'sequence-key-' + sequence.to_bytes(8, 'big')

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=info
        )

        derived_key = hkdf.derive(self.crypto.shared_secret)
        return derived_key

    def _encrypt_sequence_number(self, sequence: int, key: bytes) -> bytes:
        """
        Encrypt sequence number with derived key.

        Format: [nonce(8)][encrypted_seq(32)]
        Total: 40 bytes
        """
        import os
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

        # Convert sequence to bytes (8 bytes)
        seq_bytes = sequence.to_bytes(8, 'big')

        # Pad to 24 bytes for encryption (add timestamp and random)
        import time
        timestamp = int(time.time()).to_bytes(8, 'big')
        random_pad = os.urandom(8)
        plaintext = seq_bytes + timestamp + random_pad

        # Encrypt with ChaCha20-Poly1305
        nonce = os.urandom(8)

        # Use first 32 bytes of key for ChaCha20Poly1305
        cipher = ChaCha20Poly1305(key[:32])

        # ChaCha20Poly1305 needs 12-byte nonce, pad our 8-byte nonce
        full_nonce = nonce + b'\x00' * 4

        ciphertext = cipher.encrypt(full_nonce, plaintext, None)

        return nonce + ciphertext  # 8 + 32 = 40 bytes

    def _decrypt_sequence_number(self, encrypted_seq: bytes, key: bytes) -> int:
        """
        Decrypt sequence number.

        Args:
            encrypted_seq: 40-byte encrypted sequence
            key: Derived key

        Returns:
            Sequence number as integer
        """
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

        # Extract nonce and ciphertext
        nonce = encrypted_seq[:8]
        ciphertext = encrypted_seq[8:]

        # Decrypt
        cipher = ChaCha20Poly1305(key[:32])
        full_nonce = nonce + b'\x00' * 4

        try:
            plaintext = cipher.decrypt(full_nonce, ciphertext, None)

            # Extract sequence number (first 8 bytes)
            sequence = int.from_bytes(plaintext[:8], 'big')

            return sequence
        except Exception as e:
            print(f"[SYNC] [X] Failed to decrypt sequence: {e}")
            return -1

    def _hmac_sequence(self, encrypted_seq: bytes, key: bytes) -> bytes:
        """
        Create HMAC of encrypted sequence number.

        Returns:
            32-byte HMAC
        """
        h = hmac.HMAC(key, hashes.SHA256())
        h.update(encrypted_seq)
        return h.finalize()

    def get_current_sequence_for_decryption(self, sequence_number: int):
        """
        Get the rolling key counter value to use for decryption.

        This ensures the receiver uses the SAME counter that the sender used.

        Args:
            sequence_number: Extracted sequence number from message

        Returns:
            Counter value to use for crypto.decrypt_message
        """
        # The sequence number IS the counter that was used for encryption
        return sequence_number

    def reset_sync(self):
        """Reset synchronization state (for new connection)."""
        self.next_send_seq = 0
        self.next_receive_seq = 0
        self.last_received_seq = -1
        print("[SYNC] Synchronization state reset")

    def get_sync_status(self) -> dict:
        """Get current synchronization status for debugging."""
        return {
            'next_send_seq': self.next_send_seq,
            'next_receive_seq': self.next_receive_seq,
            'last_received_seq': self.last_received_seq,
            'send_counter': self.crypto.send_counter,
            'receive_counter': self.crypto.receive_counter
        }


class SynchronizedCrypto:
    """
    Wrapper around CryptoManager that enforces synchronized rolling keys.
    """

    def __init__(self, crypto_manager):
        self.crypto = crypto_manager
        self.sync = KeySyncManager(crypto_manager)

    def encrypt_message_synchronized(self, plaintext: bytes) -> bytes:
        """
        Encrypt message with current rolling key and add sync metadata.

        Args:
            plaintext: Message to encrypt

        Returns:
            Encrypted message with sync metadata
        """
        # Store current counter before encryption
        current_counter = self.crypto.send_counter

        # Encrypt message (this increments send_counter internally)
        encrypted = self.crypto.encrypt_message(plaintext)

        # Verify counter was incremented
        if self.crypto.send_counter != current_counter + 1:
            print(f"[SYNC] [!] Warning: send_counter not incremented as expected")

        # Wrap with sync metadata (uses next_send_seq which should match send_counter)
        synced_message = self.sync.prepare_message_with_sync(encrypted)

        return synced_message

    def decrypt_message_synchronized(self, synced_message: bytes) -> bytes:
        """
        Extract sync metadata and decrypt message with correct rolling key.

        Args:
            synced_message: Message with sync metadata

        Returns:
            Decrypted plaintext or None if failed
        """
        # Extract and verify sequence number
        sequence, encrypted = self.sync.extract_and_verify_sync(synced_message)

        if sequence is None:
            print("[SYNC] [X] Sync verification failed")
            return None

        # CRITICAL: Temporarily set receive_counter to the sequence number
        # This ensures we use the SAME counter the sender used
        saved_counter = self.crypto.receive_counter
        self.crypto.receive_counter = sequence

        # Decrypt with synchronized counter
        decrypted = self.crypto.decrypt_message(encrypted)

        # The decrypt_message increments receive_counter, which is correct
        # It should now be sequence + 1

        if decrypted is None:
            # Restore counter on failure
            self.crypto.receive_counter = saved_counter
            print(f"[SYNC] [X] Decryption failed, counter restored to {saved_counter}")
        else:
            print(f"[SYNC] [OK] Decrypted with seq={sequence}, receive_counter now {self.crypto.receive_counter}")

        return decrypted

    def reset(self):
        """Reset all synchronization state."""
        self.sync.reset_sync()
        self.crypto.send_counter = 0
        self.crypto.receive_counter = 0
        print("[SYNC] All counters and sync state reset")


def create_synchronized_crypto(crypto_manager):
    """
    Factory function to create synchronized crypto wrapper.

    Args:
        crypto_manager: CryptoManager instance

    Returns:
        SynchronizedCrypto instance
    """
    return SynchronizedCrypto(crypto_manager)
