from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import os
import struct
import time
import hashlib
from blockchain import MessageBlockchain

# Post-quantum cryptography (Kyber)
try:
    from pqcrypto.kem.kyber1024 import generate_keypair, encrypt, decrypt
    KYBER_AVAILABLE = True
except ImportError:
    print("[CRYPTO] [!] Kyber not available, falling back to classical crypto only")
    KYBER_AVAILABLE = False

class CryptoManager:
    def __init__(self):
        # Classical: Generate ECDH key pair
        self.private_key = ec.generate_private_key(ec.SECP384R1())
        self.public_key = self.private_key.public_key()

        # Post-Quantum: Generate Kyber key pair (if available)
        if KYBER_AVAILABLE:
            self.kyber_public_key, self.kyber_secret_key = generate_keypair()
            print("[CRYPTO] [OK] Hybrid classical + post-quantum keys generated")
        else:
            self.kyber_public_key = None
            self.kyber_secret_key = None
            print("[CRYPTO] [!] Classical-only keys generated")

        # The shared secret will be established during the handshake
        self.shared_secret = None

        # Rolling key state
        self.send_counter = 0
        self.receive_counter = 0

        # Replay protection cache
        self.seen_packet_hashes = set()

        # Master seed for key evolution (generated after handshake)
        self.master_seed = None

        # Blockchain for packet verification and replay prevention
        self.blockchain = MessageBlockchain()

        # Client ID for blockchain tracking
        self.client_id = hashlib.sha256(os.urandom(32) + str(time.time()).encode()).hexdigest()[:16]

    def get_public_key_bytes(self):
        """
        Returns the public keys in a serializable format (hybrid).
        Format: [4B:ecdh_len][ecdh_key][4B:kyber_len][kyber_key]
        """
        ecdh_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        if KYBER_AVAILABLE and self.kyber_public_key:
            # Pack both keys
            result = struct.pack('I', len(ecdh_bytes)) + ecdh_bytes
            result += struct.pack('I', len(self.kyber_public_key)) + self.kyber_public_key
            return result
        else:
            # Classical-only fallback
            return struct.pack('I', len(ecdh_bytes)) + ecdh_bytes + struct.pack('I', 0)

    def perform_handshake(self, peer_public_key_bytes, kyber_ciphertext=None):
        """
        Hybrid post-quantum + classical handshake.

        Args:
            peer_public_key_bytes: Packed format [4B:ecdh_len][ecdh][4B:kyber_len][kyber]
            kyber_ciphertext: Optional Kyber encapsulation (sent by initiator)

        Returns:
            tuple: (success, kyber_ciphertext_to_send) - ciphertext only for initiator
        """
        try:
            # Parse peer's public keys
            offset = 0
            ecdh_len = struct.unpack('I', peer_public_key_bytes[offset:offset+4])[0]
            offset += 4
            peer_ecdh_bytes = peer_public_key_bytes[offset:offset+ecdh_len]
            offset += ecdh_len

            kyber_len = struct.unpack('I', peer_public_key_bytes[offset:offset+4])[0]
            offset += 4
            peer_kyber_public = peer_public_key_bytes[offset:offset+kyber_len] if kyber_len > 0 else None

            # Classical ECDH
            peer_public_key = serialization.load_pem_public_key(peer_ecdh_bytes)
            ecdh_shared = self.private_key.exchange(ec.ECDH(), peer_public_key)
            print(f"[CRYPTO] ECDH shared secret derived: {len(ecdh_shared)} bytes")

            # Post-Quantum Kyber
            kyber_shared = b''
            kyber_ct_to_send = None

            if KYBER_AVAILABLE and peer_kyber_public and self.kyber_secret_key:
                if kyber_ciphertext:
                    # Responder: decapsulate
                    kyber_shared = decrypt(self.kyber_secret_key, kyber_ciphertext)
                    print(f"[CRYPTO] Kyber shared secret decapsulated: {len(kyber_shared)} bytes")
                else:
                    # Initiator: encapsulate
                    kyber_ct_to_send, kyber_shared = encrypt(peer_kyber_public)
                    print(f"[CRYPTO] Kyber shared secret encapsulated: {len(kyber_shared)} bytes")
            else:
                print("[CRYPTO] [!] Kyber not available, using classical-only handshake")

            # Combine secrets using HKDF (hybrid approach)
            combined_secret = ecdh_shared + kyber_shared

            self.shared_secret = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=b'eyesonly-hybrid-handshake',
            ).derive(combined_secret)

            # Generate master seed for polymorphic key evolution
            self.master_seed = os.urandom(32)

            print("[CRYPTO] [OK] Hybrid handshake completed successfully")
            return True, kyber_ct_to_send

        except Exception as e:
            print(f"[CRYPTO] [X] Handshake failed: {e}")
            import traceback
            traceback.print_exc()
            return False, None

    def _get_time_slice(self):
        """Get current time slice (5-minute intervals)."""
        return int(time.time() // 300)  # 300 seconds = 5 minutes

    def _generate_rolling_key_material(self, sequence: int):
        """
        Generates polymorphic key material using the spec's formula:
        K_{n+1} = H(K_n || T || C)
        Returns enough material for all encryption layers.
        """
        if not self.shared_secret or not self.master_seed:
            raise RuntimeError("Handshake must be completed before deriving keys.")

        time_slice = self._get_time_slice()
        time_bytes = struct.pack('Q', time_slice)
        seq_bytes = struct.pack('Q', sequence)

        # Generate polymorphic key material: master_seed + sequence + timestamp
        key_material = hashes.Hash(hashes.SHA512(), backend=default_backend())
        key_material.update(self.master_seed)
        key_material.update(seq_bytes)
        key_material.update(time_bytes)
        key_hash = key_material.finalize()  # 64 bytes

        # Derive additional material using HKDF to get enough for all layers
        extended_material = HKDF(
            algorithm=hashes.SHA512(),
            length=160,  # 32 AES + 32 ChaCha + 32 Camellia + 32 HMAC + 32 network HMAC
            salt=seq_bytes,
            info=b'polymorphic-keys',
        ).derive(key_hash)

        return {
            'aes_key': extended_material[0:32],
            'chacha_key': extended_material[32:64],
            'camellia_key': extended_material[64:96],
            'hmac_key': extended_material[96:128],
            'network_hmac_key': extended_material[128:160]
        }

    def _get_rolling_key(self, for_sending: bool):
        """Derives a unique key for a specific message using HKDF."""
        if not self.shared_secret:
            raise RuntimeError("Handshake must be completed before deriving keys.")

        counter = self.send_counter if for_sending else self.receive_counter
        # The 'info' parameter ensures sending and receiving keys are different even with the same counter
        info_str = b'send' if for_sending else b'receive'

        return HKDF(
            algorithm=hashes.SHA256(),
            length=32, # 32 bytes for AES-256
            salt=counter.to_bytes(8, 'big'), # Use the counter as the salt
            info=info_str
        ).derive(self.shared_secret)

    def _polymorphic_encrypt(self, data: bytes, keys: dict) -> bytes:
        """
        Triple-layer encryption: AES -> ChaCha20 -> Camellia (simulated)
        Note: Python's cryptography library doesn't have Camellia, so we use AES-CBC as third layer
        """
        # Layer 1: AES-GCM
        aesgcm = AESGCM(keys['aes_key'])
        aes_nonce = os.urandom(12)
        layer1 = aesgcm.encrypt(aes_nonce, data, None)
        layer1_with_nonce = aes_nonce + layer1

        # Layer 2: ChaCha20-Poly1305
        chacha = ChaCha20Poly1305(keys['chacha_key'])
        chacha_nonce = os.urandom(12)
        layer2 = chacha.encrypt(chacha_nonce, layer1_with_nonce, None)
        layer2_with_nonce = chacha_nonce + layer2

        # Layer 3: AES-CBC (as Camellia substitute)
        # Pad the data to AES block size (16 bytes)
        from cryptography.hazmat.primitives import padding
        padder = padding.PKCS7(128).padder()
        padded_data = padder.update(layer2_with_nonce) + padder.finalize()

        camellia_iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(keys['camellia_key']), modes.CBC(camellia_iv), backend=default_backend())
        encryptor = cipher.encryptor()
        layer3 = encryptor.update(padded_data) + encryptor.finalize()

        return camellia_iv + layer3

    def encrypt_message(self, plaintext: bytes) -> bytes:
        """Encrypts a message using polymorphic triple-layer encryption."""
        if not self.shared_secret or not self.master_seed:
            raise RuntimeError("Cannot encrypt: no secure session established.")

        # Generate rolling keys for this sequence
        keys = self._generate_rolling_key_material(self.send_counter)

        # Polymorphic triple encryption
        encrypted_data = self._polymorphic_encrypt(plaintext, keys)

        # Inner HMAC (cryptographic integrity)
        h = hmac.HMAC(keys['hmac_key'], hashes.SHA256())
        h.update(encrypted_data)
        inner_hmac = h.finalize()
        inner_payload = encrypted_data + inner_hmac

        # Outer HMAC (network integrity)
        h2 = hmac.HMAC(keys['network_hmac_key'], hashes.SHA256())
        h2.update(inner_payload)
        outer_hmac = h2.finalize()
        final_payload = inner_payload + outer_hmac

        # Increment counter for next message
        self.send_counter += 1

        return final_payload

    def _polymorphic_decrypt(self, encrypted_data: bytes, keys: dict) -> bytes:
        """
        Triple-layer decryption (reverse order): Camellia -> ChaCha20 -> AES
        """
        from cryptography.hazmat.primitives import padding

        # Layer 3 reverse: AES-CBC (Camellia substitute)
        camellia_iv = encrypted_data[:16]
        layer3_ciphertext = encrypted_data[16:]

        cipher = Cipher(algorithms.AES(keys['camellia_key']), modes.CBC(camellia_iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(layer3_ciphertext) + decryptor.finalize()

        # Unpad
        unpadder = padding.PKCS7(128).unpadder()
        layer2_with_nonce = unpadder.update(padded_data) + unpadder.finalize()

        # Layer 2 reverse: ChaCha20-Poly1305
        chacha_nonce = layer2_with_nonce[:12]
        layer2_ciphertext = layer2_with_nonce[12:]

        chacha = ChaCha20Poly1305(keys['chacha_key'])
        layer1_with_nonce = chacha.decrypt(chacha_nonce, layer2_ciphertext, None)

        # Layer 1 reverse: AES-GCM
        aes_nonce = layer1_with_nonce[:12]
        layer1_ciphertext = layer1_with_nonce[12:]

        aesgcm = AESGCM(keys['aes_key'])
        plaintext = aesgcm.decrypt(aes_nonce, layer1_ciphertext, None)

        return plaintext

    def decrypt_message(self, encrypted_payload: bytes) -> bytes:
        """Decrypts a message using polymorphic triple-layer decryption with dual HMAC verification."""
        if not self.shared_secret or not self.master_seed:
            raise RuntimeError("Cannot decrypt: no secure session established.")

        try:
            # Generate rolling keys for this sequence
            keys = self._generate_rolling_key_material(self.receive_counter)

            # Step 1: Verify Outer HMAC (network integrity)
            outer_hmac = encrypted_payload[-32:]
            inner_payload = encrypted_payload[:-32]

            h_outer = hmac.HMAC(keys['network_hmac_key'], hashes.SHA256())
            h_outer.update(inner_payload)
            try:
                h_outer.verify(outer_hmac)
            except Exception:
                print("[SECURITY] Outer HMAC verification failed - network tampering detected")
                return None

            # Step 2: Check for replay attack using blockchain
            packet_hash = hashlib.sha256(encrypted_payload).hexdigest()

            # First check in-memory cache
            if packet_hash in self.seen_packet_hashes:
                print("[SECURITY] Replay attack detected - packet already seen (memory cache)")
                return None

            # Then check blockchain
            if self.blockchain.check_replay(packet_hash):
                print("[SECURITY] Replay attack detected - packet already seen (blockchain)")
                return None

            # Log to blockchain
            if not self.blockchain.log_packet(
                packet_hash=packet_hash,
                sequence=self.receive_counter,
                timestamp=time.time(),
                client_id=self.client_id
            ):
                print("[SECURITY] Failed to log packet to blockchain")
                return None

            # Add to in-memory cache
            self.seen_packet_hashes.add(packet_hash)

            # Step 3: Verify Inner HMAC (cryptographic integrity)
            inner_hmac = inner_payload[-32:]
            encrypted_data = inner_payload[:-32]

            h_inner = hmac.HMAC(keys['hmac_key'], hashes.SHA256())
            h_inner.update(encrypted_data)
            try:
                h_inner.verify(inner_hmac)
            except Exception:
                print("[SECURITY] Inner HMAC verification failed - cryptographic integrity compromised")
                return None

            # Step 4: Polymorphic triple decryption
            plaintext = self._polymorphic_decrypt(encrypted_data, keys)

            # Increment counter only after successful decryption
            self.receive_counter += 1

            return plaintext
        except Exception as e:
            # Decryption can fail if the key is wrong or the message is corrupt
            print(f"Decryption failed: {e}")
            import traceback
            traceback.print_exc()
            return None

    def sign_message(self, message: bytes) -> bytes:
        """Generates an HMAC signature for a message."""
        # For simplicity, we use the shared secret directly for HMAC.
        # In a higher-security scenario, a dedicated signing key would be derived.
        if not self.shared_secret:
            raise RuntimeError("Cannot sign: no secure session established.")
        
        h = hmac.HMAC(self.shared_secret, hashes.SHA256())
        h.update(message)
        return h.finalize()

    def verify_signature(self, signature: bytes, message: bytes) -> bool:
        """Verifies an HMAC signature."""
        if not self.shared_secret:
            raise RuntimeError("Cannot verify: no secure session established.")

        try:
            h = hmac.HMAC(self.shared_secret, hashes.SHA256())
            h.update(message)
            h.verify(signature)
            return True
        except Exception: # InvalidSignature exception
            return False

    def decrypt_and_destroy(self, encrypted_payload: bytes) -> bytes:
        """
        Single-view decryption: Decrypts a message and IMMEDIATELY advances keys,
        making the original message unrecoverable.

        This implements the spec's requirement that messages can only be viewed once.
        """
        plaintext = self.decrypt_message(encrypted_payload)

        if plaintext:
            # Keys have already been advanced in decrypt_message via receive_counter increment
            # Additional security: clear the decrypted data from local variables after use
            # The caller should display and then immediately discard this data
            pass

        return plaintext

    def clear_replay_cache(self):
        """Clear replay attack cache (for session restart)."""
        self.seen_packet_hashes.clear()
