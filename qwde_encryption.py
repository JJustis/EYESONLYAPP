"""
QWDE (Quantum-Wave Dynamics Encryption) Integration
Novel encryption layer for EyesOnly messenger
Wraps steganographic images with polymorphic quadrant-based encryption
"""

import math
import hashlib
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend


class QWDECrypto:
    """
    QWDE encryption system with polymorphic ciphertext support.
    Integrates with EyesOnly's rolling key system.
    """

    def __init__(self, crypto_manager):
        """
        Initialize QWDE with reference to crypto manager for rolling keys.

        Args:
            crypto_manager: CryptoManager instance for key derivation
        """
        self.crypto = crypto_manager

        # Default QWDE parameters (can be negotiated during handshake)
        self.omega = 1.0
        self.tau_max = 1.0
        self.eta = 0.1
        self.n = 100
        self.kappa = 0.01

        # Morph counter for polymorphic encryption
        self.send_morph_counter = 0
        self.receive_morph_counter = 0

    # --- Core mathematical functions ---

    def compute_D(self, n, kappa=0.01):
        """Compute D(n) = 1 - exp(-kappa * n), temporal decay function."""
        return 1 - math.exp(-kappa * n)

    def compute_tau_infinity(self, omega, D_n, tau_max):
        """Compute temporal fuzzing parameter τ∞ = ω * D(n) * τ_max."""
        return omega * D_n * tau_max

    def compute_security_level(self, eta, E):
        """Compute security level = 1 - exp(-eta * E)."""
        energy_measure = E[0] if len(E) > 0 else 1
        return 1 - math.exp(-eta * energy_measure)

    def sha256_hash(self, data: bytes) -> bytes:
        """Returns SHA-256 hash of input bytes."""
        return hashlib.sha256(data).digest()

    def xor_bytes(self, byte_seq1: bytes, byte_seq2: bytes) -> bytes:
        """XOR two byte sequences of the same length."""
        return bytes(x ^ y for x, y in zip(byte_seq1, byte_seq2))

    def morph_seed(self, S: bytes, E: bytes, quadrant_index: int,
                   U: bytes, morph_counter: int = 0) -> bytes:
        """
        Generate polymorphic seed for each quadrant based on:
        - S (seed from rolling key)
        - E (entropy from message)
        - quadrant index (0-3)
        - U (unique identifier)
        - morph_counter (incremented after decryption)
        """
        base_hash = self.sha256_hash(
            S + E + quadrant_index.to_bytes(1, 'big') +
            morph_counter.to_bytes(4, 'big')
        )
        user_hash = self.sha256_hash(U + base_hash)
        morphed = self.xor_bytes(base_hash, user_hash)
        return morphed

    def pad_pkcs7(self, data: bytes) -> bytes:
        """Pad input to AES block size (16 bytes) using PKCS#7."""
        padder = padding.PKCS7(128).padder()
        return padder.update(data) + padder.finalize()

    def unpad_pkcs7(self, data: bytes) -> bytes:
        """Remove PKCS#7 padding."""
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(data) + unpadder.finalize()

    def aes_encrypt(self, key: bytes, plaintext: bytes) -> bytes:
        """Encrypt plaintext with AES CBC mode using given key."""
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        padded_pt = self.pad_pkcs7(plaintext)
        ciphertext = encryptor.update(padded_pt) + encryptor.finalize()
        return iv + ciphertext

    def aes_decrypt(self, key: bytes, ciphertext: bytes) -> bytes:
        """Decrypt ciphertext with AES CBC mode using given key."""
        iv = ciphertext[:16]
        ct = ciphertext[16:]
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded_pt = decryptor.update(ct) + decryptor.finalize()
        return self.unpad_pkcs7(padded_pt)

    def split_into_quadrants(self, message: bytes) -> list:
        """Split message into 4 roughly equal parts (quadrants)."""
        length = len(message)
        quadrant_len = length // 4
        quadrants = [message[i*quadrant_len:(i+1)*quadrant_len] for i in range(3)]
        quadrants.append(message[3*quadrant_len:])  # Last quadrant gets remainder
        return quadrants

    def compute_error_correction_hash(self, seeds: list, E: bytes) -> bytes:
        """Compute error correction hash over all seeds concatenated plus E."""
        combined = b''.join(seeds) + E
        return self.sha256_hash(combined)

    def derive_qwde_parameters_from_rolling_key(self, for_sending: bool):
        """
        Derive QWDE parameters (S, E, U) from rolling key system.

        Args:
            for_sending: True for encryption, False for decryption

        Returns:
            tuple: (S, E, U) - 32-byte seeds
        """
        if not self.crypto.shared_secret or not self.crypto.master_seed:
            raise RuntimeError("Crypto handshake must be completed first")

        # Use send or receive counter
        counter = self.crypto.send_counter if for_sending else self.crypto.receive_counter

        # Derive S (seed) from rolling key material
        S = self.crypto._generate_rolling_key_material(counter)['aes_key']

        # Derive E (entropy) from master seed + counter
        E = self.sha256_hash(
            self.crypto.master_seed +
            counter.to_bytes(8, 'big')
        )

        # Derive U (unique) from client ID + timestamp
        import time
        U = self.sha256_hash(
            self.crypto.client_id.encode() +
            int(time.time()).to_bytes(8, 'big')
        )

        return S, E, U

    def encrypt_qwde(self, plaintext: bytes, for_sending: bool = True) -> dict:
        """
        Perform full QWDE encryption with polymorphic support.

        Args:
            plaintext: Message bytes to encrypt
            for_sending: True if encrypting for sending

        Returns:
            dict with ciphertexts, parameters, and metadata
        """
        print(f"[QWDE] Starting encryption, morph_counter={self.send_morph_counter}")

        # Derive parameters from rolling key
        S, E, U = self.derive_qwde_parameters_from_rolling_key(for_sending)

        # Compute temporal parameters
        D_n = self.compute_D(self.n, self.kappa)
        tau_inf = self.compute_tau_infinity(self.omega, D_n, self.tau_max)
        security = self.compute_security_level(self.eta, E)

        # Split into quadrants
        quadrants = self.split_into_quadrants(plaintext)

        # Generate morphing seeds for each quadrant
        morph_counter = self.send_morph_counter if for_sending else self.receive_morph_counter
        seeds = [self.morph_seed(S, E, i, U, morph_counter) for i in range(4)]

        # Encrypt each quadrant
        ciphertexts = []
        for i in range(4):
            ct = self.aes_encrypt(seeds[i], quadrants[i])
            ciphertexts.append(ct)

        # Compute error correction hash
        ec_hash = self.compute_error_correction_hash(seeds, E)

        print(f"[QWDE] Encryption completed, {len(ciphertexts)} quadrants")

        return {
            "ciphertexts": ciphertexts,
            "seeds": seeds,
            "error_correction_hash": ec_hash,
            "morph_counter": morph_counter,
            "temporal_parameters": {
                "tau_infinity": tau_inf,
                "D_n": D_n,
                "security_level": security
            }
        }

    def decrypt_qwde(self, ciphertexts: list, for_receiving: bool = True) -> bytes:
        """
        Perform full QWDE decryption.

        Args:
            ciphertexts: List of 4 encrypted quadrants
            for_receiving: True if decrypting received message

        Returns:
            Decrypted plaintext bytes
        """
        print(f"[QWDE] Starting decryption, morph_counter={self.receive_morph_counter}")

        # Derive same parameters as encryption
        S, E, U = self.derive_qwde_parameters_from_rolling_key(not for_receiving)

        # Generate same seeds
        morph_counter = self.receive_morph_counter if for_receiving else self.send_morph_counter
        seeds = [self.morph_seed(S, E, i, U, morph_counter) for i in range(4)]

        # Decrypt each quadrant
        decrypted_quadrants = []
        for i in range(4):
            pt = self.aes_decrypt(seeds[i], ciphertexts[i])
            decrypted_quadrants.append(pt)

        plaintext = b''.join(decrypted_quadrants)

        print(f"[QWDE] Decryption completed, plaintext_len={len(plaintext)}")

        # Increment morph counter for polymorphic behavior
        if for_receiving:
            self.receive_morph_counter += 1
        else:
            self.send_morph_counter += 1

        return plaintext

    def wrap_encrypted_image(self, encrypted_image_bytes: bytes) -> bytes:
        """
        Wrap encrypted steganographic image with QWDE encryption.

        Args:
            encrypted_image_bytes: Already encrypted image with embedded message

        Returns:
            QWDE-wrapped ciphertext (serialized)
        """
        # Perform QWDE encryption on the encrypted image
        result = self.encrypt_qwde(encrypted_image_bytes, for_sending=True)

        # Serialize the result for transmission
        import struct

        # Format: [num_quadrants(1)] [morph_counter(4)] [ec_hash(32)] [quadrant_lengths(4*4)] [quadrants...]
        serialized = struct.pack('B', len(result['ciphertexts']))  # 1 byte: number of quadrants
        serialized += struct.pack('I', result['morph_counter'])     # 4 bytes: morph counter
        serialized += result['error_correction_hash']                # 32 bytes: EC hash

        # Write quadrant lengths
        for ct in result['ciphertexts']:
            serialized += struct.pack('I', len(ct))  # 4 bytes per length

        # Write quadrant data
        for ct in result['ciphertexts']:
            serialized += ct

        print(f"[QWDE] Wrapped image, total_size={len(serialized)}")
        return serialized

    def unwrap_encrypted_image(self, qwde_wrapped_bytes: bytes) -> bytes:
        """
        Unwrap QWDE-encrypted image to get original encrypted image bytes.

        Args:
            qwde_wrapped_bytes: QWDE-wrapped ciphertext

        Returns:
            Original encrypted image bytes
        """
        import struct

        # Parse header
        offset = 0
        num_quadrants = struct.unpack('B', qwde_wrapped_bytes[offset:offset+1])[0]
        offset += 1

        morph_counter = struct.unpack('I', qwde_wrapped_bytes[offset:offset+4])[0]
        offset += 4

        ec_hash = qwde_wrapped_bytes[offset:offset+32]
        offset += 32

        # Read quadrant lengths
        lengths = []
        for i in range(num_quadrants):
            length = struct.unpack('I', qwde_wrapped_bytes[offset:offset+4])[0]
            lengths.append(length)
            offset += 4

        # Read quadrants
        ciphertexts = []
        for length in lengths:
            ct = qwde_wrapped_bytes[offset:offset+length]
            ciphertexts.append(ct)
            offset += length

        print(f"[QWDE] Unwrapping image, {num_quadrants} quadrants, morph_counter={morph_counter}")

        # Decrypt QWDE layer
        decrypted = self.decrypt_qwde(ciphertexts, for_receiving=True)

        return decrypted

    def sync_parameters(self, params: dict):
        """
        Sync QWDE parameters received from peer during handshake.

        Args:
            params: Dictionary with omega, tau_max, eta, n, kappa
        """
        self.omega = params.get('omega', self.omega)
        self.tau_max = params.get('tau_max', self.tau_max)
        self.eta = params.get('eta', self.eta)
        self.n = params.get('n', self.n)
        self.kappa = params.get('kappa', self.kappa)

        print(f"[QWDE] Parameters synced: omega={self.omega}, tau_max={self.tau_max}, "
              f"eta={self.eta}, n={self.n}, kappa={self.kappa}")

    def get_parameters(self) -> dict:
        """Get current QWDE parameters for handshake negotiation."""
        return {
            'omega': self.omega,
            'tau_max': self.tau_max,
            'eta': self.eta,
            'n': self.n,
            'kappa': self.kappa
        }

    def reset_morph_counters(self):
        """Reset morph counters (called on new connection)."""
        self.send_morph_counter = 0
        self.receive_morph_counter = 0
        print("[QWDE] Morph counters reset")


def create_qwde_crypto(crypto_manager):
    """
    Factory function to create QWDE crypto handler.

    Args:
        crypto_manager: CryptoManager instance

    Returns:
        QWDECrypto instance
    """
    return QWDECrypto(crypto_manager)
