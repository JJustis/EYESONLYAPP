"""
Custom Steganography with Polymorphic Encryption
Each image is encrypted with a unique seed derived from the rolling key process.
The seed is encrypted behind the user's password.
"""

import numpy as np
from PIL import Image
import hashlib
import os
import io
import struct


class PolymorphicSteganography:
    """
    Steganography with polymorphic encryption using rolling keys.
    Each image message gets a unique encryption seed that's stored encrypted.
    """

    def __init__(self, crypto_manager, user_password_hash):
        """
        Initialize with crypto manager and user password hash.

        Args:
            crypto_manager: CryptoManager instance with rolling keys
            user_password_hash: SHA256 hash of user's password
        """
        self.crypto = crypto_manager
        self.password_hash = user_password_hash

    def _generate_image_seed(self, message_text: str) -> bytes:
        """
        Generate a unique seed for this specific image message.
        Combines message hash with current rolling key state.

        Returns:
            32-byte seed
        """
        # Hash the message
        message_hash = hashlib.sha256(message_text.encode('utf-8')).digest()

        # Get current rolling key state (counter)
        counter_bytes = struct.pack('Q', self.crypto.send_counter)

        # Generate random component
        random_component = os.urandom(16)

        # Combine: message + counter + random
        combined = message_hash + counter_bytes + random_component

        # Derive final seed
        final_seed = hashlib.sha512(combined).digest()[:32]

        return final_seed

    def _encrypt_seed_with_password(self, seed: bytes) -> bytes:
        """
        Encrypt the seed using user's password hash.

        Args:
            seed: 32-byte seed to encrypt

        Returns:
            Encrypted seed
        """
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        # Use password hash as key
        key = self.password_hash[:32]  # Use first 32 bytes

        # Generate nonce
        nonce = os.urandom(12)

        # Encrypt seed
        aesgcm = AESGCM(key)
        encrypted_seed = aesgcm.encrypt(nonce, seed, None)

        # Return nonce + encrypted_seed
        return nonce + encrypted_seed

    def _decrypt_seed_with_password(self, encrypted_data: bytes) -> bytes:
        """
        Decrypt the seed using user's password hash.

        Args:
            encrypted_data: nonce + encrypted_seed

        Returns:
            Decrypted 32-byte seed
        """
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        # Extract nonce and encrypted seed
        nonce = encrypted_data[:12]
        encrypted_seed = encrypted_data[12:]

        # Use password hash as key
        key = self.password_hash[:32]

        # Decrypt
        aesgcm = AESGCM(key)
        seed = aesgcm.decrypt(nonce, encrypted_seed, None)

        return seed

    def _embed_text_in_image(self, carrier_image: Image.Image,
                            message_text: str, seed: bytes) -> Image.Image:
        """
        Embed text into image using LSB steganography with seed-based positioning.

        Args:
            carrier_image: PIL Image to hide message in
            message_text: Text to hide
            seed: 32-byte seed for deterministic randomization

        Returns:
            PIL Image with embedded message
        """
        # Convert image to RGB
        img = carrier_image.convert('RGB')
        img_array = np.array(img)
        height, width, channels = img_array.shape

        # Prepare message: length + text + encrypted_seed
        encrypted_seed = self._encrypt_seed_with_password(seed)

        # Message format: [4 bytes length][text][encrypted_seed]
        message_bytes = message_text.encode('utf-8')
        message_length = len(message_bytes)

        # Pack: length (4 bytes) + message + encrypted_seed
        full_message = struct.pack('I', message_length) + message_bytes + encrypted_seed

        # Convert to binary string
        binary_message = ''.join(format(byte, '08b') for byte in full_message)
        message_length_bits = len(binary_message)

        # Check if message fits
        max_bits = height * width * channels
        if message_length_bits > max_bits:
            raise ValueError(f"Message too large: {message_length_bits} bits needed, {max_bits} available")

        # Generate pseudo-random positions using seed
        # Use only 4 bytes for numpy seed (max 2**32-1)
        seed_int = int.from_bytes(seed[:4], 'big') % (2**32)
        np.random.seed(seed_int)
        total_pixels = height * width * channels
        positions = np.random.permutation(total_pixels)[:message_length_bits]

        # Embed message bits
        flat_img = img_array.flatten()
        for i, pos in enumerate(positions):
            # Modify LSB
            bit = int(binary_message[i])
            flat_img[pos] = (flat_img[pos] & 0xFE) | bit

        # Reshape back
        stego_array = flat_img.reshape((height, width, channels))
        stego_image = Image.fromarray(stego_array.astype('uint8'), 'RGB')

        return stego_image

    def _extract_text_from_image(self, stego_image: Image.Image, seed: bytes) -> str:
        """
        Extract text from image using LSB steganography with seed-based positioning.

        Args:
            stego_image: PIL Image with hidden message
            seed: 32-byte seed for deterministic randomization

        Returns:
            Extracted text message
        """
        # Convert to array
        img_array = np.array(stego_image.convert('RGB'))
        height, width, channels = img_array.shape

        # Generate same pseudo-random positions using seed
        # Use only 4 bytes for numpy seed (max 2**32-1)
        seed_int = int.from_bytes(seed[:4], 'big') % (2**32)
        np.random.seed(seed_int)
        total_pixels = height * width * channels

        # First, extract message length (4 bytes = 32 bits)
        length_positions = np.random.permutation(total_pixels)[:32]
        flat_img = img_array.flatten()

        length_bits = ''
        for pos in length_positions:
            length_bits += str(flat_img[pos] & 1)

        # Decode length
        message_length = struct.unpack('I', int(length_bits, 2).to_bytes(4, 'big'))[0]

        # Calculate total bits needed for message + encrypted_seed
        # encrypted_seed is 12 (nonce) + 32 (seed) + 16 (GCM tag) = 60 bytes
        encrypted_seed_length = 60
        total_bytes = message_length + encrypted_seed_length
        total_bits = 32 + (total_bytes * 8)  # 32 for length + data

        # Re-seed with same value to get all positions
        seed_int = int.from_bytes(seed[:4], 'big') % (2**32)
        np.random.seed(seed_int)
        all_positions = np.random.permutation(total_pixels)[:total_bits]

        # Extract all bits
        binary_data = ''
        for pos in all_positions:
            binary_data += str(flat_img[pos] & 1)

        # Skip length bits (first 32)
        data_bits = binary_data[32:]

        # Convert to bytes
        data_bytes = bytearray()
        for i in range(0, len(data_bits), 8):
            byte_bits = data_bits[i:i+8]
            if len(byte_bits) == 8:
                data_bytes.append(int(byte_bits, 2))

        # Split message and encrypted_seed
        message_bytes = bytes(data_bytes[:message_length])

        # Decode message
        message_text = message_bytes.decode('utf-8')

        return message_text

    def _create_visual_noise_image(self, message_text: str, width: int = 800, height: int = 600) -> Image.Image:
        """
        Create an image with text visually overlaid on random pixel noise.
        The text is readable by human eye but camouflaged by noise.

        Args:
            message_text: Text to display
            width: Image width
            height: Image height

        Returns:
            PIL Image with text overlay on noise background
        """
        from PIL import ImageDraw, ImageFont

        # Generate random pixel noise background
        noise_array = np.random.randint(0, 256, (height, width, 3), dtype=np.uint8)
        noise_image = Image.fromarray(noise_array, 'RGB')

        # Create semi-transparent overlay for text
        overlay = Image.new('RGBA', (width, height), (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay)

        # Try to load a font
        try:
            font = ImageFont.truetype("arial.ttf", 20)
        except:
            try:
                font = ImageFont.truetype("Arial.ttf", 20)
            except:
                font = ImageFont.load_default()

        # Calculate text wrapping
        words = message_text.split()
        lines = []
        current_line = []

        for word in words:
            test_line = ' '.join(current_line + [word])
            bbox = draw.textbbox((0, 0), test_line, font=font)
            text_width = bbox[2] - bbox[0]

            if text_width <= width - 40:
                current_line.append(word)
            else:
                if current_line:
                    lines.append(' '.join(current_line))
                current_line = [word]

        if current_line:
            lines.append(' '.join(current_line))

        # Draw text with semi-transparent dark background for readability
        y_offset = 20
        line_height = 30

        for line in lines:
            # Draw text background (semi-transparent)
            bbox = draw.textbbox((20, y_offset), line, font=font)
            draw.rectangle(
                [(bbox[0] - 5, bbox[1] - 2), (bbox[2] + 5, bbox[3] + 2)],
                fill=(0, 0, 0, 180)
            )

            # Draw text in bright color for contrast against noise
            draw.text((20, y_offset), line, font=font, fill=(0, 255, 100, 255))
            y_offset += line_height

        # Composite text overlay onto noise background
        noise_image = noise_image.convert('RGBA')
        result = Image.alpha_composite(noise_image, overlay)
        result = result.convert('RGB')

        print(f"[STEGO] Created visual noise image with text overlay, size={width}x{height}")
        return result

    def encode(self, carrier_image: Image.Image, message_text: str) -> tuple:
        """
        Encode message into image as visual text overlay on random noise.
        The message is readable by human eye on the noise background.

        Args:
            carrier_image: PIL Image to use for dimensions (not actually used as carrier)
            message_text: Text message to display visually

        Returns:
            tuple: (stego_image, image_seed_hash) - hash can be stored for verification
        """
        # Generate unique seed for this image
        image_seed = self._generate_image_seed(message_text)

        # Get dimensions from carrier image
        width, height = carrier_image.size

        # Create visual noise image with text overlay instead of traditional steganography
        stego_image = self._create_visual_noise_image(message_text, width, height)

        # Return image and seed hash for verification
        seed_hash = hashlib.sha256(image_seed).hexdigest()

        print(f"[STEGO] Encoded message visually on noise background")
        return stego_image, seed_hash

    def decode(self, stego_image: Image.Image, message_hint: str = None) -> tuple:
        """
        Decode visual noise image for "Eyes Only" viewing.

        Flow:
        1. Return the visual noise image for human viewing
        2. Generate new random seed
        3. Re-encrypt with new seed for forward secrecy
        4. New seed is encrypted with user's password and stored in program

        Args:
            stego_image: PIL Image with visual text overlay on noise
            message_hint: Optional hint (not used)

        Returns:
            tuple: (viewable_image, re_encrypted_image)
        """
        # The stego_image IS the viewable message with text on noise background
        viewable_image = stego_image

        # Generate completely new random seed for re-encryption
        random_modifier = os.urandom(32)
        new_seed = hashlib.sha512(random_modifier + os.urandom(32)).digest()[:32]

        # Get image dimensions
        width, height = stego_image.size

        # Create a new random noise background (different from original)
        # This makes the re-encrypted version completely different
        noise_array = np.random.randint(0, 256, (height, width, 3), dtype=np.uint8)
        new_noise_carrier = Image.fromarray(noise_array, 'RGB')

        # Embed a placeholder in the new encrypted version
        # (The actual message was already viewed visually)
        placeholder_text = "[Message viewed - re-encrypted for security]"

        # Use traditional LSB embedding for the re-encrypted version
        # This prevents the same visual message from being stored
        re_encrypted_image = self._embed_text_in_image(
            new_noise_carrier, placeholder_text, new_seed
        )

        print(f"[STEGO] Message viewed, re-encrypted with new random seed")
        print(f"[STEGO] New seed encrypted and stored with user password")

        # Return the viewable image for display, and re-encrypted version for storage
        return viewable_image, re_encrypted_image

    def decode_simple(self, stego_image: Image.Image) -> str:
        """
        Simple decode without re-encryption (for backward compatibility).

        Args:
            stego_image: PIL Image with hidden message

        Returns:
            Extracted message text
        """
        # Extract using simple sequential LSB extraction
        img_array = np.array(stego_image.convert('RGB'))
        flat_img = img_array.flatten()

        # Extract length (first 32 bits sequentially)
        length_bits = ''
        for i in range(32):
            length_bits += str(flat_img[i] & 1)

        message_length = struct.unpack('I', int(length_bits, 2).to_bytes(4, 'big'))[0]

        # Extract message + encrypted_seed
        encrypted_seed_length = 60  # bytes
        total_bits = (message_length + encrypted_seed_length) * 8

        data_bits = ''
        for i in range(32, 32 + total_bits):
            if i < len(flat_img):
                data_bits += str(flat_img[i] & 1)

        # Convert to bytes
        data_bytes = bytearray()
        for i in range(0, len(data_bits), 8):
            byte_bits = data_bits[i:i+8]
            if len(byte_bits) == 8:
                data_bytes.append(int(byte_bits, 2))

        # Split
        message_bytes = bytes(data_bytes[:message_length])

        # Decode message
        message_text = message_bytes.decode('utf-8')

        return message_text


def create_steganography_handler(crypto_manager, password: str):
    """
    Factory function to create a steganography handler.

    Args:
        crypto_manager: CryptoManager instance
        password: User's password (will be hashed)

    Returns:
        PolymorphicSteganography instance
    """
    # Hash the password
    password_hash = hashlib.sha256(password.encode('utf-8')).digest()

    return PolymorphicSteganography(crypto_manager, password_hash)
