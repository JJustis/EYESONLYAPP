import hashlib

def get_next_port(shared_secret: bytes, counter: int) -> int:
    """
    Deterministically generates a new port number based on a shared secret and a counter.
    This logic is adapted from the user's provided script for generating a sequence
    from a hash.

    Args:
        shared_secret: The secret key shared between the client and server.
        counter: A counter that increments for each port roll.

    Returns:
        A new port number in the user-space range (10000-19999).
    """
    # Create a deterministic payload to hash
    payload = shared_secret + str(counter).encode()

    # Hash the payload
    payload_hash = hashlib.sha256(payload).digest()

    # Use the first 2 bytes of the hash to generate a port number.
    # This provides 65536 possibilities. We'll modulus it into a smaller range.
    port_offset = int.from_bytes(payload_hash[:2], 'big')
    
    # Generate a port in a high, user-space range to avoid conflicts.
    # 10000-19999 gives us 10000 available ports.
    new_port = 10000 + (port_offset % 10000)
    
    return new_port
