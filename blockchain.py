"""
Message Blockchain for packet verification and replay prevention
"""
import hashlib
import json
import time
from typing import Optional, Dict

class MessageBlockchain:
    """Lightweight blockchain for tracking message packets and preventing replays."""

    def __init__(self):
        self.chain = []
        self.packet_registry = {}  # hash -> packet info

        # Create genesis block
        self._create_genesis_block()

    def _create_genesis_block(self):
        """Create the first block in the chain."""
        genesis_block = {
            'index': 0,
            'timestamp': time.time(),
            'data': 'Genesis Block',
            'previous_hash': '0',
            'hash': self._hash_block(0, time.time(), 'Genesis Block', '0')
        }
        self.chain.append(genesis_block)

    def _hash_block(self, index, timestamp, data, previous_hash):
        """Generate hash for a block."""
        block_string = f"{index}{timestamp}{data}{previous_hash}"
        return hashlib.sha256(block_string.encode()).hexdigest()

    def add_packet(self, packet_hash: str, sender_id: str, receiver_id: str, metadata: dict = None):
        """Add a packet to the blockchain."""
        index = len(self.chain)
        timestamp = time.time()
        previous_hash = self.chain[-1]['hash']

        data = {
            'packet_hash': packet_hash,
            'sender_id': sender_id,
            'receiver_id': receiver_id,
            'metadata': metadata or {}
        }

        block_hash = self._hash_block(index, timestamp, json.dumps(data), previous_hash)

        block = {
            'index': index,
            'timestamp': timestamp,
            'data': data,
            'previous_hash': previous_hash,
            'hash': block_hash
        }

        self.chain.append(block)
        self.packet_registry[packet_hash] = {
            'block_index': index,
            'sender_id': sender_id,
            'receiver_id': receiver_id,
            'timestamp': timestamp
        }

        return block

    def has_packet(self, packet_hash: str) -> bool:
        """Check if packet hash exists in blockchain (replay detection)."""
        return packet_hash in self.packet_registry

    def get_packet_info(self, packet_hash: str) -> Optional[Dict]:
        """Get information about a packet."""
        return self.packet_registry.get(packet_hash)

    def verify_chain(self) -> bool:
        """Verify the integrity of the blockchain."""
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i-1]

            # Check if previous hash matches
            if current['previous_hash'] != previous['hash']:
                return False

            # Recalculate hash
            if isinstance(current['data'], dict):
                data_str = json.dumps(current['data'])
            else:
                data_str = str(current['data'])

            recalc_hash = self._hash_block(
                current['index'],
                current['timestamp'],
                data_str,
                current['previous_hash']
            )

            if current['hash'] != recalc_hash:
                return False

        return True

    def get_chain_length(self) -> int:
        """Get the current length of the blockchain."""
        return len(self.chain)

    def get_latest_block(self) -> dict:
        """Get the most recent block."""
        return self.chain[-1]
