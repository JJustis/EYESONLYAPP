"""
Threat Intelligence Blockchain
Maintains a distributed ledger of message hashes for automatic threat protection.
Malicious payload hashes are shared across the network to protect all users.
"""

import hashlib
import json
import time
from typing import List, Dict, Optional
from pathlib import Path
import pickle

class ThreatBlock:
    """Represents a block in the threat intelligence blockchain."""

    def __init__(self, index: int, threat_hashes: List[Dict], previous_hash: str, timestamp: float = None):
        self.index = index
        self.threat_hashes = threat_hashes  # List of malicious payload hashes
        self.previous_hash = previous_hash
        self.timestamp = timestamp or time.time()
        self.nonce = 0
        self.hash = self.calculate_hash()

    def calculate_hash(self) -> str:
        """Calculate the hash of the block."""
        block_string = json.dumps({
            "index": self.index,
            "threat_hashes": self.threat_hashes,
            "previous_hash": self.previous_hash,
            "timestamp": self.timestamp,
            "nonce": self.nonce
        }, sort_keys=True)
        return hashlib.sha256(block_string.encode()).hexdigest()

    def mine_block(self, difficulty: int = 2):
        """Mine the block with proof-of-work."""
        target = "0" * difficulty
        while self.hash[:difficulty] != target:
            self.nonce += 1
            self.hash = self.calculate_hash()


class ThreatBlockchain:
    """
    Threat Intelligence Blockchain
    Tracks malicious message hashes for automatic protection across the network.
    """

    def __init__(self, storage_path: str = None):
        self.chain: List[ThreatBlock] = []
        self.pending_threats: List[Dict] = []
        self.threat_registry: set = set()  # Fast lookup for threat hashes
        self.storage_path = storage_path or "threat_blockchain.dat"

        # Load existing blockchain or create genesis
        self._load_or_create()

    def _load_or_create(self):
        """Load blockchain from disk or create genesis block."""
        if Path(self.storage_path).exists():
            self._load_from_disk()
        else:
            self._create_genesis_block()

    def _create_genesis_block(self):
        """Create the first block in the chain."""
        genesis_block = ThreatBlock(0, [], "0")
        genesis_block.mine_block(difficulty=2)
        self.chain.append(genesis_block)
        self._save_to_disk()

    def _save_to_disk(self):
        """Save blockchain to disk."""
        try:
            with open(self.storage_path, 'wb') as f:
                pickle.dump({
                    'chain': self.chain,
                    'threat_registry': self.threat_registry
                }, f)
        except Exception as e:
            print(f"Error saving blockchain: {e}")

    def _load_from_disk(self):
        """Load blockchain from disk."""
        try:
            with open(self.storage_path, 'rb') as f:
                data = pickle.load(f)
                self.chain = data.get('chain', [])
                self.threat_registry = data.get('threat_registry', set())
        except Exception as e:
            print(f"Error loading blockchain: {e}")
            self._create_genesis_block()

    def get_latest_block(self) -> ThreatBlock:
        """Return the most recent block."""
        return self.chain[-1]

    def add_threat(self, message_hash: str, threat_type: str, severity: str, source: str = "local") -> bool:
        """
        Add a malicious message hash to the blockchain.

        Args:
            message_hash: Hash of the malicious message
            threat_type: Type of threat (virus, malware, phishing, etc.)
            severity: Threat severity (low, medium, high, critical)
            source: Source of threat detection (local, peer, network)

        Returns:
            True if added successfully, False if already exists
        """
        # Check if already in registry
        if message_hash in self.threat_registry:
            return False

        # Add to pending threats
        threat_entry = {
            'hash': message_hash,
            'type': threat_type,
            'severity': severity,
            'source': source,
            'timestamp': time.time(),
            'reported_by': 'client'
        }
        self.pending_threats.append(threat_entry)

        # Mine new block (in production, this would happen periodically)
        self._mine_pending_threats()

        # Add to registry for fast lookup
        self.threat_registry.add(message_hash)

        return True

    def _mine_pending_threats(self):
        """Create a new block with all pending threats."""
        if not self.pending_threats:
            return

        new_block = ThreatBlock(
            index=len(self.chain),
            threat_hashes=self.pending_threats.copy(),
            previous_hash=self.get_latest_block().hash
        )
        new_block.mine_block(difficulty=2)
        self.chain.append(new_block)

        # Clear pending and save
        self.pending_threats = []
        self._save_to_disk()

    def is_threat(self, message_hash: str) -> Optional[Dict]:
        """
        Check if a message hash is a known threat.

        Args:
            message_hash: Hash to check

        Returns:
            Threat information dict if found, None otherwise
        """
        if message_hash not in self.threat_registry:
            return None

        # Find the threat details in the blockchain
        for block in self.chain:
            for threat in block.threat_hashes:
                if threat['hash'] == message_hash:
                    return threat

        return None

    def get_all_threats(self) -> List[Dict]:
        """Get all threats from the blockchain."""
        threats = []
        for block in self.chain[1:]:  # Skip genesis
            threats.extend(block.threat_hashes)
        return threats

    def get_threat_stats(self) -> Dict:
        """Get threat statistics."""
        threats = self.get_all_threats()

        stats = {
            'total_threats': len(threats),
            'by_type': {},
            'by_severity': {},
            'recent_threats': threats[-10:] if threats else []
        }

        for threat in threats:
            # Count by type
            threat_type = threat.get('type', 'unknown')
            stats['by_type'][threat_type] = stats['by_type'].get(threat_type, 0) + 1

            # Count by severity
            severity = threat.get('severity', 'unknown')
            stats['by_severity'][severity] = stats['by_severity'].get(severity, 0) + 1

        return stats

    def validate_chain(self) -> bool:
        """Validate the entire blockchain to ensure integrity."""
        for i in range(1, len(self.chain)):
            current_block = self.chain[i]
            previous_block = self.chain[i - 1]

            # Verify current block's hash
            if current_block.hash != current_block.calculate_hash():
                return False

            # Verify link to previous block
            if current_block.previous_hash != previous_block.hash:
                return False

        return True

    def export_threats(self, filepath: str):
        """Export threats to JSON file for sharing."""
        threats = self.get_all_threats()
        with open(filepath, 'w') as f:
            json.dump(threats, f, indent=2)

    def import_threats(self, filepath: str) -> int:
        """
        Import threats from JSON file (from other peers).
        Returns number of new threats added.
        """
        try:
            with open(filepath, 'r') as f:
                threats = json.load(f)

            new_count = 0
            for threat in threats:
                if self.add_threat(
                    threat['hash'],
                    threat.get('type', 'unknown'),
                    threat.get('severity', 'medium'),
                    source='peer'
                ):
                    new_count += 1

            return new_count
        except Exception as e:
            print(f"Error importing threats: {e}")
            return 0

    def get_chain_size(self) -> int:
        """Return the number of blocks in the chain."""
        return len(self.chain)

    def get_block_by_index(self, index: int) -> Optional[ThreatBlock]:
        """Get a specific block by index."""
        if 0 <= index < len(self.chain):
            return self.chain[index]
        return None
