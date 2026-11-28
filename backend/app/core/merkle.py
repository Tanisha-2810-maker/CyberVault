import hashlib
from typing import List, Dict


def _hash_leaf(leaf_hex: str) -> bytes:
    """Domain-separated leaf hash: SHA256(0x00 || leaf_bytes) to prevent second-preimage attacks."""
    raw = bytes.fromhex(leaf_hex)
    return hashlib.sha256(b"\x00" + raw).digest()


def _hash_node(left: bytes, right: bytes) -> bytes:
    """Domain-separated internal node hash: SHA256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def compute_merkle_root(leaf_hashes: List[str]) -> str:
    """
    Compute the SHA-256 Merkle root from an ordered list of hex-encoded chunk hashes.
    If the number of nodes at a level is odd, the last node is duplicated (Bitcoin/RFC-style).
    """
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()

    level: List[bytes] = [_hash_leaf(h) for h in leaf_hashes]
    while len(level) > 1:
        next_level: List[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(_hash_node(left, right))
        level = next_level

    return level[0].hex()


def generate_inclusion_proof(leaf_hashes: List[str], index: int) -> List[Dict[str, str]]:
    """
    Generate a Merkle inclusion proof for the chunk at `index`.
    Returns a list of sibling nodes: [{"position": "left"|"right", "hash": "<hex>"}].
    """
    if not leaf_hashes or index < 0 or index >= len(leaf_hashes):
        raise ValueError(f"Chunk index {index} out of range for {len(leaf_hashes)} leaves")

    proof: List[Dict[str, str]] = []
    level: List[bytes] = [_hash_leaf(h) for h in leaf_hashes]
    idx = index

    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])

        if idx % 2 == 0:
            sibling_idx = idx + 1
            position = "right"
        else:
            sibling_idx = idx - 1
            position = "left"

        proof.append({
            "position": position,
            "hash": level[sibling_idx].hex(),
        })

        next_level: List[bytes] = []
        for i in range(0, len(level), 2):
            next_level.append(_hash_node(level[i], level[i + 1]))
        level = next_level
        idx //= 2

    return proof


def verify_inclusion_proof(
    leaf_hash: str,
    index: int,
    proof: List[Dict[str, str]],
    expected_root: str,
) -> bool:
    """
    Verify a Merkle inclusion proof against an expected Merkle root.
    """
    try:
        current = _hash_leaf(leaf_hash)
        for step in proof:
            sibling = bytes.fromhex(step["hash"])
            pos = step["position"]
            if pos == "right":
                current = _hash_node(current, sibling)
            elif pos == "left":
                current = _hash_node(sibling, current)
            else:
                return False
        return current.hex().lower() == expected_root.lower()
    except Exception:
        return False
