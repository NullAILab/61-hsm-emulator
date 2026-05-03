"""HSM key store — manages key slots with generation, wrapping, and access control."""
from __future__ import annotations
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class KeySlot:
    label:        str
    key_material: bytes
    algorithm:    str      = "AES-256"
    usage_count:  int      = 0
    max_usage:    int      = -1   # -1 = unlimited
    created_at:   float    = field(default_factory=time.time)
    expires_at:   Optional[float] = None
    slot_id:      int      = 0

    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return time.time() > self.expires_at

    def is_usable(self) -> bool:
        if self.is_expired():
            return False
        if self.max_usage > 0 and self.usage_count >= self.max_usage:
            return False
        return True


class KeyStore:
    """In-memory HSM key store with slot management."""

    def __init__(self) -> None:
        self._slots:    Dict[int, KeySlot] = {}
        self._labels:   Dict[str, int]     = {}
        self._next_slot = 1

    def generate_key(self, label: str, size_bytes: int = 32, max_usage: int = -1,
                     ttl_seconds: float = None) -> int:
        """Generate a random key and store it. Returns slot ID."""
        if label in self._labels:
            raise ValueError(f"Key with label {label!r} already exists")
        key_material = secrets.token_bytes(size_bytes)
        slot_id = self._next_slot
        self._next_slot += 1
        expires_at = time.time() + ttl_seconds if ttl_seconds else None
        slot = KeySlot(
            label=label,
            key_material=key_material,
            max_usage=max_usage,
            expires_at=expires_at,
            slot_id=slot_id,
        )
        self._slots[slot_id] = slot
        self._labels[label]  = slot_id
        return slot_id

    def import_key(self, label: str, key_material: bytes) -> int:
        """Import existing key material."""
        if label in self._labels:
            raise ValueError(f"Key {label!r} already exists")
        slot_id = self._next_slot
        self._next_slot += 1
        slot = KeySlot(label=label, key_material=key_material, slot_id=slot_id)
        self._slots[slot_id] = slot
        self._labels[label]  = slot_id
        return slot_id

    def get_slot(self, slot_id: int) -> KeySlot:
        if slot_id not in self._slots:
            raise KeyError(f"Slot {slot_id} not found")
        return self._slots[slot_id]

    def get_by_label(self, label: str) -> KeySlot:
        if label not in self._labels:
            raise KeyError(f"No key with label {label!r}")
        return self.get_slot(self._labels[label])

    def delete_key(self, slot_id: int) -> None:
        slot = self.get_slot(slot_id)
        del self._labels[slot.label]
        del self._slots[slot_id]

    def wrap_key(self, slot_id: int, wrapping_key: bytes) -> bytes:
        """XOR-wrap key (educational — real HSMs use AES-WRAP)."""
        slot = self.get_slot(slot_id)
        data = slot.key_material
        # Expand/truncate wrapping key to match data length
        kw = (wrapping_key * (len(data) // len(wrapping_key) + 1))[:len(data)]
        return bytes(a ^ b for a, b in zip(data, kw))

    def unwrap_key(self, wrapped: bytes, wrapping_key: bytes, label: str) -> int:
        """Unwrap and import a wrapped key."""
        kw = (wrapping_key * (len(wrapped) // len(wrapping_key) + 1))[:len(wrapped)]
        key_material = bytes(a ^ b for a, b in zip(wrapped, kw))
        return self.import_key(label, key_material)

    def list_slots(self) -> List[int]:
        return list(self._slots.keys())
