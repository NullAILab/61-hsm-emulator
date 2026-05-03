"""HSM cryptographic operations — encrypt/decrypt/sign/verify."""
from __future__ import annotations
import hashlib
import hmac
import os
from typing import Tuple

from .key_store import KeyStore


class HSMCrypto:
    """Cryptographic operations backed by the HSM key store."""

    def __init__(self, key_store: KeyStore) -> None:
        self._ks = key_store

    def encrypt(self, slot_id: int, plaintext: bytes) -> bytes:
        """
        XOR-stream encrypt with key (educational).
        Format: 16-byte nonce || ciphertext
        """
        slot = self._ks.get_slot(slot_id)
        if not slot.is_usable():
            raise PermissionError(f"Key slot {slot_id} is not usable (expired or usage exceeded)")
        slot.usage_count += 1
        nonce = os.urandom(16)
        # Derive stream by hashing (key || nonce || counter)
        ct = bytearray(len(plaintext))
        for i, byte in enumerate(plaintext):
            counter = i.to_bytes(4, "big")
            stream_byte = hashlib.sha256(slot.key_material + nonce + counter).digest()[0]
            ct[i] = byte ^ stream_byte
        return nonce + bytes(ct)

    def decrypt(self, slot_id: int, ciphertext: bytes) -> bytes:
        """Decrypt ciphertext produced by encrypt()."""
        slot = self._ks.get_slot(slot_id)
        if not slot.is_usable():
            raise PermissionError(f"Key slot {slot_id} is not usable")
        slot.usage_count += 1
        nonce = ciphertext[:16]
        ct    = ciphertext[16:]
        pt = bytearray(len(ct))
        for i, byte in enumerate(ct):
            counter = i.to_bytes(4, "big")
            stream_byte = hashlib.sha256(slot.key_material + nonce + counter).digest()[0]
            pt[i] = byte ^ stream_byte
        return bytes(pt)

    def sign(self, slot_id: int, data: bytes) -> bytes:
        """HMAC-SHA256 signature."""
        slot = self._ks.get_slot(slot_id)
        if not slot.is_usable():
            raise PermissionError(f"Key slot {slot_id} is not usable")
        slot.usage_count += 1
        return hmac.new(slot.key_material, data, hashlib.sha256).digest()

    def verify(self, slot_id: int, data: bytes, signature: bytes) -> bool:
        """Verify HMAC-SHA256 signature."""
        expected = self.sign(slot_id, data)
        # Decrement usage count to not count verification as extra use
        slot = self._ks.get_slot(slot_id)
        slot.usage_count -= 1
        return hmac.compare_digest(expected, signature)
