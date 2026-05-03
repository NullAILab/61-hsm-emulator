"""HSM top-level class — policy enforcement and audit log."""
from __future__ import annotations
import time
from dataclasses import dataclass, field
from typing import List, Optional
from .key_store import KeyStore
from .crypto_ops import HSMCrypto


@dataclass
class AuditEntry:
    timestamp: float
    operation: str
    slot_id:   int
    success:   bool
    detail:    str = ""


class HSM:
    """Hardware Security Module emulator."""

    def __init__(self) -> None:
        self._store  = KeyStore()
        self._crypto = HSMCrypto(self._store)
        self._audit:  List[AuditEntry] = []

    def _log(self, op: str, slot_id: int, success: bool, detail: str = "") -> None:
        self._audit.append(AuditEntry(
            timestamp=time.time(), operation=op,
            slot_id=slot_id, success=success, detail=detail,
        ))

    # ── Key management ────────────────────────────────────────────────────────

    def generate_key(self, label: str, size_bytes: int = 32,
                     max_usage: int = -1, ttl_seconds: float = None) -> int:
        slot_id = self._store.generate_key(label, size_bytes, max_usage, ttl_seconds)
        self._log("generate_key", slot_id, True, f"label={label!r}")
        return slot_id

    def import_key(self, label: str, key_material: bytes) -> int:
        slot_id = self._store.import_key(label, key_material)
        self._log("import_key", slot_id, True, f"label={label!r}")
        return slot_id

    def delete_key(self, slot_id: int) -> None:
        self._store.delete_key(slot_id)
        self._log("delete_key", slot_id, True)

    def wrap_key(self, slot_id: int, wrapping_slot_id: int) -> bytes:
        wrapping_key = self._store.get_slot(wrapping_slot_id).key_material
        wrapped = self._store.wrap_key(slot_id, wrapping_key)
        self._log("wrap_key", slot_id, True)
        return wrapped

    def list_keys(self) -> List[int]:
        return self._store.list_slots()

    # ── Crypto operations ─────────────────────────────────────────────────────

    def encrypt(self, slot_id: int, plaintext: bytes) -> bytes:
        try:
            ct = self._crypto.encrypt(slot_id, plaintext)
            self._log("encrypt", slot_id, True)
            return ct
        except Exception as e:
            self._log("encrypt", slot_id, False, str(e))
            raise

    def decrypt(self, slot_id: int, ciphertext: bytes) -> bytes:
        try:
            pt = self._crypto.decrypt(slot_id, ciphertext)
            self._log("decrypt", slot_id, True)
            return pt
        except Exception as e:
            self._log("decrypt", slot_id, False, str(e))
            raise

    def sign(self, slot_id: int, data: bytes) -> bytes:
        try:
            sig = self._crypto.sign(slot_id, data)
            self._log("sign", slot_id, True)
            return sig
        except Exception as e:
            self._log("sign", slot_id, False, str(e))
            raise

    def verify(self, slot_id: int, data: bytes, signature: bytes) -> bool:
        result = self._crypto.verify(slot_id, data, signature)
        self._log("verify", slot_id, result)
        return result

    # ── Audit ─────────────────────────────────────────────────────────────────

    def audit_log(self) -> List[AuditEntry]:
        return list(self._audit)
