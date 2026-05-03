"""Tests for HSM emulator."""
from __future__ import annotations
import unittest
from src.hsm import HSM
from src.key_store import KeyStore, KeySlot
from src.crypto_ops import HSMCrypto


class TestKeyStore(unittest.TestCase):
    def setUp(self):
        self.ks = KeyStore()

    def test_generate_key_returns_slot_id(self):
        sid = self.ks.generate_key("k1")
        self.assertIsInstance(sid, int)
        self.assertGreater(sid, 0)

    def test_generate_key_increments_slot(self):
        s1 = self.ks.generate_key("k1")
        s2 = self.ks.generate_key("k2")
        self.assertNotEqual(s1, s2)

    def test_generate_duplicate_label_raises(self):
        self.ks.generate_key("dup")
        with self.assertRaises(ValueError):
            self.ks.generate_key("dup")

    def test_import_key(self):
        sid = self.ks.import_key("imported", b"\xAA" * 32)
        slot = self.ks.get_slot(sid)
        self.assertEqual(slot.key_material, b"\xAA" * 32)

    def test_get_slot_missing_raises(self):
        with self.assertRaises(KeyError):
            self.ks.get_slot(9999)

    def test_get_by_label(self):
        sid = self.ks.generate_key("findme")
        slot = self.ks.get_by_label("findme")
        self.assertEqual(slot.slot_id, sid)

    def test_delete_key(self):
        sid = self.ks.generate_key("todelete")
        self.ks.delete_key(sid)
        with self.assertRaises(KeyError):
            self.ks.get_slot(sid)

    def test_list_slots(self):
        s1 = self.ks.generate_key("a")
        s2 = self.ks.generate_key("b")
        slots = self.ks.list_slots()
        self.assertIn(s1, slots)
        self.assertIn(s2, slots)

    def test_wrap_unwrap_key(self):
        import secrets
        wrapping_key = secrets.token_bytes(32)
        sid = self.ks.import_key("original", b"\x01" * 32)
        wrapped = self.ks.wrap_key(sid, wrapping_key)
        new_sid = self.ks.unwrap_key(wrapped, wrapping_key, "recovered")
        recovered = self.ks.get_slot(new_sid)
        self.assertEqual(recovered.key_material, b"\x01" * 32)

    def test_key_slot_is_usable(self):
        sid = self.ks.generate_key("usable")
        slot = self.ks.get_slot(sid)
        self.assertTrue(slot.is_usable())

    def test_key_slot_max_usage(self):
        sid = self.ks.generate_key("limited", max_usage=2)
        slot = self.ks.get_slot(sid)
        slot.usage_count = 2
        self.assertFalse(slot.is_usable())

    def test_key_slot_expired(self):
        import time
        sid = self.ks.generate_key("expiring", ttl_seconds=-1)
        slot = self.ks.get_slot(sid)
        self.assertFalse(slot.is_usable())


class TestHSMCrypto(unittest.TestCase):
    def setUp(self):
        self.ks = KeyStore()
        self.crypto = HSMCrypto(self.ks)
        self.sid = self.ks.generate_key("test_key")

    def test_encrypt_produces_output(self):
        ct = self.crypto.encrypt(self.sid, b"hello world")
        self.assertGreater(len(ct), 16)

    def test_encrypt_has_nonce_prefix(self):
        ct = self.crypto.encrypt(self.sid, b"data")
        # First 16 bytes are nonce
        self.assertEqual(len(ct), 16 + 4)

    def test_encrypt_decrypt_roundtrip(self):
        plaintext = b"secret message 1234"
        ct = self.crypto.encrypt(self.sid, plaintext)
        pt = self.crypto.decrypt(self.sid, ct)
        self.assertEqual(pt, plaintext)

    def test_encrypt_different_nonce_each_time(self):
        ct1 = self.crypto.encrypt(self.sid, b"same")
        ct2 = self.crypto.encrypt(self.sid, b"same")
        # Nonces should differ → ciphertexts differ
        self.assertNotEqual(ct1, ct2)

    def test_sign_returns_32_bytes(self):
        sig = self.crypto.sign(self.sid, b"data to sign")
        self.assertEqual(len(sig), 32)

    def test_verify_valid_signature(self):
        data = b"important data"
        sig = self.crypto.sign(self.sid, data)
        self.assertTrue(self.crypto.verify(self.sid, data, sig))

    def test_verify_tampered_signature(self):
        data = b"important data"
        sig = self.crypto.sign(self.sid, data)
        bad_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        self.assertFalse(self.crypto.verify(self.sid, data, bad_sig))

    def test_verify_tampered_data(self):
        data = b"original"
        sig = self.crypto.sign(self.sid, data)
        self.assertFalse(self.crypto.verify(self.sid, b"tampered", sig))

    def test_usability_check_on_expired_key(self):
        sid = self.ks.generate_key("expired", ttl_seconds=-1)
        with self.assertRaises(PermissionError):
            self.crypto.encrypt(sid, b"test")

    def test_usability_check_on_usage_exceeded(self):
        sid = self.ks.generate_key("limited", max_usage=1)
        slot = self.ks.get_slot(sid)
        slot.usage_count = 1
        with self.assertRaises(PermissionError):
            self.crypto.encrypt(sid, b"test")


class TestHSM(unittest.TestCase):
    def setUp(self):
        self.hsm = HSM()

    def test_generate_key_returns_int(self):
        sid = self.hsm.generate_key("mykey")
        self.assertIsInstance(sid, int)

    def test_list_keys(self):
        s1 = self.hsm.generate_key("a")
        s2 = self.hsm.generate_key("b")
        keys = self.hsm.list_keys()
        self.assertIn(s1, keys)
        self.assertIn(s2, keys)

    def test_delete_key(self):
        sid = self.hsm.generate_key("del")
        self.hsm.delete_key(sid)
        self.assertNotIn(sid, self.hsm.list_keys())

    def test_import_key(self):
        sid = self.hsm.import_key("imported", b"\xBB" * 32)
        self.assertIn(sid, self.hsm.list_keys())

    def test_encrypt_decrypt(self):
        sid = self.hsm.generate_key("enc")
        ct = self.hsm.encrypt(sid, b"plaintext data")
        pt = self.hsm.decrypt(sid, ct)
        self.assertEqual(pt, b"plaintext data")

    def test_sign_verify(self):
        sid = self.hsm.generate_key("sig")
        data = b"sign this"
        sig = self.hsm.sign(sid, data)
        self.assertTrue(self.hsm.verify(sid, data, sig))

    def test_verify_wrong_signature(self):
        sid = self.hsm.generate_key("v2")
        data = b"verify this"
        sig = self.hsm.sign(sid, data)
        self.assertFalse(self.hsm.verify(sid, data, sig[:-1] + bytes([sig[-1] ^ 0x01])))

    def test_wrap_key(self):
        sid = self.hsm.generate_key("target")
        wrap_sid = self.hsm.generate_key("wrapper")
        wrapped = self.hsm.wrap_key(sid, wrap_sid)
        self.assertIsInstance(wrapped, bytes)
        self.assertGreater(len(wrapped), 0)

    def test_audit_log_records_generate(self):
        self.hsm.generate_key("audit_test")
        log = self.hsm.audit_log()
        ops = [e.operation for e in log]
        self.assertIn("generate_key", ops)

    def test_audit_log_records_encrypt(self):
        sid = self.hsm.generate_key("aenc")
        self.hsm.encrypt(sid, b"data")
        log = self.hsm.audit_log()
        ops = [e.operation for e in log]
        self.assertIn("encrypt", ops)

    def test_audit_log_records_failure(self):
        sid = self.hsm.generate_key("fail_key", ttl_seconds=-1)
        with self.assertRaises(PermissionError):
            self.hsm.encrypt(sid, b"data")
        log = self.hsm.audit_log()
        failures = [e for e in log if e.operation == "encrypt" and not e.success]
        self.assertGreater(len(failures), 0)

    def test_audit_log_immutable_copy(self):
        self.hsm.generate_key("copy_test")
        log1 = self.hsm.audit_log()
        self.hsm.generate_key("copy_test2")
        log2 = self.hsm.audit_log()
        self.assertLess(len(log1), len(log2))

    def test_generate_key_with_ttl(self):
        sid = self.hsm.generate_key("ttl_key", ttl_seconds=3600)
        ct = self.hsm.encrypt(sid, b"ok")
        pt = self.hsm.decrypt(sid, ct)
        self.assertEqual(pt, b"ok")

    def test_generate_key_expired(self):
        sid = self.hsm.generate_key("expired_key", ttl_seconds=-1)
        with self.assertRaises(PermissionError):
            self.hsm.encrypt(sid, b"fail")

    def test_multiple_keys_independent(self):
        s1 = self.hsm.generate_key("k1")
        s2 = self.hsm.generate_key("k2")
        ct1 = self.hsm.encrypt(s1, b"msg1")
        ct2 = self.hsm.encrypt(s2, b"msg2")
        self.assertEqual(self.hsm.decrypt(s1, ct1), b"msg1")
        self.assertEqual(self.hsm.decrypt(s2, ct2), b"msg2")


if __name__ == "__main__":
    unittest.main()
