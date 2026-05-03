# HSM Emulator

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Tests](https://img.shields.io/badge/tests-37%20passed-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

A software emulation of a Hardware Security Module (HSM) — providing key slot management, symmetric encryption, HMAC-SHA256 signing, key wrapping, TTL/usage-limit policies, and a tamper-evident audit log.

---

## Features

- **Key store** — named slots with generate, import, delete, list operations
- **Usage policies** — per-key max-usage limits and TTL expiry
- **Symmetric encryption** — nonce-prefixed stream cipher (SHA-256 keystream)
- **HMAC-SHA256 signing & verification** — with constant-time compare
- **Key wrapping** — XOR-based wrap/unwrap (mirrors AES-WRAP concept)
- **Audit log** — every operation recorded with timestamp, slot ID, success flag

---

## Project Structure

```
61-hsm-emulator/
├── src/
│   ├── key_store.py    # KeySlot dataclass, KeyStore with slot management
│   ├── crypto_ops.py   # HSMCrypto — encrypt/decrypt/sign/verify
│   └── hsm.py          # HSM facade with policy enforcement and audit log
└── tests/
    └── test_hsm.py
```

---

## Quick Start

```python
from src.hsm import HSM

hsm = HSM()

# Generate a key
sid = hsm.generate_key("data-enc-key", size_bytes=32, ttl_seconds=3600)

# Encrypt / decrypt
ciphertext = hsm.encrypt(sid, b"sensitive data")
plaintext  = hsm.decrypt(sid, ciphertext)

# Sign / verify
sig   = hsm.sign(sid, b"important message")
valid = hsm.verify(sid, b"important message", sig)

# Wrap a key with another key
wrap_sid = hsm.generate_key("wrapping-key")
wrapped  = hsm.wrap_key(sid, wrap_sid)

# Audit trail
for entry in hsm.audit_log():
    print(f"{entry.operation:15} slot={entry.slot_id} ok={entry.success}")
```

---

## Key Policies

| Policy | Parameter | Behaviour |
|--------|-----------|-----------|
| TTL | `ttl_seconds=N` | Key expires N seconds after creation |
| Usage limit | `max_usage=N` | Key becomes unusable after N operations |
| Unlimited | `max_usage=-1` (default) | No usage restriction |

---

## Running Tests

```bash
python -m pytest tests/ -v
```

---

## References

- [PKCS#11 HSM standard](https://docs.oasis-open.org/pkcs11/pkcs11-base/v2.40/pkcs11-base-v2.40.html)
- [NIST Key Management Guidelines SP 800-57](https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final)
- [AES Key Wrap RFC 3394](https://www.rfc-editor.org/rfc/rfc3394)
