# CyberVault 2.0 — Security Architecture & Threat Model

## 1. System Architecture & Trust Boundaries

CyberVault operates under a **Zero-Knowledge Cloud Storage** model:

```
┌─────────────────────────────────────────────────────────────────────────┐
│ TRUSTED CLIENT BOUNDARY (Browser / Local Runtime)                       │
│  • Argon2id (64 MB, t=3, p=4) KEK derivation from Vault Passphrase      │
│  • Random 256-bit DEK generation per file version                       │
│  • Chunked AES-256-GCM encryption + AAD binding (fileId:ver:chunkIdx)   │
│  • SHA-256 Merkle Tree root & inclusion proof verification              │
│  • ML-KEM-768 (FIPS 203) encapsulation/decapsulation (@noble/post-quantum)│
│  • ML-DSA-65 (FIPS 204) envelope signing & verification                 │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ TLS / HTTPS (Ciphertext + Public Keys +
                                     │ Wrapped Envelopes + Merkle Root ONLY)
┌────────────────────────────────────▼────────────────────────────────────┐
│ UNTRUSTED SERVER & STORAGE BOUNDARY (FastAPI + PostgreSQL/SQLite + S3)  │
│  • Never receives plaintext files, plaintext DEKs, or private keys      │
│  • Stores encrypted blobs/chunks, wrapped DEKs, public keys, manifests  │
│  • Verifies chunk transport hashes, Merkle root consistency & authz     │
│  • Maintains hash-chained SecurityAuditEvents with HMAC-SHA256          │
└─────────────────────────────────────────────────────────────────────────┘
```

## 2. Cryptographic & Key Lifecycle Design

- **Key Separation**:
  - **Authentication Password**: Hashed server-side via Argon2id (`argon2-cffi`, 64 MB). Never used for file decryption.
  - **Vault Passphrase -> KEK**: Derived exclusively client-side via Argon2id (`hash-wasm`, 64 MB) with a per-version 16-byte random salt.
  - **Data Encryption Key (DEK)**: Fresh 256-bit CSPRNG key generated per file version, wrapped under KEK via AES-256-GCM with AAD.
  - **Post-Quantum Keys**: ML-KEM-768 & ML-DSA-65 private keys are encrypted at rest in `localStorage` under Argon2id + AES-256-GCM; only public keys are published to `user_public_keys`.
- **Password vs Key vs Device Recovery**:
  - **Authentication password recovery**: Standard account access reset; **does not** recover encrypted files because the server has no KEK or DEK.
  - **Cryptographic key recovery**: Requires the user's Vault Passphrase and/or exported encrypted PQC key backup JSON. If both are lost, zero-knowledge design guarantees data cannot be recovered by the server.
  - **Device recovery**: Importing the encrypted PQC key backup bundle on a new device and unlocking with the Vault Passphrase.
  - **Access revocation**: Marks `SharedFile` / `KeyEnvelope` as `revoked`, blocking future downloads. **Explicit Limitation**: Revocation cannot erase plaintext or decrypted keys already downloaded by a recipient prior to revocation. Stronger future protection requires rotating/re-encrypting a new file version with a fresh DEK for remaining authorized recipients.

## 3. Threat Model & Mitigations

| Threat | Mitigation in CyberVault 2.0 | Residual Risk / Outside Model |
| :--- | :--- | :--- |
| **Malicious Cloud Storage Provider** | Only AES-256-GCM ciphertext, random object keys, and wrapped DEKs are stored. | Provider can delete objects (availability) or analyze file sizes/timestamps. |
| **Database Compromise** | Passwords hashed with Argon2id; DEKs wrapped client-side; private keys never in DB; hash-chained audit logs detect tampering. | Attacker obtains metadata (filenames, sizes, email addresses) unless encrypted client-side. |
| **Ciphertext / Chunk Modification or Reordering** | AES-256-GCM 128-bit auth tag + AAD (`fileId:version:chunkIndex`) + SHA-256 Merkle tree root & inclusion proofs. | A malicious server rewriting *both* chunks and the stored Merkle root requires a client-anchored root for detection. |
| **Network Interception / Harvest-Now-Decrypt-Later** | ML-KEM-768 (FIPS 203) protects shared key envelopes against Shor's algorithm; AES-256-GCM provides 128-bit post-quantum security margin. | Standard TLS metadata (IPs, timing). |
| **Audit Log Tampering** | Sequential SHA-256 hash chain (`previous_hash -> event_hash`) + HMAC-SHA256 checkpoint signatures detect row edits/deletes. | A privileged admin holding `SECRET_KEY` can recompute the entire chain unless anchored externally. |
| **Compromised Client Device** | Volatile memory zeroing (`zeroBuffer`) after crypto ops. | Out of scope: malware/keyloggers on an unlocked client device can capture the passphrase or plaintext. |
| **Denial-of-Service (DoS)** | Per-IP sliding-window rate limiter (`120 req/min`), upload size caps, and expired session cleanup. | Distributed volumetric L3/L4 DDoS requires upstream WAF/CDN protection. |

*Disclaimer: CyberVault is an applied cryptography engineering project and has not undergone a formal third-party cryptographic audit.*
