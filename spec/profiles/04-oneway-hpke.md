# Profile 4: `STRIKA-ONE` (One-Way & Store-and-Forward Cryptography)

| Field | Value |
| :--- | :--- |
| **Profile ID** | `0x04` (`STRIKA-ONE`) |
| **Mandatory Suites** | `0x0401` (`STRIKA-ONE-HPKE`), `0x0402` (`STRIKA-ONE-HASH`) |
| **Target Environments** | Air-gapped transfers, encrypted email, dead-drops, async logging, cold backups without interactive handshakes |
| **Freshness Mode** | Timestamp recorded for audit; `DRIFT_WINDOW` disabled (`None`) by default for offline store-and-forward; optional `(Sender_ID, Nonce)` deduplication |

## Non-Interactive Hybrid HPKE Operation
1. Sender obtains recipient's static hybrid public key `recipient_x25519_pk(32B) || recipient_mlkem1024_pk(1568B)` verified by pinned SHA-256 fingerprint, DANE, or signed key directory.
2. Sender generates ephemeral `X25519` keypair and encapsulates via `ML-KEM-1024` against recipient's static public key; `Encap_Block = eph_x25519_pk(32) || mlkem1024_ct(1568)`.
3. Sender derives `CEK` via `STRIKA-KDF` (`HKDF-SHA-512`) and encrypts with `AES-256-GCM` (`iv(12) || ciphertext || tag(16)`, `AAD = HDR`).
4. Sender signs `M = HDR || SHA256(Encrypted_Payload)`:
   * **`0x0401` (`STRIKA-ONE-HPKE`):** `Auth_Tag = ed25519_sig(64) || mldsa87_sig(4627)` (4691 bytes). Receiver MUST verify **both** signatures at Gate 4.
   * **`0x0402` (`STRIKA-ONE-HASH`):** `Auth_Tag = slh_dsa_sha2_256s_sig(29792)` (29792 bytes, NIST FIPS 205). Zero reliance on lattice or elliptic curve assumptions for long-term authentication.

## Key Lifecycle
* Recipients rotate static encapsulation keys annually; retired private keys are stored in offline HSM/vault strictly for historical decryption.
