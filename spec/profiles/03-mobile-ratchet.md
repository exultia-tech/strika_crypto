# Profile 3: `STRIKA-MOB` (Mobile & Intermittent Devices)

| Field | Value |
| :--- | :--- |
| **Profile ID** | `0x03` (`STRIKA-MOB`) |
| **Mandatory Suite** | `0x0301` (`STRIKA-MOB-RATCHET`) |
| **Target Environments** | iOS/Android clients, field laptops, offline-first sync over hostile or intermittent networks |
| **Freshness Mode** | UTC Unix seconds (`±300s` online) + ratcheted session state |

## Conformance Requirements
* **Key Exchange & Bulk Cipher:** `X25519 + ML-KEM-768` hybrid combiner (`STRIKA-KDF`) + `ChaCha20-Poly1305` (optimal constant-time software performance on ARM without AES-NI).
* **Trust Bootstrap:** Device identity bound to hardware enclave (Apple Secure Enclave / Android StrongBox) paired with 32-byte SHA-256 SPKI pinning or OPAQUE (PAKE) onboarding.
* **Session Security:** Post-Quantum Extended Diffie-Hellman (PQXDH) + Double Ratchet providing per-message forward secrecy and post-compromise healing.
* **Key Lifecycle:** Per-message symmetric ratchet; full asymmetric PQ ratchet every 50 messages or 24 hours.
