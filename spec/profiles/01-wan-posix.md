# Profile 1: `STRIKA-WAN` (Internal / Private WAN & Legacy POSIX)

| Field | Value |
| :--- | :--- |
| **Profile ID** | `0x01` (`STRIKA-WAN`) |
| **Mandatory Suites** | `0x0101` (`STRIKA-WAN-HYBRID`), `0x0102` (`STRIKA-WAN-LEGACY`) |
| **Target Environments** | Enterprise telemetry, internal APIs, heterogeneous UNIX (HP-UX, AIX, Solaris) and Linux fleets |
| **Freshness Mode** | UTC Unix seconds, default drift window `±300s` + `(Sender_ID, Nonce)` replay cache |

## Suite Conformance
* **`0x0101` (`STRIKA-WAN-HYBRID`):** Modern hosts encapsulate ephemeral `X25519` + `ML-KEM-1024` against the collector's static hybrid `PAYLOAD_KEY`, derive `CEK` via `STRIKA-KDF` (`HKDF-SHA-512`), encrypt with `AES-256-GCM` (`AAD = HDR`), and authenticate externally with per-device `HMAC-SHA256(K_mac_dev, M)`.
* **`0x0102` (`STRIKA-WAN-LEGACY`):** Legacy POSIX hosts (OpenSSL 1.1.1+, `/bin/sh`) generate 32-byte random `R_eph` in `Encap_Block`, derive `CEK` via `HKDF-SHA-256(salt=SHA256(HDR), IKM=K_enc_dev || R_eph, info="STRIKA-v1-LEGACY-CEK" || 0x0102)`, encrypt with `AES-256-CBC` (PKCS#7, 16-byte random IV prepended), and apply Encrypt-then-MAC `HMAC-SHA256(K_mac_dev, M)`.

## Operational & Key Isolation Rules
* `K_MASTER` MUST NEVER leave the collector/KMS. Hosts receive only pre-derived `(K_mac_dev, K_enc_dev)` for active `Key_Epoch`.
* Gate 3 policy MUST pin modern hosts to `0x0101` and reject `0x0102` downgrade attempts.
* Dual-epoch acceptance (90–180 day rotation) enables zero-downtime key rollover.
* Transport layer: TLS 1.3 (`X25519MLKEM768`) or isolated forward-secret AEAD TLS 1.2 lane (no static RSA, no CBC).
