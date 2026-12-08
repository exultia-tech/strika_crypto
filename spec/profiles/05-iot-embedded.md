# Profile 5: `STRIKA-IOT` (Constrained IoT & Embedded Systems)

| Field | Value |
| :--- | :--- |
| **Profile ID** | `0x05` (`STRIKA-IOT`) |
| **Mandatory Suite** | `0x0501` (`STRIKA-IOT-SYM`) |
| **Target Environments** | ESP32, ARM Cortex-M, PoE sensors, SCADA / industrial controllers (`< 4 KB` RAM crypto footprint) |
| **Freshness Mode** | Strict 64-bit monotonic counter (`Timestamp_Or_Counter >= 1`) in NVS/EEPROM |

## Symmetric Ratchet & Wire Framing
* **Trust Bootstrap:** Unique 256-bit `K_dev` stored in eFuse / flash encryption / ATECC608 / TPM, derived server-side from `K_MASTER` per `(Key_Epoch, Sender_ID)`. `K_MASTER` is never deployed to devices.
* **No Asymmetric Encapsulation:** `Encap_Len = 0`, `Encap_Block = b""`.
* **Per-Message Keys & Ratcheting:**
  * `PRK_msg = HKDF-Extract-SHA256(salt=SHA256(HDR), IKM=K_n)`
  * `CEK_n = HKDF-Expand-SHA256(PRK_msg, "STRIKA-v1-IOT-CEK" || 0x0501, 32)`
  * `K_mac_n = HKDF-Expand-SHA256(PRK_msg, "STRIKA-v1-IOT-MAC" || 0x0501, 32)`
  * `K_{n+1} = HKDF-Expand-SHA256(PRK=K_n, info="STRIKA-IOT-RATCHET" || uint64_be(Counter), 32)`
* **Cipher & Integrity:** `Encrypted_Payload = iv(12) || ChaCha20-Poly1305(CEK_n, iv, plaintext, aad=HDR)`, `Auth_Tag = HMAC-SHA256(K_mac_n, HDR || SHA256(Encrypted_Payload))`.
* **Memory Zeroization:** `K_n`, `PRK_msg`, `CEK_n`, and `K_mac_n` MUST be explicitly zeroized immediately after use (`zeroize` crate in `core/rust`).
* **Anti-Desync Skip Window:** Receiver may advance a temporary candidate key up to `MAX_SKIP` (default `64`) counters without mutating persistent state; commit occurs **only** after Gate 4 succeeds.
