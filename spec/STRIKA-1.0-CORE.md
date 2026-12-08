# STRIKA-1.0 Core Normative Specification (`STRIKA-1.0-CORE`)

This document defines the byte-exact binary wire framing, key derivation schedules, suite sub-framing, HTTP header mapping, and 5-Gate verification state machine for **STRIKA-1.0**. All cross-language implementations (Python, Rust, POSIX `/bin/sh`, and third-party implementations) MUST conform identically to the rules below so that `vectors/*.json` pass bit-for-bit.

---

## 1. Binary Envelope Framing (Big-Endian)

All multi-byte integer fields are encoded in unsigned network byte order (big-endian).

| Offset | Size (Bytes) | Field | Type | Constraints |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `4` | `Magic` | ASCII bytes | MUST equal `0x53 0x54 0x52 0x4B` (`"STRK"`). |
| `4` | `1` | `Version` | `uint8` | MUST equal `0x01`. |
| `5` | `1` | `Profile_ID` | `uint8` | MUST be in `0x01..0x06` and match `Suite_ID`'s canonical profile. |
| `6` | `2` | `Suite_ID` | `uint16` | Registered 16-bit codepoint from `spec/SUITE_REGISTRY.json`. |
| `8` | `4` | `Key_Epoch` | `uint32` | Monotonic key epoch identifier. |
| `12` | `8` | `Timestamp_Or_Counter` | `uint64` | UTC Unix seconds (Profiles 1–4, 6) or strict monotonic counter `>= 1` (Profile 5). |
| `20` | `16` | `Nonce` | `bytes[16]` | 128-bit CSPRNG value unique per `(Sender_ID, Nonce)`. |
| `36` | `2` | `Sender_ID_Len` | `uint16` | Length `L_s` of `Sender_ID` in bytes (`1 <= L_s <= 255`). |
| `38` | `L_s` | `Sender_ID` | UTF-8 | Canonical sender/device identifier (no NUL bytes, no leading/trailing ASCII control chars). |
| `38 + L_s` | `2` | `Encap_Len` | `uint16` | Length `L_e` of `Encap_Block` in bytes (MUST match suite specification). |
| `40 + L_s` | `L_e` | `Encap_Block` | `bytes[L_e]` | Suite-specific key encapsulation / ephemeral material. |
| `40 + L_s + L_e` | `4` | `Payload_Len` | `uint32` | Length `L_p` of `Encrypted_Payload` (`L_p <= MAX_POLICY_BYTES`). |
| `44 + L_s + L_e` | `L_p` | `Encrypted_Payload` | `bytes[L_p]` | Suite-specific `IV || Ciphertext [|| AEAD_Tag]`. |
| `44 + L_s + L_e + L_p` | `2` | `Auth_Tag_Len` | `uint16` | Length `L_a` of `Auth_Tag` (MUST match suite specification). |
| `46 + L_s + L_e + L_p` | `L_a` | `Auth_Tag` | `bytes[L_a]` | Outer MAC or detached PQ/hybrid signature over `M`. |

### 1.1 Authenticated Header (`HDR`)
`HDR` is the exact contiguous byte slice:

```text
HDR = Envelope[0 .. (40 + Sender_ID_Len + Encap_Len)]
```

Parsers MUST reject any envelope with:
* Truncated fields (`len(raw)` smaller than required at any offset).
* Trailing bytes (`len(raw) != 46 + L_s + L_e + L_p + L_a`).
* `Sender_ID_Len == 0` or invalid UTF-8 in `Sender_ID`.
* `Payload_Len > MAX_POLICY_BYTES` (enforced immediately at Gate 1 before buffering or copying payload).

### 1.2 HTTP/API 1:1 Header Mapping
For REST profiles (`STRIKA-WAN`, `STRIKA-WEB`):
* `X-STRIKA-Version`: decimal string (e.g., `"1"`)
* `X-STRIKA-Profile`: decimal string (`"1"`..`"6"`)
* `X-STRIKA-Suite`: lowercase `0x`-prefixed 4-hex-digit string (e.g., `"0x0101"`, `"0x0102"`)
* `X-STRIKA-Epoch`: unsigned decimal integer (`Key_Epoch`)
* `X-STRIKA-Timestamp`: unsigned decimal integer (`Timestamp_Or_Counter`)
* `X-STRIKA-Nonce`: 32-char lowercase hex string (`Nonce`)
* `X-STRIKA-Sender`: UTF-8 `Sender_ID`
* `X-STRIKA-Encap`: lowercase hex string (`Encap_Block`, omitted or empty if `Encap_Len == 0`)
* `X-STRIKA-Signature`: lowercase hex string (`Auth_Tag`)
* HTTP Request Body (`Content-Type: application/octet-stream`): exact `Encrypted_Payload` bytes.

Receivers reconstruct the canonical binary `HDR` deterministically from the headers and run the identical 5-Gate state machine.

---

## 2. Canonical Outer Authentication Input (`M`)

Before Gate 5 decryption is ever invoked, Gate 4 authenticates:

```text
M = HDR || SHA256(Encrypted_Payload)
```

Because `SHA-256` commits to both the exact content and exact byte length of `Encrypted_Payload`, `M` cryptographically binds `HDR`, `Payload_Len`, `IV`, ciphertext, and any inner AEAD tag.

---

## 3. Normative Key Derivation Schedules

All HKDF invocations strictly follow **RFC 5869** (`HKDF-Extract` + `HKDF-Expand`). Raw XOR secret combination is **strictly forbidden**.

### 3.1 Hybrid Post-Quantum Combiner (`STRIKA-KDF`) — Suites `0x0101`, `0x0401`, `0x0402`

```text
IKM  = ss_classical (32B) || ss_PQ (32B) || pk_classical (32B) || pk_PQ (1568B for ML-KEM-1024; 1184B for ML-KEM-768)
salt = SHA512(HDR)
PRK  = HKDF-Extract-SHA512(salt, IKM)
CEK  = HKDF-Expand-SHA512(PRK, "STRIKA-v1-CEK" || uint16_be(Suite_ID), 32)
```

* `pk_classical` and `pk_PQ` are the **recipient's raw encapsulation public keys** (`X25519` 32B and `ML-KEM-1024` 1568B / `ML-KEM-768` 1184B).
* Because `Encap_Block = eph_x25519_pk || mlkem_ct` is embedded inside `HDR`, `salt = SHA512(HDR)` binds both the ephemeral classical key and the PQ ciphertext into `PRK` (IND-CCA2 hybrid combiner binding).

### 3.2 Server-Side Per-Device Key Derivation — Suites `0x0101`, `0x0102`, `0x0501`

Executed **exclusively** on the collector/KMS. `K_MASTER` (32+ bytes) MUST NEVER leave the server.

```text
PRK_epoch = HKDF-Extract-SHA512(salt = uint32_be(Key_Epoch), IKM = K_MASTER)
K_mac_dev = HKDF-Expand-SHA512(PRK_epoch, "STRIKA-v1-MAC" || utf8(Sender_ID), 32)
K_enc_dev = HKDF-Expand-SHA512(PRK_epoch, "STRIKA-v1-ENC" || utf8(Sender_ID), 32)
```

For Profile 5 (`STRIKA-IOT`, `0x0501`), the initial per-device secret `K_dev` provisioned to the microcontroller is `K_enc_dev` (or a factory-burned 32-byte unique secret indexed by `(Sender_ID, Key_Epoch)` on the collector).

### 3.3 Profile 1B Legacy POSIX Ephemeral Key Mixing — Suite `0x0102`

Designed for zero-dependency interoperability with POSIX `/bin/sh` + OpenSSL 1.1.1+ CLI using standard RFC 5869 `HKDF-SHA-256`:

```text
Encap_Block = R_eph (32B CSPRNG)
salt        = SHA256(HDR)
PRK         = HKDF-Extract-SHA256(salt, IKM = K_enc_dev || R_eph)
CEK         = HKDF-Expand-SHA256(PRK, "STRIKA-v1-LEGACY-CEK" || uint16_be(0x0102), 32)
```

* Note: Since `L = 32` equals one SHA-256 output block, `HKDF-Extract` is `HMAC-SHA256(key=SHA256(HDR), msg=K_enc_dev || R_eph)` and `HKDF-Expand` is `HMAC-SHA256(key=PRK, msg="STRIKA-v1-LEGACY-CEK" || 0x0102 || 0x01)`.
* Bulk encryption: `Encrypted_Payload = iv_16B || AES-256-CBC-PKCS7(key=CEK, iv=iv_16B, plaintext)`.
* Outer MAC (Encrypt-then-MAC): `Auth_Tag = HMAC-SHA256(K_mac_dev, HDR || SHA256(Encrypted_Payload))` (32B).

### 3.4 Profile 5 Constrained IoT Symmetric Ratchet — Suite `0x0501`

Given current device state `(K_n, Counter)` where `Counter >= 1` (`uint64` big-endian):

```text
# 1. Domain-separated per-message keys (bound to HDR including Counter & Nonce)
PRK_msg = HKDF-Extract-SHA256(salt = SHA256(HDR), IKM = K_n)
CEK_n   = HKDF-Expand-SHA256(PRK_msg, "STRIKA-v1-IOT-CEK" || uint16_be(0x0501), 32)
K_mac_n = HKDF-Expand-SHA256(PRK_msg, "STRIKA-v1-IOT-MAC" || uint16_be(0x0501), 32)

# 2. Forward ratchet (forward secrecy)
K_{n+1} = HKDF-Expand-SHA256(PRK = K_n, info = "STRIKA-IOT-RATCHET" || uint64_be(Counter), 32)
```

* **Zeroization Rule:** Immediately after deriving `CEK_n`, `K_mac_n`, and `K_{n+1}`, implementations MUST overwrite `K_n` in memory (`zeroize`), persist `K_{n+1}`, and zeroize `PRK_msg`, `CEK_n`, and `K_mac_n` after encrypt/decrypt completes.
* **Bulk Cipher:** `Encrypted_Payload = iv_12B || ChaCha20-Poly1305(key=CEK_n, nonce=iv_12B, plaintext, aad=HDR)`.
* **Outer Auth:** `Auth_Tag = HMAC-SHA256(K_mac_n, HDR || SHA256(Encrypted_Payload))` (32B).
* **Loss-Tolerant Receiver Ratcheting (Anti-Desync):** If an incoming message has `Counter > expected_counter` and `Counter - expected_counter <= MAX_SKIP` (default `64`), the receiver advances a **temporary candidate key** without mutating persistent state. Persistent `(K_next, last_counter)` is committed **ONLY after Gate 4 (`Auth_Tag`) passes**.

---

## 4. Suite Sub-Framing Details

| `Suite_ID` | `Encap_Block` | `Encrypted_Payload` | `Auth_Tag` |
| :--- | :--- | :--- | :--- |
| `0x0101` | `eph_x25519_pk(32) \|\| mlkem1024_ct(1568)` | `iv(12) \|\| aes256gcm_ct \|\| tag(16)` (AAD = `HDR`) | `HMAC-SHA256(K_mac_dev, M)` (32B) |
| `0x0102` | `R_eph(32)` | `iv(16) \|\| aes256cbc_pkcs7_ct` | `HMAC-SHA256(K_mac_dev, M)` (32B) |
| `0x0401` | `eph_x25519_pk(32) \|\| mlkem1024_ct(1568)` | `iv(12) \|\| aes256gcm_ct \|\| tag(16)` (AAD = `HDR`) | `ed25519_sig(64) \|\| mldsa87_sig(4627)` (4691B) |
| `0x0402` | `eph_x25519_pk(32) \|\| mlkem1024_ct(1568)` | `iv(12) \|\| aes256gcm_ct \|\| tag(16)` (AAD = `HDR`) | `slh_dsa_sha2_256s_sig(29792)` (29792B) |
| `0x0501` | *(empty, 0B)* | `iv(12) \|\| chacha20poly1305_ct \|\| tag(16)` (AAD = `HDR`) | `HMAC-SHA256(K_mac_n, M)` (32B) |

---

## 5. Mandatory 5-Gate Verification State Machine

Receivers MUST execute Gates 1 through 5 strictly in order, failing closed on the first violation:

1. **Gate 1 — Framing & Resource Cap (`Gate1FramingError`):**
   * Verify `Magic == "STRK"`, `Version == 0x01`, `Profile_ID` in `1..6`, valid `Sender_ID_Len >= 1`, `Payload_Len <= MAX_POLICY_BYTES`, exact framing lengths, and zero trailing bytes.
   * Reject before buffering oversized payloads or invoking any cryptographic primitive.
2. **Gate 2 — Freshness & Replay (`Gate2FreshnessError`):**
   * For online timestamped profiles (`Profile 1, 2, 3`): verify `|now - Timestamp| <= DRIFT_WINDOW` (default `300` seconds).
   * Check `(Sender_ID, Nonce)` is NOT already in the replay cache. **DO NOT insert into replay cache yet.**
   * For Profile 5 (`STRIKA-IOT`): verify `Counter > last_accepted_counter` and `Counter <= last_accepted_counter + MAX_SKIP`.
   * For Profile 4 (`STRIKA-ONE`): timestamp drift check is optional/disabled by default for store-and-forward, while `(Sender_ID, Nonce)` deduplication remains active if a replay cache is attached.
3. **Gate 3 — Policy & Downgrade Enforcement (`Gate3PolicyError`):**
   * Verify `Suite_ID` exists in `SUITE_REGISTRY.json` and matches `Profile_ID`.
   * Verify `Suite_ID` (and `Key_Epoch`, if restricted) is explicitly authorized for `Sender_ID` by policy/CMDB (preventing downgrade of modern hosts to `0x0102`).
4. **Gate 4 — Pre-Decryption Integrity (`Gate4IntegrityError`):**
   * Compute `M = HDR || SHA256(Encrypted_Payload)`.
   * Verify `Auth_Tag` in constant time (`hmac.compare_digest` / `subtle::ConstantTimeEq`) or verify the full PQ/hybrid detached signature(s) (for `0x0401`, BOTH `Ed25519` and `ML-DSA-87` MUST succeed).
   * **ONLY AFTER Gate 4 passes**, commit `(Sender_ID, Nonce)` to the replay cache (and for Profile 5, commit the ratcheted key & monotonic counter).
5. **Gate 5 — Isolated Decryption (`Gate5DecryptionError`):**
   * Hand the authenticated envelope to the isolated decryption worker holding `PAYLOAD_KEY` (which is never accessible to Gates 1–4).
   * Derive `CEK`, decrypt `Encrypted_Payload` (passing `HDR` as AEAD AAD for AEAD suites), and validate any inner payload bounds/schema.
