# STRIKA-1.0: Symmetric-Tiered Resilient Isolated Key Architecture

[![STRIKA-1.0 Validation Lab](https://github.com/exultia-tech/strika_crypto/actions/workflows/strika-lab.yml/badge.svg)](https://github.com/exultia-tech/strika_crypto/actions/workflows/strika-lab.yml)

**Universal Post-Quantum, Crypto-Agile Cryptographic Standard**

| Field | Value |
| :--- | :--- |
| **Specification ID** | `STRIKA-1.0` |
| **Author** | William Strika |
| **Maintainer** | Exultia Technologies, PBC |
| **Repository** | `https://github.com/exultia-tech/strika_crypto` |
| **Date** | December 2026 |
| **Security Floor** | $\ge$ 128-Bit Post-Quantum Confidentiality & Integrity (Grover-Resistant) |
| **Status** | Draft Standard / Reference Architecture |

---

## Executive Summary

**STRIKA-1.0 (Symmetric-Tiered Resilient Isolated Key Architecture)** is a defense-in-depth, post-quantum cryptographic standard designed to eliminate single-algorithm fragility across every operational environment—from legacy POSIX UNIX servers and constrained IoT microcontrollers to public web gateways, mobile devices, and offline one-way dead-drops.

Rather than inventing unproven mathematical primitives, STRIKA-1.0 composes vetted NIST and IETF standards into a **single unified wire envelope** governed by **six domain conformance profiles**. It enforces strict key isolation between transport, payload, integrity, and identity domains, guaranteeing a minimum **128-bit post-quantum security floor** (matching AES-256 and SHA-256 against Grover's algorithm) even on legacy platforms incapable of running lattice cryptography.

### Live Push-Button Validation Lab
Want to see STRIKA-1.0 tested head-to-head against baseline TLS/API and Decrypt-then-Verify stacks (stolen TLS proxy keys, algorithm downgrade MITM, 2,500+ packet forged KEM DoS floods, 2 GiB streaming bombs, replay cache poisoning, CBC padding oracles, bare-metal ARM Cortex-M4 `#![no_std]` cross-compilation, and Python + Rust + POSIX `/bin/sh` bit-exact conformance)?
- **Run in GitHub Actions (Push-Button):** Open the [STRIKA-1.0 Validation Lab workflow](https://github.com/exultia-tech/strika_crypto/actions/workflows/strika-lab.yml) and click **Run workflow** to inspect the full interactive Job Summary and download Markdown/JSON reports.
- **Latest Checked-In Benchmark & Red-Team Report:** [benchmarks/LATEST_LAB_REPORT.md](benchmarks/LATEST_LAB_REPORT.md)
- **Multi-VM & Multi-OS Lab Fleet Report (13 Real OS Environments, OpenSSL `1.0.2k`→`4.1.0`):** [benchmarks/LAB_FLEET_REPORT.md](benchmarks/LAB_FLEET_REPORT.md)
- **Full Comparative Validation Plan:** [docs/VALIDATION_PLAN.md](docs/VALIDATION_PLAN.md)
- **Run Locally:** `python scripts/verify_conformance.py && python scripts/benchmark_and_redteam.py`

---

# PART I: CORE ENVELOPE, KEY COMBINER & SUITE REGISTRY

## 1. Universal Design Invariants

Every implementation claiming conformance to **STRIKA-1.0** MUST enforce five non-negotiable invariants:

1. **128-Bit Post-Quantum Floor:** All bulk symmetric encryption (`AES-256-GCM`, `ChaCha20-Poly1305`) and cryptographic hashes (`SHA-256`, `SHA-512`) MUST maintain at least 128 bits of effective security against quantum acceleration (Grover's algorithm).
2. **No Single-Family Reliance:** Confidentiality MUST NEVER depend solely on classical asymmetric math (RSA, ECDH). Every profile MUST employ either a **Post-Quantum/Traditional (PQ/T) Hybrid KEM** (`X25519 + ML-KEM`) or **Symmetric Key-Mixing / Ratcheting** with a unique per-device secret.
3. **Strict Key Isolation:** Transport keys (`TLS_KEY`), payload encryption keys (`PAYLOAD_KEY`), integrity keys (`K_mac`), and identity signing keys (`SIGN_KEY`) MUST remain cryptographically and operationally independent.
4. **Authenticated Metadata (Zero Downgrade):** Every wire envelope MUST bind its version, profile ID, suite ID, key epoch, sender/device ID, timestamp/counter, and nonce into the AEAD Additional Authenticated Data (AAD) or Encrypt-then-MAC signature.
5. **Crypto-Agility by Default:** Algorithms are referenced strictly by 16-bit `Suite_ID` codepoints, enabling primitive rotation without modifying application framing.

---

## 2. Canonical Wire Envelope Specification

STRIKA-1.0 defines a deterministic big-endian binary envelope for raw sockets, files, and store-and-forward drops, alongside a 1:1 HTTP header mapping for web/API profiles.

### 2.1 Binary Envelope Layout (Big-Endian)

```text
+------------------+------------------+------------------+------------------+
| Magic ("STRK")   | Version (0x01)   | Profile_ID (1B)  | Suite_ID (2B)    |
+------------------+------------------+------------------+------------------+
| Key_Epoch (4B)   | Timestamp / Counter (8B, UTC Unix Secs or Monotonic)   |
+------------------+--------------------------------------------------------+
| Nonce (16B, CSPRNG)                                                       |
+------------------+------------------+-------------------------------------+
| Sender_ID_Len(2B)| Sender_ID (Variable, UTF-8)                            |
+------------------+------------------+-------------------------------------+
| Encap_Len (2B)   | Key Encapsulation Block (Variable: Hybrid KEM / Ephem) |
+------------------+------------------+-------------------------------------+
| Payload_Len (4B) | Encrypted Payload (Variable: Ciphertext + IV/Tag)      |
+------------------+------------------+-------------------------------------+
| Auth_Tag_Len(2B) | Outer Auth / Detached Signature (HMAC / ML-DSA / SLH)  |
+------------------+--------------------------------------------------------+
```

* **Authenticated Header (`HDR`):** All bytes from `Magic` (`0x5354524B`) through `Encap_Block` constitute `HDR`.
* **HTTP/API Mapping:** For REST profiles (`STRIKA-WAN`, `STRIKA-WEB`), `HDR` fields map 1:1 to `X-STRIKA-Version`, `X-STRIKA-Profile`, `X-STRIKA-Suite`, `X-STRIKA-Epoch`, `X-STRIKA-Sender`, `X-STRIKA-Timestamp`, and `X-STRIKA-Nonce`, with the raw binary payload sent as `application/octet-stream` and `Auth_Tag` in `X-STRIKA-Signature`.

---

## 3. Cryptographic Combiner & Key Schedule

### 3.1 Hybrid Post-Quantum Key Combiner (`STRIKA-KDF`)
Raw XOR combination of shared secrets is **strictly prohibited**. Classical and post-quantum shared secrets MUST be bound to their public keys and the authenticated header via `HKDF-SHA-512` (RFC 5869):

$$IKM = ss_{\text{classical}} \parallel ss_{\text{PQ}} \parallel pk_{\text{classical}} \parallel pk_{\text{PQ}}$$

$$PRK = \text{HKDF-Extract}(\text{salt} = \text{SHA512}(HDR), \, IKM)$$

$$CEK = \text{HKDF-Expand}(PRK, \, \text{"STRIKA-v1-CEK"} \parallel \text{Suite\_ID}, \, 32)$$

### 3.2 Server-Side Per-Device Key Derivation (Symmetric / Legacy Profiles)
Master secrets (`K_MASTER`) MUST NEVER be distributed to endpoints. Servers derive isolated, epoch-bound per-device keys and provision only the derived keys to each host:

$$PRK_{\text{epoch}} = \text{HKDF-Extract}(\text{salt} = \text{Key\_Epoch}, \, IKM = K_{\text{MASTER}})$$

$$K_{\text{mac,dev}} = \text{HKDF-Expand}(PRK_{\text{epoch}}, \, \text{"STRIKA-v1-MAC"} \parallel \text{Sender\_ID}, \, 32)$$

$$K_{\text{enc,dev}} = \text{HKDF-Expand}(PRK_{\text{epoch}}, \, \text{"STRIKA-v1-ENC"} \parallel \text{Sender\_ID}, \, 32)$$

### 3.3 Canonical Outer Authentication (Encrypt-then-MAC / Sign-then-Wrap)
For pre-decryption verification (eliminating decryption DoS and padding-oracle classes):

$$M = HDR \parallel \text{SHA256}(\text{Encrypted\_Payload})$$

$$\text{Auth\_Tag} = \text{HMAC-SHA256}(K_{\text{mac}}, \, M) \quad \text{or} \quad \text{Sign}_{\text{PQ}}(SK_{\text{sender}}, \, M)$$

---

## 4. Official STRIKA `Suite_ID` Registry

| `Suite_ID` | Suite Name | Key Exchange / Wrap | Bulk Cipher | Integrity / Signature | Primary Profile |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x0101` | `STRIKA-WAN-HYBRID` | `X25519 + ML-KEM-1024` | `AES-256-GCM` | `HMAC-SHA256` (Per-Device) | Profile 1 (Modern WAN) |
| `0x0102` | `STRIKA-WAN-LEGACY` | `Ephemeral R_eph + K_enc_dev` | `AES-256-CBC` (EtM) | `HMAC-SHA256` (Per-Device) | Profile 1 (Legacy POSIX) |
| `0x0201` | `STRIKA-WEB-TLS13` | `X25519MLKEM768` | `AES-256-GCM` | `Ed25519 + ML-DSA-65` | Profile 2 (Public Web) |
| `0x0301` | `STRIKA-MOB-RATCHET` | `X25519 + ML-KEM-768` | `ChaCha20-Poly1305` | Hardware Enclave + AEAD | Profile 3 (Mobile) |
| `0x0401` | `STRIKA-ONE-HPKE` | Hybrid HPKE (`X25519+ML-KEM-1024`) | `AES-256-GCM` | `Ed25519 + ML-DSA-87` | Profile 4 (One-Way) |
| `0x0402` | `STRIKA-ONE-HASH` | Hybrid HPKE (`X25519+ML-KEM-1024`) | `AES-256-GCM` | `SLH-DSA-SHA2-256s` | Profile 4 (Cold Drop) |
| `0x0501` | `STRIKA-IOT-SYM` | `HKDF-SHA256` Ratchet (`K_dev`) | `ChaCha20-Poly1305` | AEAD Tag + Monotonic Ctr | Profile 5 (IoT) |
| `0x0601` | `STRIKA-ARC-ROOT` | Offline HSM / None | `AES-256-GCM` (Opt) | `SLH-DSA-SHA2-256f/s` | Profile 6 (Root/Archive) |

---

## 5. Mandatory 5-Gate Verification State Machine

Receivers MUST execute gates in strict sequence. Any failure terminates processing immediately **before** decryption is invoked:

1. **Gate 1 — Framing & Resource Cap:** Verify `Magic == "STRK"`, `Version == 0x01`, and `Payload_Len <= MAX_POLICY_BYTES`.
2. **Gate 2 — Freshness & Replay:** Reject if `|now - Timestamp| > DRIFT_WINDOW` (default $\pm 300\text{s}$ for online profiles) or if `(Sender_ID, Nonce)` exists in the distributed replay cache. (Profile 5 uses strict monotonic counter validation.)
3. **Gate 3 — Policy & Downgrade Check:** Verify `Suite_ID` is authorized for `Sender_ID` against CMDB/policy (e.g., reject `0x0102` legacy suites from modern hosts).
4. **Gate 4 — Pre-Decryption Integrity:** Verify `Auth_Tag` in constant time over `HDR || SHA256(Encrypted_Payload)`. Commit `Nonce` to the replay cache *only* after Gate 4 passes.
5. **Gate 5 — Isolated Decryption:** Pass payload to the isolated decryption worker holding `PAYLOAD_KEY`, derive $CEK$, decrypt, and validate inner schema/archive bounds.

---

# PART II: DOMAIN PROFILE CONFORMANCE SUITES

## Profile 1: `STRIKA-WAN` (Internal / Private WAN & Legacy POSIX)
* **Target:** Enterprise telemetry, internal APIs, heterogeneous UNIX (HP-UX, AIX, Solaris) and Linux fleets.
* **Mandatory Suites:** `0x0101` (Modern), `0x0102` (Legacy POSIX / OpenSSL 1.1.1).
* **Trust Bootstrap:** Server-derived `K_mac_dev` and `K_enc_dev` provisioned per host; CMDB / DBoR asset validation enforces host-to-suite alignment.
* **Transport Layer:** Dedicated signed TLS 1.3 (`X25519MLKEM768`) or isolated forward-secret AEAD TLS 1.2 compatibility lane (zero static RSA, zero CBC).
* **Key Lifecycle:** Dual-epoch `Key_Epoch` rotation (90–180 days) with zero downtime; `K_MASTER` never leaves the collector/KMS.

## Profile 2: `STRIKA-WEB` (Public-Facing Internet & SaaS)
* **Target:** Public web applications, external customer APIs, B2B gateways where clients hold zero pre-shared secrets.
* **Mandatory Suite:** `0x0201` (`X25519MLKEM768`).
* **Trust Bootstrap:** Public WebPKI with hybrid certificate chains (`ECDSA/Ed25519 + ML-DSA-65`) or DNSSEC/DANE TLSA records.
* **Application Layer:** Short-lived bearer tokens signed with `Ed25519 + ML-DSA-65`; optional inner payload AEAD for sensitive data traversing untrusted proxies/CDNs.
* **Key Lifecycle:** Automated ACME certificate rotation ($\le 47\text{ days}$); ephemeral session keys destroyed immediately post-session.

## Profile 3: `STRIKA-MOB` (Mobile & Intermittent Devices)
* **Target:** iOS/Android clients, field laptops, offline-first sync over hostile or intermittent networks.
* **Mandatory Suite:** `0x0301` (`X25519 + ML-KEM-768` + `ChaCha20-Poly1305`).
* **Trust Bootstrap:** Device identity bound to hardware enclave (Apple Secure Enclave / Android StrongBox) + **SPKI Pinning** (32-byte SHA-256 public key hash) or **OPAQUE (PAKE)** for user-authenticated onboarding.
* **Session Security:** Post-Quantum Extended Diffie-Hellman (PQXDH) + Double Ratchet for per-message forward secrecy and post-compromise healing.
* **Key Lifecycle:** Per-message symmetric ratchet; full asymmetric PQ ratchet every 50 messages or 24 hours.

## Profile 4: `STRIKA-ONE` (One-Way & Store-and-Forward Cryptography)
* **Target:** Air-gapped transfers, encrypted email, dead-drops, async logging, cold backups where **no interactive handshake is possible**.
* **Mandatory Suites:** `0x0401` (Standard One-Way), `0x0402` (Multi-Decade Cold Drop).
* **Trust Bootstrap:** Recipient's static hybrid public key (`X25519_pub || ML-KEM-1024_pub`) verified via pinned SHA-256 fingerprint, DANE, or signed key directory.
* **Operation (Non-Interactive Hybrid HPKE):**
  1. Sender performs local `X25519` ephemeral keygen and `ML-KEM-1024` encapsulation against recipient's static public key.
  2. Sender derives $CEK$ via `STRIKA-KDF` (`HKDF-SHA-512`) and encrypts payload with `AES-256-GCM` using `HDR` as AAD.
  3. Sender attaches a detached `Ed25519 + ML-DSA-87` signature (`0x0401`) or stateless hash-based `SLH-DSA-SHA2-256s` signature (`0x0402`) over `HDR || SHA256(Payload)`.
* **Key Lifecycle:** Recipient rotates static encapsulation keys annually; old private keys are retained in offline HSM/vault strictly for historical decryption.

## Profile 5: `STRIKA-IOT` (Constrained IoT & Embedded Systems)
* **Target:** Microcontrollers (ESP32, ARM Cortex-M), PoE sensors, industrial controllers, SCADA nodes lacking RAM/flash for 1.5 KB+ lattice keys.
* **Mandatory Suite:** `0x0501` (`HKDF-SHA256` Symmetric Ratchet + `ChaCha20-Poly1305`).
* **Trust Bootstrap:** Factory-burned or locally provisioned unique 256-bit `K_dev` stored in flash encryption / eFuse / ATECC608 / TPM, paired with server-side `K_MASTER` derivation.
* **Replay & Forward Secrecy:** Replaces wall-clock timestamps with a **64-bit monotonic counter** in NVS/EEPROM. Each session ratchets forward via `K_{n+1} = HKDF-Expand(K_n, "STRIKA-IOT-RATCHET" || Counter, 32)` and securely zeroes `K_n`.
* **Post-Quantum Guarantee:** Pure 256-bit symmetric crypto yields a full 128-bit PQ floor in $< 4\text{ KB}$ RAM.

## Profile 6: `STRIKA-ARC` (Root Trust, Code Signing & Multi-Decade Archival)
* **Target:** Offline Root CAs, OS/firmware/script signing, legal/compliance archives requiring 20–50+ year cryptographic verifiability.
* **Mandatory Suite:** `0x0601` (`SLH-DSA-SHA2-256s` or `SLH-DSA-SHA2-256f` per NIST FIPS 205).
* **Trust Bootstrap:** Air-gapped HSM ceremony; public root key fingerprint distributed in immutable firmware, OS trust stores, or physical audit records.
* **Cryptographic Philosophy:** Zero reliance on elliptic curves *or* newer lattice assumptions. Security rests 100% on `SHA-256` / `SHA-512` collision and preimage resistance.
* **Archival Confidentiality (Optional):** Wrap `AES-256-GCM` CEK using `ML-KEM-1024` combined with an offline M-of-N Shamir Secret Sharing (SSS) symmetric escrow key.

---

# PART III: THREAT & POST-QUANTUM ASSURANCE MATRIX

| Threat Class | Adversary Capability | STRIKA-1.0 Mitigation | Residual Boundary |
| :--- | :--- | :--- | :--- |
| **Harvest Now, Decrypt Later (HNDL)** | Passive traffic capture today; future CRQC (Shor's algorithm). | Hybrid `X25519 + ML-KEM` (Profiles 1–4) or 256-bit symmetric key-mixing/ratcheting (Profiles 1B, 5). | $\ge$ 128-bit post-quantum security floor. |
| **Lattice Cryptanalytic Breakthrough** | Classical zero-day breaks ML-KEM or ML-DSA. | Classical `X25519`/`Ed25519` hybrid layer (Profiles 1–4), symmetric `K_enc_dev` (Profile 1B/5), or pure hash-based `SLH-DSA` (Profile 4B/6). | No single math family failure breaks confidentiality or root trust. |
| **Edge / TLS Proxy Compromise** | Steals `TLS_KEY` at reverse proxy or load balancer. | Strict key isolation: `PAYLOAD_KEY` resides exclusively on backend worker/HSM. | Attacker sees envelope headers only; payload remains opaque. |
| **Single Endpoint Compromise** | Full root compromise on an unmanaged host or IoT sensor. | Host holds only its own `K_mac_dev` / `K_enc_dev`; `K_MASTER` never leaves collector. | Blast radius strictly contained to the single compromised `Sender_ID`. |
| **Algorithm Downgrade / MITM** | Strips PQ suite to force legacy or weak cipher. | `Suite_ID` and `Profile_ID` bound into `HDR` AAD/MAC and enforced at Gate 3 against CMDB/policy. | Mitigated completely. |
| **Padding Oracle / Decryption DoS** | Injects malformed ciphertext to exhaust CPU or leak plaintext. | Mandatory Gate 4 constant-time `Auth_Tag` verification prior to Gate 5 decryption. | Mitigated completely. |

---

# PART IV: REPOSITORY LAYOUT (`exultia-tech/strika_crypto`)

```text
strika_crypto/
├── README.md                     # This specification (STRIKA-1.0)
├── LICENSE                       # GNU General Public License v3.0 (GPL-3.0)
├── spec/
│   ├── STRIKA-1.0-CORE.md        # Normative binary envelope & KDF spec
│   ├── SUITE_REGISTRY.json       # Machine-readable Suite_ID registry
│   └── profiles/                 # Individual profile conformance sheets
│       ├── 01-wan-posix.md
│       ├── 02-web-tls.md
│       ├── 03-mobile-ratchet.md
│       ├── 04-oneway-hpke.md
│       ├── 05-iot-embedded.md
│       └── 06-archival-root.md
├── core/
│   ├── python/                   # Reference collector, 5-Gate verifier & CLI
│   ├── rust/                     # High-assurance core library (no_std support for IoT)
│   └── posix-sh/                 # Zero-dependency POSIX /bin/sh client (Profile 1B)
├── vectors/
│   ├── kdf_vectors.json          # Deterministic HKDF-SHA-512 combiner test vectors
│   ├── envelope_vectors.json     # Canonical binary framing & Auth_Tag vectors
│   └── negative_tests.json       # Tampered, replayed, downgraded, & oversized payloads
└── scripts/
    └── verify_conformance.py     # Cross-implementation test vector harness
```

---

# PART V: AI & CODING AGENT INSTRUCTIONS

> **For Autonomous Coding Agents (VS Code, Antigravity, CI/CD Bots, Contributors):**  
> Read and obey every rule below before generating, modifying, or refactoring any code in `https://github.com/exultia-tech/strika_crypto`.

### 1. Absolute Cryptographic Guardrails (Hard Fail on Violation)
* **NO Custom Primitives:** NEVER implement custom ciphers, custom hash functions, or hand-rolled elliptic curve / lattice math. Use only audited, standard libraries (`cryptography`, `liboqs`, `openssl` 3.5+, RustCrypto, `pqcrypto`, `libsodium`).
* **NO Raw XOR Combiners:** NEVER combine classical and post-quantum secrets with XOR. Always implement `STRIKA-KDF` (`HKDF-SHA-512`) binding `ss_classical || ss_PQ || pk_classical || pk_PQ` with `SHA512(HDR)` as salt.
* **NO Master Secrets on Clients:** NEVER write client code or provisioning scripts that deploy `K_MASTER` to endpoints. Clients MUST ONLY receive pre-derived `K_mac_dev` and `K_enc_dev`.
* **Strict Gate Ordering:** Receivers MUST execute Gates 1 through 4 **before** calling any decryption routine (Gate 5). NEVER write to the replay cache prior to Gate 4 passing.
* **Constant-Time Verification:** ALL MAC, signature, and hash comparisons MUST use constant-time primitives (`hmac.compare_digest`, `subtle::ConstantTimeEq`).
* **Explicit Memory Zeroization:** In Rust/C implementations (especially Profile 5 `STRIKA-IOT`), zeroize ephemeral keys and ratcheted keys immediately after use (`zeroize` crate / `explicit_bzero`).

### 2. Engineering & Operational Constraints
* **Zero Telemetry:** This repository and all reference libraries MUST contain zero outbound telemetry, phone-home analytics, or proprietary cloud SDK dependencies.
* **Legacy POSIX Portability (`core/posix-sh/`):** Scripts targeting Profile 1B (`0x0102`) MUST strictly target POSIX `/bin/sh` (`#!/bin/sh`, `set -eu`). Do NOT use Bashisms (`[[ ]]`, arrays, `local`, `source`). Restrict external binaries to standard UNIX utilities (`openssl`, `curl`, `awk`, `dd`, `wc`, `date`).
* **Cross-Language Test Vectors:** Any change to `HDR` framing, `STRIKA-KDF`, or `Suite_ID` handling MUST update `vectors/*.json` and pass `scripts/verify_conformance.py` across all implemented languages (Python, Rust, POSIX shell).
* **Negative Security Tests Required:** Every PR adding a profile or suite MUST include automated negative tests verifying rejection of:
  1. Tampered `HDR` fields (downgrade attempt on `Suite_ID` or `Profile_ID`).
  2. Replayed `(Sender_ID, Nonce)` pairs and expired timestamps (`> ±300s`).
  3. Oversized payloads exceeding `MAX_POLICY_BYTES` (rejected at Gate 1 before buffering/decryption).
  4. Invalid `Auth_Tag` (rejected at Gate 4 without invoking Gate 5).

### 3. Suggested Initial Agent Execution Roadmap
When bootstrapping this repository from scratch, execute in this exact order:
1. Initialize `spec/SUITE_REGISTRY.json` and `vectors/kdf_vectors.json` with deterministic test vectors.
2. Implement the binary `HDR` serializer/parser and `STRIKA-KDF` in `core/python/` (reference implementation).
3. Implement the 5-Gate Verification State Machine with unit + negative security tests.
4. Build `core/posix-sh/strika_wan_legacy.sh` (`0x0102`) and verify end-to-end interoperability against the Python collector.
5. Implement Profile 4 (`0x0401` / `0x0402` Hybrid HPKE One-Way CLI) and Profile 5 (`0x0501` `no_std` Rust crate for ESP32/ARM).

---

## Normative References
* **NIST FIPS PUB 198-1:** *The Keyed-Hash Message Authentication Code (HMAC)*
* **NIST FIPS PUB 203:** *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*
* **NIST FIPS PUB 204:** *Module-Lattice-Based Digital Signature Standard (ML-DSA)*
* **NIST FIPS PUB 205:** *Stateless Hash-Based Digital Signature Standard (SLH-DSA)*
* **NIST SP 800-57 Part 1 Rev. 5:** *Recommendation for Key Management*
* **IETF RFC 5869:** *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*
* **IETF RFC 8446:** *The Transport Layer Security (TLS) Protocol Version 1.3*
* **IETF RFC 9180:** *Hybrid Public Key Encryption (HPKE)*
* **IETF RFC 9325 (BCP 195):** *Recommendations for Secure Use of TLS and DTLS*
