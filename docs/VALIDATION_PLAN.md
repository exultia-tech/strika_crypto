# STRIKA-1.0 Validation, Comparative Benchmarking & Adoption Plan

## 1. Honest Thesis: Why STRIKA-1.0 Exists (and When Not to Use It)

STRIKA-1.0 does **not** claim to invent stronger cryptographic math than NIST FIPS 203/204/205, TLS 1.3, HPKE, or ChaCha20-Poly1305. Every primitive inside STRIKA-1.0 is an audited NIST/IETF standard.

Instead, STRIKA-1.0 solves an **architectural and operational gap** where existing standards fracture in real enterprise, industrial, and critical-infrastructure environments:

| Real-World Problem | What Happens With Existing Standards | How STRIKA-1.0 Solves It |
| :--- | :--- | :--- |
| **Untrusted edge / reverse proxy / CDN compromise** | TLS 1.3 terminates at the load balancer or CDN; stealing `TLS_KEY` exposes plaintext payloads. | **Strict key isolation:** `PAYLOAD_KEY` resides exclusively on the isolated Gate 5 backend worker/HSM. Compromising the TLS proxy exposes envelope headers only. |
| **The "Legacy POSIX & IoT" PQ migration cliff** | Modern Linux can run `X25519+ML-KEM`, while HP-UX/AIX/Solaris (OpenSSL 1.1.1) and `< 4 KB` RAM microcontrollers cannot—forcing either stalled PQ rollouts or incompatible, weak one-off scripts. | **One canonical envelope & 5-Gate verifier** ingests modern hybrid PQ (`0x0101`), zero-dependency POSIX `/bin/sh` (`0x0102`), air-gapped dead-drops (`0x0401`/`0x0402`), and `< 4 KB` `no_std` IoT ratchets (`0x0501`)—all meeting the $\ge$ 128-bit PQ security floor. |
| **Legacy compatibility weakening modern hosts** | Enabling legacy ciphers globally invites MITM downgrade attacks against modern hosts. | **Gate 3 CMDB host-to-suite pinning** + `HDR`-bound `Suite_ID`/`Profile_ID` rejects `0x0102` from any host pinned to `0x0101` before decryption. |
| **Pre-decryption CPU DoS, memory bombs, padding oracles & replay poisoning** | Decrypt-then-Verify or naive KEM endpoints run expensive lattice decapsulation, buffer huge payloads, or pollute replay/ratchet state on forged packets. | **Mandatory 5-Gate order:** Gate 1 enforces streaming byte caps before buffering; Gate 4 checks constant-time `HMAC-SHA256` / PQ signatures before committing replay/ratchet state or ever calling Gate 5 decryption. |
| **Single-algorithm fragility (quantum OR lattice zero-day)** | Pure RSA/ECDH breaks under Shor's algorithm; pure lattice (ML-KEM/ML-DSA alone) breaks if a classical lattice breakthrough occurs. | Every profile uses hybrid `X25519+ML-KEM` via non-XOR `STRIKA-KDF` (`HKDF-SHA-512`), dual `Ed25519+ML-DSA-87`, pure 256-bit symmetric keys, or pure hash-based `SLH-DSA-SHA2-256s` (`0x0402`/`0x0601`). |
| **Endpoint compromise blast radius** | Shared org API keys or distributed master secrets allow a single compromised host or sensor to decrypt or forge fleet traffic. | `K_MASTER` never leaves the collector/KMS; hosts receive only epoch-bound `(K_mac_dev, K_enc_dev)` or ratcheted `K_n` (with explicit memory zeroization). |

### When You Do *Not* Need STRIKA-1.0
* **Simple browser-to-origin web apps with trusted TLS termination:** Standard TLS 1.3 (`X25519MLKEM768`) already covers transport (which is why Profile 2 wraps TLS 1.3 rather than replacing it).
* **Consumer 1:1 mobile chat:** Signal (PQXDH + Double Ratchet) is already battle-tested and purpose-built for that single domain.

STRIKA-1.0 earns its keep when an organization must protect data end-to-end across **mixed fleets, untrusted intermediaries, offline transfers, and constrained endpoints** under **one verifiable security contract**.

---

## 2. Falsifiable Validation & Testing Plan

To prove STRIKA-1.0 delivers measurable security and engineering advantages—rather than paper claims—validation is structured into **five falsifiable tracks** comparing STRIKA-1.0 head-to-head against common baseline stacks.

### Track 1: Adversarial Red-Team A/B Matrix (STRIKA-1.0 vs. Baselines)
Run identical automated exploits against **Baseline A** (TLS 1.3 reverse proxy + JSON API + shared bearer key), **Baseline B** (naive Decrypt-then-Verify / unpinned dual-suite endpoint), and **STRIKA-1.0 (5-Gate Collector)**:

| ID | Attack Scenario | Expected Baseline Failure | STRIKA-1.0 Pass Criterion (Falsifiable) |
| :--- | :--- | :--- | :--- |
| **RT-01** | **Edge / TLS Proxy Compromise:** Attacker captures `TLS_KEY` at reverse proxy and logs all decrypted HTTP requests. | Baseline A leaks 100% of request plaintext. | **0 bytes** of inner payload plaintext recoverable; only metadata headers visible. |
| **RT-02** | **Algorithm Downgrade MITM:** Attacker intercepts modern host traffic and forces `0x0102` (legacy CBC) or alters `Suite_ID`/`Profile_ID`. | Unpinned dual-suite server accepts downgraded suite. | **100% rejected at Gate 3** (`Gate3PolicyError`); Gate 5 invocations = `0`. |
| **RT-03** | **KEM Decapsulation CPU DoS Flood:** Send 10,000 forged envelopes with random `Encap_Block` and invalid `Auth_Tag`. | Naive hybrid KEM server runs 10,000 ML-KEM-1024 decapsulations before rejecting. | **10,000/10,000 rejected at Gate 4** (`HMAC-SHA256`); **0** ML-KEM decapsulations; measurable **≥ 10× higher rejection throughput**. |
| **RT-04** | **Memory Exhaustion Bomb:** Stream 1,000 headers declaring `Payload_Len = 2 GiB` over slow sockets. | Buffered parser allocates memory or hangs waiting for body. | **100% rejected at Gate 1** after reading `<= 128` header bytes; peak RAM flat (`0` payload bytes buffered). |
| **RT-05** | **Replay Cache Poisoning:** Flood collector with 10,000 forged packets carrying legitimate future `(Sender_ID, Nonce)` pairs, then transmit the genuine packet. | Naive "insert nonce on receipt" cache explodes or blocks legitimate traffic. | Replay cache grows by **0 entries** during attack; legitimate packet succeeds afterward; genuine replay fails at Gate 2. |
| **RT-06** | **Padding Oracle Probe (`0x0102` CBC):** Submit 1,000 mutated ciphertexts targeting PKCS#7 padding boundaries. | Decrypt-then-MAC leaks padding errors or timing deltas. | **100% uniform Gate 4 failure**, `0` Gate 5 AES-CBC calls, statistically indistinguishable rejection timing (`|t| < 4.5` via Welch's t-test). |
| **RT-07** | **Single-Family Cryptanalytic Break (`0x0401`):** Forge/corrupt *only* the `Ed25519` half, then *only* the `ML-DSA-87` half; test non-commutativity of `STRIKA-KDF`. | Single-algorithm signature passes when its one primitive is broken; XOR combiner cancels identical shares (`ss_c == ss_pq -> 0`). | Both partial corruptions fail at Gate 4; `STRIKA-KDF` produces distinct full-entropy CEK even when `ss_classical == ss_pq`. |
| **RT-08** | **Single-Endpoint Compromise:** Extract full provisioned keys from compromised `legacy-hpux-01`; attempt to forge or decrypt `legacy-hpux-02` or Epoch `N+1`. | Shared-secret deployments allow full lateral decryption/impersonation. | **0% lateral decryption or forgery** across other `Sender_ID`s or epochs. |
| **RT-09** | **IoT Ratchet Desync & Forward-Secrecy Audit (`0x0501`):** Inject forged counter jump (`+10`), then extract current RAM key `K_5` and attempt to decrypt captured packets `1..4`. | Unauthenticated counter advance DoSs the link; static keys expose all historical traffic. | Forged jump leaves receiver counter unchanged; `K_5` recovers **0%** of plaintexts `1..4`; zeroized `K_4` leaves `0x00` bytes in memory. |
| **RT-10** | **20-Year Air-Gap Cold Drop (`0x0402`):** Verify and decrypt a `0x0402` (`SLH-DSA-SHA2-256s`) drop with simulated system clock `+20 years`, offline (zero network/PKI/OCSP). | Short-lived certs/OCSP fail; lattice-only signatures remain exposed to lattice breaks. | **100% offline verification & decryption** resting solely on SHA-256/SHA-512 hash security for signatures. |

---

### Track 2: Quantitative Performance, Overhead & Embedded Footprint Benchmarks
Measure and publish reproducible numbers so adopters can weigh exact engineering costs against security gains:

1. **Suite Latency & Throughput:** Benchmark `seal` and `5-Gate open` across `64 B`, `1 KiB`, `64 KiB`, and `1 MiB` payloads for `0x0101`, `0x0102`, `0x0401`, `0x0402`, and `0x0501` (median, p95, p99 latency and MB/s).
2. **DoS Cost Asymmetry Ratio:** Measure `cost(Gate 4 HMAC rejection)` vs `cost(Gate 5 X25519+ML-KEM-1024 decapsulation + AES-256-GCM)` to publish the exact asymmetric DoS protection multiplier.
3. **Wire Overhead Comparison:** Compare exact byte overhead of `0x0501` (~100 B), `0x0102` (~128 B), `0x0101` (~1.7 KB), `0x0401` (~6.4 KB), and `0x0402` (~31.5 KB) against TLS 1.3 `X25519MLKEM768` + X.509 certificate chains and OpenPGP/CMS envelopes.
4. **Constrained IoT Hardware Verification (`core/rust`, `--no-default-features`):**
   * Cross-compile for `thumbv7em-none-eabihf` (ARM Cortex-M4) and `xtensa-esp32` / `riscv32imc` (ESP32-C3).
   * Measure `.text` (flash), `.bss`/`.data`, and peak stack usage via `cargo size` and stack watermark painting.
   * **Hard pass criterion:** Peak crypto RAM `< 4,096` bytes with zero heap (`alloc`) dependency.

---

### Track 3: Heterogeneous Multi-Platform Interoperability Matrix
Verify that a **single unmodified collector** simultaneously verifies and decrypts bit-exact envelopes generated by:
* **Modern Linux / Windows / macOS** (`core/python`, suites `0x0101`, `0x0401`, `0x0402`, `0x0501`)
* **Legacy POSIX UNIX** (`core/posix-sh/strika_wan_legacy.sh`, suite `0x0102`) executed under:
  * Debian `dash` + OpenSSL 1.1.1 (LTS legacy simulation)
  * Alpine BusyBox `ash` + OpenSSL 3.x
  * Solaris / AIX / HP-UX POSIX `/bin/sh` (where available in lab VMs)
* **Embedded Rust `#![no_std]`** (`core/rust`, suite `0x0501`)
* **HTTP/API 1:1 Header Mapping** (`X-STRIKA-*` headers via `curl` from POSIX `/bin/sh` into a Python collector endpoint)

---

### Track 4: Implementation Hardening, Fuzzing & Formal Verification
1. **Differential & Coverage-Guided Fuzzing:**
   * `cargo-fuzz` (`libFuzzer`) against `strika_core::envelope::parse_envelope` and `IotRatchetSession::verify_and_open` (target: `>= 10,000,000` executions, `0` panics, `0` UB under Miri, `0` ratchet mutations on error).
   * `Hypothesis` / `Atheris` fuzzing against Python `parse_envelope_stream` and `http_headers_to_envelope` (target: `0` unhandled exceptions; every failure maps cleanly to `Gate1`–`Gate5` errors).
2. **Side-Channel & Zeroization Verification:**
   * Statistical constant-time test (`dudect` / Welch's t-test over 100k samples) on Gate 4 HMAC verification comparing matching-prefix vs differing-first-byte tags.
   * Memory inspection test verifying `IotRatchetSession` old `K_n` bytes are zeroed immediately upon ratchet advance and on drop.
3. **Symbolic Protocol Proof (Tamarin / ProVerif):**
   * Formally model `STRIKA-KDF` + 5-Gate state machine to prove:
     * Secrecy holds under *either* classical compromise *or* PQ compromise (hybrid robustness).
     * Mutual binding of `HDR` (`Profile_ID`, `Suite_ID`, `Key_Epoch`, `Sender_ID`, `Encap_Block`) prevents downgrade and unknown-key-share attacks.
     * Forward secrecy of Profile 5 (`0x0501`) under endpoint state compromise at counter `n`.

---

### Track 5: Operational Lifecycle & Crypto-Agility Drills
1. **Zero-Downtime Dual-Epoch Rollover Drill:** Provision `Key_Epoch = 2` alongside active `Epoch = 1` across simulated mixed hosts; verify 0% dropped messages during cutover, then revoke `Epoch = 1` and verify immediate Gate 3 rejection.
2. **Crypto-Agility Swap Drill:** Register a prototype `Suite_ID` (e.g., `0x0103` swapping bulk cipher or KEM) strictly via `SUITE_REGISTRY.json` + suite handler without altering binary framing, HTTP headers, or Gate 1–3 logic—measuring engineering diff size vs. migrating hardcoded TLS/PGP pipelines.

---

## 3. How People Can See the Benefits Immediately ("Show, Don't Tell")

Standards win adoption when engineers and CISOs can **see the failure mode and the fix in under 60 seconds**, not after reading a 40-page PDF:

1. **60-Second Side-by-Side Red-Team Demo (`demo_vs_baseline`):**
   * Runs 4 live attacks locally in one command: (a) stolen TLS proxy key, (b) modern-to-legacy downgrade attempt, (c) 10,000-packet forged KEM DoS flood (printing real CPU time saved by Gate 4), and (d) legacy POSIX `/bin/sh` (`0x0102`) talking seamlessly to the same PQ collector as a modern `0x0101` host.
   * Outputs a plain-English pass/fail & latency scorecard.
2. **One-Command Cross-Language Proof (`python scripts/verify_conformance.py`):**
   * Proves right on a developer's laptop that Python (`cryptography` + `pqcrypto`), pure `#![no_std]` Rust, and zero-dependency POSIX `/bin/sh` + `openssl` agree **bit-for-bit** on every KDF output, wire envelope, and negative security rejection.
3. **Air-Gapped Cold-Drop Walkthrough (`strika oneway`):**
   * `strika keygen` → `strika oneway seal --suite 0x0402` → `strika inspect` → flip 1 byte in the file → observe Gate 4 fail *before* Gate 5 decryption → restore byte → `strika oneway open`.
4. **Published Benchmark & Audit Dashboard:**
   * Versioned Markdown/JSON reports generated directly by CI (`benchmarks/results.md`) tracking latency, DoS rejection ratio, Cortex-M RAM footprint, fuzz corpus coverage, and formal verification status on every release.
