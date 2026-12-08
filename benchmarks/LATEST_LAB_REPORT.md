# STRIKA-1.0 Validation & Comparative Lab Report

- **Generated:** `2026-12-08T18:32:46Z`
- **Host / Runtime:** `Windows 2022Server (AMD64)` · Python `3.13.12` · `OpenSSL 4.1.1 1 Dec 2026`
- **Overall Verdict:** **ALL VALIDATION TRACKS PASSED**

---

## Track 1: Adversarial Red-Team A/B Matrix (STRIKA-1.0 vs. Baseline Stacks)

| ID | Attack Scenario | Baseline Stack Outcome | STRIKA-1.0 Outcome | Measured Evidence | Status |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `RT-01` | Stolen Edge / TLS Proxy Key | EXPOSED (100% plaintext visible at proxy) | PROTECTED (0B plaintext at proxy; backend decrypted) | Leaked bytes: Baseline=79B vs STRIKA=0B | **PASS** |
| `RT-02` | Algorithm Downgrade MITM (0x0101 -> 0x0102) | VULNERABLE (unpinned server accepted legacy CBC) | BLOCKED at Gate 3 (Gate 5 invocations = 0) | Gate 5 calls: Baseline=1 vs STRIKA=0 | **PASS** |
| `RT-03` | Forged KEM CPU DoS Flood (2,500 pkts) | 2289.4 ms (2,500 wasted ML-KEM ops) | 136.8 ms (0 ML-KEM ops; all blocked Gate 4) | **16.7x faster rejection** (18,281 vs 1,092 pkt/s) | **PASS** |
| `RT-04` | 2 GiB Streaming Payload Bomb | VULNERABLE (buffered parser attempts 2 GiB allocation) | BLOCKED at Gate 1 after reading 90B | Payload buffered: STRIKA=0B (max read req=36B) | **PASS** |
| `RT-05` | Replay Cache Poisoning Flood (1,000 forged) | POISONED (cache=1,000; real packet blocked!) | IMMUNE (cache=0 post-flood; real pkt OK; replay blocked) | Cache entries post-attack: Baseline=1,000 vs STRIKA=0 | **PASS** |
| `RT-06` | AES-256-CBC Padding Oracle (Vaudenay probes) | LEAKS ORACLE (254/256 padding errors distinguishable) | IMMUNE (255/255 uniform Gate 4 rejects; 0 CBC ops) | CBC decrypts invoked on attack: Baseline=256 vs STRIKA=0 | **PASS** |
| `RT-07` | Single-Family Break & Anti-XOR Combiner | COLLAPSES (raw XOR ss==ss -> 0x00*32; single-alg fails) | RESILIENT (Ed25519 & ML-DSA-87 both required; HKDF-SHA-512) | Both partial sig forgeries blocked at Gate 4; 0 Gate 5 calls | **PASS** |
| `RT-08` | Single-Endpoint Compromise Blast Radius | FLEET COMPROMISE (shared org key allows lateral forgery) | CONTAINED (0% lateral forgery across hosts or epochs) | Lateral host & next-epoch attacks: 2/2 blocked at Gate 4 | **PASS** |
| `RT-09` | IoT Ratchet Anti-Desync & Forward Secrecy (0x0501) | VULNERABLE (forged jumps desync; static key leaks history) | PROTECTED (0 desyncs; 0/4 past msgs exposed by K_5) | Forged jumps ignored; genuine skip ctr 2->4 recovered cleanly | **PASS** |
| `RT-10` | +20-Year Air-Gap Cold Drop (0x0402 SLH-DSA) | EXPIRES / LATTICE-EXPOSED (short-lived certs / OCSP) | VERIFIED in 2046 offline (pure SHA-256 hash signature) | SLH-DSA-SHA2-256s detached sig=29,792B, 0 network calls | **PASS** |

> **Highlight (`RT-03` KEM DoS Protection):** Rejecting `2,500` forged hybrid packets took **`136.76 ms`** (`18,281` pkt/s, `0` ML-KEM decapsulations) in STRIKA-1.0 vs **`2289.44 ms`** (`1,092` pkt/s, `2,500` wasted ML-KEM decapsulations) on a naive hybrid KEM endpoint — a **`16.74x`** DoS defense speedup.

---

## Track 2: Suite Latency & Wire-Overhead Benchmarks

| Suite ID | Suite Name | Payload | Wire Size | Overhead | Seal Median | 5-Gate Open Median | Iters |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `0x0101` | `STRIKA-WAN-HYBRID` | 64 B | 1,779 B | +1,715 B | 0.568 ms | 1.017 ms | 30 |
| `0x0102` | `STRIKA-WAN-LEGACY` | 64 B | 215 B | +151 B | 0.125 ms | 0.131 ms | 30 |
| `0x0401` | `STRIKA-ONE-HPKE` | 64 B | 6,438 B | +6,374 B | 3.125 ms | 2.121 ms | 10 |
| `0x0501` | `STRIKA-IOT-SYM` | 64 B | 179 B | +115 B | 0.136 ms | 0.137 ms | 30 |
| `0x0101` | `STRIKA-WAN-HYBRID` | 1,024 B | 2,739 B | +1,715 B | 0.593 ms | 1.046 ms | 30 |
| `0x0102` | `STRIKA-WAN-LEGACY` | 1,024 B | 1,175 B | +151 B | 0.136 ms | 0.141 ms | 30 |
| `0x0401` | `STRIKA-ONE-HPKE` | 1,024 B | 7,398 B | +6,374 B | 3.192 ms | 2.154 ms | 10 |
| `0x0501` | `STRIKA-IOT-SYM` | 1,024 B | 1,139 B | +115 B | 0.147 ms | 0.142 ms | 30 |
| `0x0101` | `STRIKA-WAN-HYBRID` | 65,536 B | 67,251 B | +1,715 B | 0.974 ms | 1.512 ms | 30 |
| `0x0102` | `STRIKA-WAN-LEGACY` | 65,536 B | 65,687 B | +151 B | 0.611 ms | 0.488 ms | 30 |
| `0x0401` | `STRIKA-ONE-HPKE` | 65,536 B | 71,910 B | +6,374 B | 3.318 ms | 2.595 ms | 10 |
| `0x0501` | `STRIKA-IOT-SYM` | 65,536 B | 65,651 B | +115 B | 0.517 ms | 0.544 ms | 30 |
| `0x0402` | `STRIKA-ONE-HASH (SLH-DSA-256s)` | 1,024 B | 32,500 B | +31,476 B | 3409.269 ms | 6.119 ms | 2 |

---

## Track 3: One Collector, Three Heterogeneous Languages (Live Interop)

| Client Stack | Suite | Wire Interop | Verified By |
| :--- | :--- | :---: | :--- |
| Modern Python (`cryptography` OpenSSL 4.x) | `0x0101` (`X25519+ML-KEM-1024`) | **PASS** | Unified Python 5-Gate Collector |
| Legacy POSIX `sh.exe` + `openssl` (0 Bashisms) | `0x0102` (`AES-256-CBC` EtM) | **PASS** | Unified Python 5-Gate Collector |
| Embedded Rust `#![no_std]` (`IotRatchetSession` = `56` B) | `0x0501` (`ChaCha20-Poly1305` Ratchet) | **PASS** | Unified Python 5-Gate Collector |

### Bare-Metal ARM Cortex-M4 (`#![no_std]`, Zero Heap) Verification
- **Target:** `thumbv7em-none-eabihf (ARM Cortex-M4F, bare-metal #![no_std], 0 heap)`
- **Release Cross-Compile:** **PASS** (`0.15s`)
- **Static `IotRatchetSession` State Size:** `56 bytes` (well under `< 4,096 B` Profile 5 RAM ceiling)

---

## Track 4 & Track 5: Fuzzing, Constant-Time Audit & Dual-Epoch Rollover

- **Envelope & Gate 4 Fuzzing:** `2,500` malformed/mutated inputs -> `2,500` cleanly rejected, **`0` crashes**.
- **Constant-Time Gate 4 HMAC Timing Check (`dudect`-style Welch's t-test, `5,000` samples/class):** first-byte mismatch mean `10294.5 ns` vs last-byte mismatch mean `10302.5 ns` (`|t| = 3.675`, threshold `< 4.5` -> **PASS**).
- **Zero-Downtime Dual-Epoch Rollover (`Epoch 1 -> 2 -> Revoke 1`):** Dual-epoch acceptance **PASS** · Post-revocation Epoch 1 Gate 3 block **PASS** · Epoch 2 continuity **PASS**.
