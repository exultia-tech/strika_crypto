# STRIKA-1.0 Multi-VM & Multi-OS Lab Fleet Validation Report

- **Generated:** `2026-12-08T20:03:46Z`
- **Collector Host:** `ANGRYSQUARE (Windows 2022Server)` (`192.168.250.1:18443` on `ExultiaLabSwitch`)
- **Active Environments Verified:** **13/13 PASS** (4 Live Hyper-V Linux VMs · 7 Air-Gapped Multi-Distro Containers across OpenSSL `1.0.2k`→`4.1.0` · WSL Ubuntu 24.04 · Native Windows Server 2022 Static Rust)
- **Live Over-the-Wire Network Attacks Blocked:** **4/4 PASS** (`0` Gate 5 leaks, `0` replay cache pollution)

---

## Tier A: 4 Live Hyper-V Linux Lab VMs (Real Virtual Ethernet HTTP `X-STRIKA-*` -> Collector)

| Hyper-V VM | IP | OS & Kernel | OpenSSL Version | Shell | Suite | End-to-End | Collector Verify | Status |
| :--- | :--- | :--- | :--- | :--- | :---: | ---: | ---: | :---: |
| `cve-target-centos7-eol` | `192.168.250.51` | CentOS Linux 7 (Core) (`Linux 3.10.0-1160.el7.x86_64 x86_64`) | `OpenSSL 1.0.2k-fips  26 Jan 2017` | `/bin/sh` | `0x0102` | 8800.0 ms | 1.027 ms | **PASS** |
| `cve-target-ubuntu2204` | `192.168.250.50` | Ubuntu 22.04 LTS (`Linux 5.15.0-25-generic x86_64`) | `OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)` | `/bin/dash` | `0x0102` | 8929.1 ms | 0.629 ms | **PASS** |
| `exultia-test` | `192.168.250.20` | Ubuntu 24.04.5 LTS (`Linux 6.8.0-151-generic x86_64`) | `OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)` | `/bin/dash` | `0x0102` | 8478.6 ms | 0.511 ms | **PASS** |
| `exultia-demo-runner` | `192.168.250.30` | Ubuntu 24.04.5 LTS (`Linux 6.8.0-151-generic x86_64`) | `OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)` | `/bin/dash` | `0x0102` | 9194.5 ms | 0.495 ms | **PASS** |

### Live Over-the-Network Adversarial Attacks (VM -> `ANGRYSQUARE` HTTP 5-Gate Collector)

| Attack ID | Source Hyper-V VM | Live Network Attack | HTTP Code | Blocked At | Evidence | Status |
| :--- | :--- | :--- | :---: | :---: | :--- | :---: |
| `NET-ATK-01` | `cve-target-centos7-eol (192.168.250.51)` | Live Over-the-Wire HTTP Replay Attack | `403` | **Gate 2** | Rejected HTTP 403 at Gate 2; Gate 5 calls on attacks=0 | **PASS** |
| `NET-ATK-02` | `cve-target-centos7-eol (192.168.250.51)` | Live Lateral Impersonation (CentOS 7 keys -> Ubuntu 22.04 identity) | `403` | **Gate 4** | Rejected HTTP 403 at Gate 4; Gate 5 calls on attacks=0 | **PASS** |
| `NET-ATK-03` | `cve-target-ubuntu2204 (192.168.250.50)` | Live Over-the-Wire Algorithm Downgrade (0x0101 pinned -> 0x0102) | `403` | **Gate 3** | Rejected HTTP 403 at Gate 3; Gate 5 calls=0 | **PASS** |
| `NET-ATK-04` | `exultia-test (192.168.250.20)` | Live Over-the-Wire Forged HTTP Flood (200 requests) | `403 x 200` | **Gate 4** | 200/200 blocked in 488.1 ms; Gate 5 calls=0; Replay cache growth=0 | **PASS** |

---

## Tier B: 7-Distro Air-Gapped Container Matrix (`--network none` · `OpenSSL 1.1.1d` -> `4.1.0` · `dash` / `bash`)

| Container Image | Guest OS | `/bin/sh` Impl | Native OpenSSL | Wire Size | 5-Gate Open on `ANGRYSQUARE` |
| :--- | :--- | :--- | :--- | ---: | :---: |
| `opensuse/leap:15.3` | openSUSE Leap 15.3 | `/usr/bin/bash` | `OpenSSL 1.1.1d  10 Sep 2019` | 228 B | **PASS** |
| `cve-testbed:almalinux90-pinned` | AlmaLinux 9.0 (Emerald Puma) | `/usr/bin/bash` | `OpenSSL 3.0.1 14 Dec 2021 (Library: OpenSSL 3.0.1 14 Dec 2021)` | 288 B | **PASS** |
| `cve-testbed:ubuntu2204-pinned` | Ubuntu 22.04.1 LTS | `/usr/bin/dash` | `OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)` | 287 B | **PASS** |
| `cve-testbed:debian12-pinned` | Debian GNU/Linux 12 (bookworm) | `/usr/bin/dash` | `OpenSSL 3.0.9 30 May 2023 (Library: OpenSSL 3.0.9 30 May 2023)` | 285 B | **PASS** |
| `opensuse/leap:15.6` | openSUSE Leap 15.6 | `/usr/bin/bash` | `OpenSSL 3.1.4 24 Oct 2023 (Library: OpenSSL 3.1.4 24 Oct 2023)` | 276 B | **PASS** |
| `rockylinux:9` | Rocky Linux 9.9 (Blue Onyx) | `/usr/bin/bash` | `OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)` | 270 B | **PASS** |
| `archlinux:latest` | Arch Linux | `/usr/bin/bash` | `OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0 23 Oct 2026)` | 258 B | **PASS** |

---

## Tier C & Tier D: WSL Linux, Native Windows Server 2022 Static Rust & Hyper-V Windows Eval Audit

| Environment | Runtime / Shell | OpenSSL / Engine | Suite | Wire / Struct | Status |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `WSL Ubuntu-24.04` | `/bin/dash` (`Linux 4.4.0-20348-Microsoft x86_64`) | `OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)` | `0x0102` | `284 B` | **PASS** |
| `ANGRYSQUARE (Windows 2022Server)` | Standalone Zero-DLL Rust (`+crt-static`, `586,752 B`) | 10 KDF · 6 Env · 7 Neg + `0x0501` -> Python Collector | `0x0501` | `56 B` state | **PASS** |
| `exultia-ws2025` (Hyper-V Gen2 Eval) | Guest VM State: `Running` | Integration Heartbeat: `No Contact` | `0x0501` | Guest OS inactive / no heartbeat | **UNREACHABLE (Guest OOBE/Offline)** |
| `exultia-ws2019` (Hyper-V Gen2 Eval) | Guest VM State: `Running` | Integration Heartbeat: `No Contact` | `0x0501` | Guest OS inactive / no heartbeat | **UNREACHABLE (Guest OOBE/Offline)** |
| `exultia-ws2022` (Hyper-V Gen2 Eval) | Guest VM State: `Running` | Integration Heartbeat: `No Contact` | `0x0501` | Guest OS inactive / no heartbeat | **UNREACHABLE (Guest OOBE/Offline)** |
