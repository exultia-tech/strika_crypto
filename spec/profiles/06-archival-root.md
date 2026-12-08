# Profile 6: `STRIKA-ARC` (Root Trust, Code Signing & Multi-Decade Archival)

| Field | Value |
| :--- | :--- |
| **Profile ID** | `0x06` (`STRIKA-ARC`) |
| **Mandatory Suite** | `0x0601` (`STRIKA-ARC-ROOT`) |
| **Target Environments** | Offline Root CAs, OS/firmware/script signing, legal/compliance archives (20–50+ year verifiability) |
| **Freshness Mode** | UTC Unix seconds recorded for archival provenance; drift window disabled (`None`) |

## Conformance Requirements
* **Signature Algorithm:** `SLH-DSA-SHA2-256s` or `SLH-DSA-SHA2-256f` (NIST FIPS 205), resting 100% on `SHA-256`/`SHA-512` hash security with zero reliance on elliptic curves or lattice assumptions.
* **Trust Bootstrap:** Air-gapped HSM ceremony; root public key SHA-256 fingerprint pinned in immutable firmware, OS trust stores, or physical audit records.
* **Optional Archival Confidentiality:** Wrap `AES-256-GCM` CEK using `ML-KEM-1024` combined via `STRIKA-KDF` with an offline M-of-N Shamir Secret Sharing (SSS) symmetric escrow key.
