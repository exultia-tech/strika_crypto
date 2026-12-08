# Profile 2: `STRIKA-WEB` (Public-Facing Internet & SaaS)

| Field | Value |
| :--- | :--- |
| **Profile ID** | `0x02` (`STRIKA-WEB`) |
| **Mandatory Suite** | `0x0201` (`STRIKA-WEB-TLS13`) |
| **Target Environments** | Public web applications, external customer APIs, B2B gateways with zero pre-shared client secrets |
| **Freshness Mode** | UTC Unix seconds, default drift window `±300s` + replay cache |

## Conformance Requirements
* **Transport:** TLS 1.3 with `X25519MLKEM768` hybrid key exchange and `AES-256-GCM`.
* **Trust Bootstrap:** Public WebPKI with hybrid certificate chains (`ECDSA`/`Ed25519` + `ML-DSA-65`) or DNSSEC/DANE TLSA records.
* **Application Layer:** Short-lived bearer tokens signed with `Ed25519 + ML-DSA-65`; optional inner STRIKA envelope (`X-STRIKA-*` HTTP header mapping) for end-to-end payload isolation across untrusted reverse proxies/CDNs.
* **Key Lifecycle:** Automated ACME rotation (`<= 47` days); ephemeral session keys destroyed immediately post-session.
