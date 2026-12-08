//! Cross-language conformance test binary for `strika-core` (invoked by `scripts/verify_conformance.py`).

use serde::Deserialize;
use std::env;
use std::fs;
use std::process;

use strika_core::envelope::{parse_envelope, verify_outer_hmac_sha256};
use strika_core::iot::IotRatchetSession;
use strika_core::kdf::{
    derive_device_keys, derive_hybrid_cek, derive_iot_message_keys, derive_legacy_cek,
    ratchet_iot_key,
};
use strika_core::{SUITE_IOT_SYM, SUITE_WAN_LEGACY};

#[derive(Deserialize)]
struct KdfVectorsFile {
    hybrid_cek_vectors: Vec<HybridCekVector>,
    device_key_vectors: Vec<DeviceKeyVector>,
    legacy_cek_vectors: Vec<LegacyCekVector>,
    iot_ratchet_vectors: Vec<IotRatchetVector>,
}

#[derive(Deserialize)]
struct HybridCekVector {
    name: String,
    suite_id: u16,
    ss_classical_hex: String,
    ss_pq_hex: String,
    pk_classical_hex: String,
    pk_pq_hex: String,
    hdr_hex: String,
    expected_cek_hex: String,
}

#[derive(Deserialize)]
struct DeviceKeyVector {
    name: String,
    k_master_hex: String,
    key_epoch: u32,
    sender_id: String,
    expected_k_mac_dev_hex: String,
    expected_k_enc_dev_hex: String,
}

#[derive(Deserialize)]
struct LegacyCekVector {
    name: String,
    suite_id: u16,
    k_enc_dev_hex: String,
    r_eph_hex: String,
    hdr_hex: String,
    expected_cek_hex: String,
}

#[derive(Deserialize)]
struct IotRatchetVector {
    name: String,
    k_n_hex: String,
    counter: u64,
    hdr_hex: String,
    expected_cek_n_hex: String,
    expected_k_mac_n_hex: String,
    expected_k_next_hex: String,
}

#[derive(Deserialize)]
struct EnvelopeVectorsFile {
    envelopes: Vec<EnvelopeVector>,
}

#[derive(Deserialize)]
struct EnvelopeVector {
    name: String,
    suite_id_hex: String,
    profile_id: u8,
    key_epoch: u32,
    timestamp_or_counter: u64,
    sender_id: String,
    nonce_hex: String,
    iv_hex: String,
    plaintext_hex: String,
    hdr_hex: String,
    envelope_hex: String,
    k_mac_dev_hex: Option<String>,
    k_dev_hex: Option<String>,
}

#[derive(Deserialize)]
struct NegativeTestsFile {
    cases: Vec<NegativeCase>,
}

#[derive(Deserialize)]
struct NegativeCase {
    name: String,
    expected_gate: u8,
    max_policy_bytes: Option<usize>,
    envelope_hex: String,
    iot_k_dev_hex: Option<String>,
    iot_expected_sender: Option<String>,
    iot_expected_epoch: Option<u32>,
    iot_initial_counter: Option<u64>,
}

fn decode_32(s: &str) -> [u8; 32] {
    let v = hex::decode(s).expect("valid hex");
    v.try_into().expect("32 bytes")
}

fn decode_16(s: &str) -> [u8; 16] {
    let v = hex::decode(s).expect("valid hex");
    v.try_into().expect("16 bytes")
}

fn decode_12(s: &str) -> [u8; 12] {
    let v = hex::decode(s).expect("valid hex");
    v.try_into().expect("12 bytes")
}

fn verify_kdf(path: &str) -> usize {
    let raw = fs::read_to_string(path).expect("read kdf_vectors.json");
    let doc: KdfVectorsFile = serde_json::from_str(&raw).expect("parse kdf_vectors.json");
    let mut count = 0usize;

    for v in &doc.hybrid_cek_vectors {
        let cek = derive_hybrid_cek(
            &decode_32(&v.ss_classical_hex),
            &decode_32(&v.ss_pq_hex),
            &decode_32(&v.pk_classical_hex),
            &hex::decode(&v.pk_pq_hex).unwrap(),
            &hex::decode(&v.hdr_hex).unwrap(),
            v.suite_id,
        )
        .expect("derive_hybrid_cek");
        assert_eq!(hex::encode(&*cek), v.expected_cek_hex, "hybrid CEK mismatch in {}", v.name);
        count += 1;
    }

    for v in &doc.device_key_vectors {
        let (k_mac, k_enc) = derive_device_keys(
            &hex::decode(&v.k_master_hex).unwrap(),
            v.key_epoch,
            v.sender_id.as_bytes(),
        )
        .expect("derive_device_keys");
        assert_eq!(hex::encode(&*k_mac), v.expected_k_mac_dev_hex, "K_mac mismatch in {}", v.name);
        assert_eq!(hex::encode(&*k_enc), v.expected_k_enc_dev_hex, "K_enc mismatch in {}", v.name);
        count += 1;
    }

    for v in &doc.legacy_cek_vectors {
        let cek = derive_legacy_cek(
            &decode_32(&v.k_enc_dev_hex),
            &decode_32(&v.r_eph_hex),
            &hex::decode(&v.hdr_hex).unwrap(),
            v.suite_id,
        )
        .expect("derive_legacy_cek");
        assert_eq!(hex::encode(&*cek), v.expected_cek_hex, "legacy CEK mismatch in {}", v.name);
        count += 1;
    }

    for v in &doc.iot_ratchet_vectors {
        let k_n = decode_32(&v.k_n_hex);
        let (cek_n, k_mac_n) = derive_iot_message_keys(
            &k_n,
            &hex::decode(&v.hdr_hex).unwrap(),
            SUITE_IOT_SYM,
        )
        .expect("derive_iot_message_keys");
        let k_next = ratchet_iot_key(&k_n, v.counter).expect("ratchet_iot_key");
        assert_eq!(hex::encode(&*cek_n), v.expected_cek_n_hex, "IoT CEK mismatch in {}", v.name);
        assert_eq!(hex::encode(&*k_mac_n), v.expected_k_mac_n_hex, "IoT MAC mismatch in {}", v.name);
        assert_eq!(hex::encode(&*k_next), v.expected_k_next_hex, "IoT next key mismatch in {}", v.name);
        count += 1;
    }

    count
}

fn verify_envelopes(path: &str) -> usize {
    let raw = fs::read_to_string(path).expect("read envelope_vectors.json");
    let doc: EnvelopeVectorsFile = serde_json::from_str(&raw).expect("parse envelope_vectors.json");
    let mut count = 0usize;

    for v in &doc.envelopes {
        let env_bytes = hex::decode(&v.envelope_hex).unwrap();
        let parsed = parse_envelope(&env_bytes, 1024 * 1024).expect("Gate 1 parse_envelope");
        assert_eq!(hex::encode(parsed.hdr_bytes), v.hdr_hex, "HDR mismatch in {}", v.name);
        assert_eq!(parsed.header.profile_id, v.profile_id);
        assert_eq!(parsed.header.key_epoch, v.key_epoch);
        assert_eq!(parsed.header.timestamp_or_counter, v.timestamp_or_counter);
        assert_eq!(parsed.header.sender_id, v.sender_id);

        if let Some(ref kmac_hex) = v.k_mac_dev_hex {
            verify_outer_hmac_sha256(
                &decode_32(kmac_hex),
                parsed.hdr_bytes,
                parsed.encrypted_payload,
                parsed.auth_tag,
            )
            .unwrap_or_else(|e| panic!("HMAC verify failed in {}: {}", v.name, e));
        }

        // For Profile 5 (0x0501), verify bit-for-bit Rust no_std seal AND 5-Gate open!
        if v.suite_id_hex == "0x0501" {
            let k_dev = decode_32(v.k_dev_hex.as_ref().expect("k_dev_hex required for 0x0501"));
            let pt = hex::decode(&v.plaintext_hex).unwrap();

            // 1. Verify Rust seal reproduces the exact wire envelope bit-for-bit
            let mut sender = IotRatchetSession::with_counter_and_skip(
                v.key_epoch,
                k_dev,
                v.timestamp_or_counter,
                64,
            )
            .unwrap();
            let mut buf = vec![0u8; IotRatchetSession::sealed_len(&v.sender_id, pt.len()).unwrap()];
            let written = sender
                .seal(
                    &v.sender_id,
                    &pt,
                    decode_16(&v.nonce_hex),
                    decode_12(&v.iv_hex),
                    &mut buf,
                )
                .expect("Rust IoT seal");
            assert_eq!(
                hex::encode(&buf[..written]),
                v.envelope_hex,
                "Rust 0x0501 seal diverged from canonical vector {}",
                v.name
            );

            // 2. Verify Rust 5-Gate verify_and_open decrypts the canonical vector
            let mut receiver = IotRatchetSession::with_counter_and_skip(
                v.key_epoch,
                k_dev,
                v.timestamp_or_counter,
                64,
            )
            .unwrap();
            let mut out_pt = vec![0u8; pt.len() + 32];
            let pt_len = receiver
                .verify_and_open(&v.sender_id, &env_bytes, 1024 * 1024, &mut out_pt)
                .expect("Rust IoT verify_and_open");
            assert_eq!(&out_pt[..pt_len], pt.as_slice(), "Rust 0x0501 plaintext mismatch");
        }

        // Suppress unused constant warning while verifying 0x0102 codepoint matches
        if v.suite_id_hex == "0x0102" {
            assert_eq!(parsed.header.suite_id, SUITE_WAN_LEGACY);
        }

        count += 1;
    }

    count
}

fn verify_negative(path: &str) -> usize {
    let raw = fs::read_to_string(path).expect("read negative_tests.json");
    let doc: NegativeTestsFile = serde_json::from_str(&raw).expect("parse negative_tests.json");
    let mut count = 0usize;

    for c in &doc.cases {
        let env_bytes = hex::decode(&c.envelope_hex).unwrap();
        let cap = c.max_policy_bytes.unwrap_or(1024 * 1024);

        if c.expected_gate == 1 {
            let err = parse_envelope(&env_bytes, cap).expect_err(&format!(
                "Expected Gate 1 error in negative case {}",
                c.name
            ));
            assert_eq!(err.gate(), Some(1), "Wrong gate in {}", c.name);
            count += 1;
        } else if let Some(ref k_dev_hex) = c.iot_k_dev_hex {
            let k_dev = decode_32(k_dev_hex);
            let mut session = IotRatchetSession::with_counter_and_skip(
                c.iot_expected_epoch.unwrap_or(1),
                k_dev,
                c.iot_initial_counter.unwrap_or(1),
                16,
            )
            .unwrap();
            let initial_ctr = session.counter();
            let mut out = vec![0u8; 1024];
            let err = session
                .verify_and_open(
                    c.iot_expected_sender.as_deref().unwrap_or("esp32-01"),
                    &env_bytes,
                    cap,
                    &mut out,
                )
                .expect_err(&format!("Expected Gate {} error in {}", c.expected_gate, c.name));
            assert_eq!(err.gate(), Some(c.expected_gate), "Wrong gate in {}", c.name);
            assert_eq!(session.counter(), initial_ctr, "Ratchet counter mutated on rejected packet!");
            count += 1;
        }
    }

    count
}

fn iot_seal_cmd(args: &[String]) {
    if args.len() != 7 {
        eprintln!("Usage: strika-vectors iot-seal <sender> <epoch> <counter> <k_dev_hex> <plaintext_hex>");
        process::exit(2);
    }
    let sender = &args[2];
    let epoch: u32 = args[3].parse().expect("valid u32 epoch");
    let counter: u64 = args[4].parse().expect("valid u64 counter");
    let k_dev = decode_32(&args[5]);
    let pt = hex::decode(&args[6]).expect("valid plaintext hex");

    let mut session = IotRatchetSession::with_counter_and_skip(epoch, k_dev, counter, 64).unwrap();
    let mut buf = vec![0u8; IotRatchetSession::sealed_len(sender, pt.len()).unwrap()];
    let nonce = [0x42u8; 16];
    let iv = [0x24u8; 12];
    let written = session
        .seal(sender, &pt, nonce, iv, &mut buf)
        .expect("Rust IoT seal");
    let struct_size = core::mem::size_of::<IotRatchetSession>();
    println!(
        "{{\"envelope_hex\":\"{}\",\"iot_session_struct_bytes\":{}}}",
        hex::encode(&buf[..written]),
        struct_size
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: strika-vectors <verify-kdf|verify-envelopes|verify-negative|iot-seal> ...");
        process::exit(2);
    }
    if args[1] == "iot-seal" {
        iot_seal_cmd(&args);
        return;
    }
    if args.len() != 3 {
        eprintln!("Usage: strika-vectors <verify-kdf|verify-envelopes|verify-negative> <json-path>");
        process::exit(2);
    }
    let n = match args[1].as_str() {
        "verify-kdf" => verify_kdf(&args[2]),
        "verify-envelopes" => verify_envelopes(&args[2]),
        "verify-negative" => verify_negative(&args[2]),
        other => {
            eprintln!("Unknown command: {other}");
            process::exit(2);
        }
    };
    println!("Rust strika-vectors {}: {} checks PASSED", args[1], n);
}
