//! Rust integration & negative security tests for `strika-core` (Profile 5 IoT 0x0501).

use strika_core::envelope::parse_envelope;
use strika_core::error::StrikaError;
use strika_core::iot::IotRatchetSession;
use strika_core::kdf::{derive_device_keys, derive_hybrid_cek};
use strika_core::{PROFILE_WAN, SUITE_WAN_HYBRID};

#[test]
fn test_iot_0x0501_seal_open_skip_and_anti_desync() {
    let k_master = [0x42u8; 32];
    let (_, k_dev) = derive_device_keys(&k_master, 3, b"esp32-scada-07").unwrap();

    let mut sender = IotRatchetSession::new(3, *k_dev);
    let mut receiver = IotRatchetSession::with_counter_and_skip(3, *k_dev, 1, 16).unwrap();

    let mut wire = [0u8; 256];
    let mut pt_out = [0u8; 128];

    // Message 1 (counter 1)
    let len1 = sender
        .seal("esp32-scada-07", b"temp=21.4C", [0x11; 16], [0x22; 12], &mut wire)
        .unwrap();
    let pt_len = receiver
        .verify_and_open("esp32-scada-07", &wire[..len1], 1024, &mut pt_out)
        .unwrap();
    assert_eq!(&pt_out[..pt_len], b"temp=21.4C");
    assert_eq!(receiver.counter(), 2);

    // Replay message 1 -> MUST fail at Gate 2
    let replay_err = receiver
        .verify_and_open("esp32-scada-07", &wire[..len1], 1024, &mut pt_out)
        .unwrap_err();
    assert_eq!(replay_err.gate(), Some(2));

    // Drop messages 2 and 3, deliver message 4
    let _ = sender
        .seal("esp32-scada-07", b"lost-2", [0x12; 16], [0x23; 12], &mut wire)
        .unwrap();
    let _ = sender
        .seal("esp32-scada-07", b"lost-3", [0x13; 16], [0x24; 12], &mut wire)
        .unwrap();
    let len4 = sender
        .seal("esp32-scada-07", b"temp=22.1C", [0x14; 16], [0x25; 12], &mut wire)
        .unwrap();

    // Tamper Auth_Tag -> Gate 4 fails and MUST NOT advance receiver counter
    let mut forged = wire;
    forged[len4 - 1] ^= 0xFF;
    let err4 = receiver
        .verify_and_open("esp32-scada-07", &forged[..len4], 1024, &mut pt_out)
        .unwrap_err();
    assert_eq!(err4.gate(), Some(4));
    assert_eq!(receiver.counter(), 2);

    // Tamper Profile_ID (downgrade attempt) -> Gate 3 fails
    let mut downgraded = wire;
    downgraded[5] = PROFILE_WAN;
    let err3 = receiver
        .verify_and_open("esp32-scada-07", &downgraded[..len4], 1024, &mut pt_out)
        .unwrap_err();
    assert_eq!(err3.gate(), Some(3));

    // Oversized policy cap -> Gate 1 fails
    let err1 = receiver
        .verify_and_open("esp32-scada-07", &wire[..len4], 8, &mut pt_out)
        .unwrap_err();
    assert_eq!(err1.gate(), Some(1));

    // Genuine message 4 still succeeds!
    let pt_len4 = receiver
        .verify_and_open("esp32-scada-07", &wire[..len4], 1024, &mut pt_out)
        .unwrap();
    assert_eq!(&pt_out[..pt_len4], b"temp=22.1C");
    assert_eq!(receiver.counter(), 5);
}

#[test]
fn test_hybrid_kdf_non_commutative_and_gate1_checks() {
    let ss_c = [0x01u8; 32];
    let ss_pq = [0x02u8; 32];
    let pk_c = [0xAAu8; 32];
    let pk_pq = [0xBBu8; 1568];
    let hdr = b"STRK-sample-hdr";

    let cek1 = derive_hybrid_cek(&ss_c, &ss_pq, &pk_c, &pk_pq, hdr, SUITE_WAN_HYBRID).unwrap();
    let cek2 = derive_hybrid_cek(&ss_pq, &ss_c, &pk_c, &pk_pq, hdr, SUITE_WAN_HYBRID).unwrap();
    assert_ne!(&*cek1, &*cek2);

    assert!(matches!(
        parse_envelope(b"NOPE1234", 1024),
        Err(StrikaError::Gate1Framing(_))
    ));
}
