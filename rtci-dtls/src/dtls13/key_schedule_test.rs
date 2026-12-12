//! The key schedule against the trace of RFC 8448 section 3 (which is TLS 1.3, so with the
//! `"tls13 "` label prefix), and what DTLS 1.3 changes: the prefix and the record-number key.

use super::key_schedule::*;
use super::suite::Suite13;
use crate::cipher_suite::CipherSuiteId;
use crate::error::Result;
use std::sync::Arc;

fn provider() -> Arc<dyn crypto::RTCCryptoProvider> {
    crypto::default_provider().expect("a built-in crypto provider is enabled for tests")
}

pub(crate) fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .map(|byte| (byte as char).to_digit(16).expect("a hex digit") as u8)
        .collect();
    assert!(digits.len().is_multiple_of(2));
    digits
        .chunks(2)
        .map(|pair| (pair[0] << 4) | pair[1])
        .collect()
}

const AES128: Suite13 = Suite13 {
    id: CipherSuiteId::Tls_Aes_128_Gcm_Sha256,
};

// vector-set rfc8448-3: 1 case
#[test]
fn the_key_schedule_reproduces_the_rfc_8448_trace() -> Result<()> {
    let provider = provider();
    let crypto = provider.crypto();
    let mut schedule = KeySchedule::new(crypto, AES128, TLS13_LABEL_PREFIX)?;

    // "extract secret handshake", "derive secret tls13 c hs traffic / s hs traffic".
    schedule.enter_handshake(
        crypto,
        &hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"),
        &hex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"),
    )?;
    let client_handshake = schedule.client_handshake_traffic.clone().unwrap();
    let server_handshake = schedule.server_handshake_traffic.clone().unwrap();
    assert_eq!(
        client_handshake.as_ref(),
        hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
    );
    assert_eq!(
        server_handshake.as_ref(),
        hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
    );

    // "derive write traffic keys for handshake data".
    let keys = schedule.traffic_keys(crypto, server_handshake.as_ref())?;
    assert_eq!(keys.key.as_ref(), hex("3fce516009c21727d0f2e4e86ee403bc"));
    assert_eq!(keys.iv.as_ref(), hex("5d313eb2671276ee13000b30"));
    assert_eq!(keys.sequence_number_key.len(), 16);

    // "extract secret master", "derive secret tls13 c ap traffic / s ap traffic / exp master".
    let through_server_finished =
        hex("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");
    schedule.enter_application(crypto, &through_server_finished)?;
    assert_eq!(
        schedule
            .client_application_traffic
            .as_ref()
            .unwrap()
            .as_ref(),
        hex("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5")
    );
    let server_application = schedule.server_application_traffic.clone().unwrap();
    assert_eq!(
        server_application.as_ref(),
        hex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643")
    );
    assert_eq!(
        schedule.exporter.as_ref().unwrap().as_ref(),
        hex("fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50")
    );
    let keys = schedule.traffic_keys(crypto, server_application.as_ref())?;
    assert_eq!(keys.key.as_ref(), hex("9f02283b6c9c07efc26bb9f2ac92e356"));
    assert_eq!(keys.iv.as_ref(), hex("cf782b88dd83549aadf1e984"));

    // "calculate finished tls13 finished" for the client: over the transcript through the
    // server's Finished, keyed from the client handshake traffic secret.
    assert_eq!(
        schedule.finished_verify_data(
            crypto,
            client_handshake.as_ref(),
            &through_server_finished
        )?,
        hex("a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61")
    );

    // "derive secret tls13 res master" over the transcript through the client's Finished,
    // and "generate resumption secret tls13 resumption" for the ticket of nonce 00 00.
    let resumption_master = schedule.take_resumption_master_secret(
        crypto,
        &hex("209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d"),
    )?;
    assert_eq!(
        resumption_master.as_ref(),
        hex("7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c")
    );
    assert_eq!(
        schedule
            .resumption_psk(crypto, resumption_master.as_ref(), &[0, 0])?
            .as_ref(),
        hex("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3")
    );
    // The Main Secret has no use left and is gone.
    assert!(
        schedule
            .take_resumption_master_secret(crypto, &[0; 32])
            .is_err()
    );
    Ok(())
}

#[test]
fn the_dtls_label_prefix_separates_the_keys_from_tls_13() -> Result<()> {
    let provider = provider();
    let crypto = provider.crypto();
    let shared = [0x42u8; 32];
    let transcript_hash = [0x17u8; 32];
    let secret_of = |prefix| -> Result<Vec<u8>> {
        let mut schedule = KeySchedule::new(crypto, AES128, prefix)?;
        schedule.enter_handshake(crypto, &shared, &transcript_hash)?;
        Ok(schedule
            .client_handshake_traffic
            .as_ref()
            .unwrap()
            .as_ref()
            .to_vec())
    };
    // RFC 9147 section 5.9: "dtls13", six bytes like "tls13 ", and a different key for it.
    assert_eq!(DTLS13_LABEL_PREFIX.len(), TLS13_LABEL_PREFIX.len());
    assert_ne!(
        secret_of(DTLS13_LABEL_PREFIX)?,
        secret_of(TLS13_LABEL_PREFIX)?
    );
    Ok(())
}

#[test]
fn each_suite_derives_keys_of_its_own_lengths() -> Result<()> {
    let provider = provider();
    let crypto = provider.crypto();
    for (id, hash_len, key_len, mask_key_len) in [
        (CipherSuiteId::Tls_Aes_128_Gcm_Sha256, 32, 16, 16),
        (CipherSuiteId::Tls_Aes_256_Gcm_Sha384, 48, 32, 32),
        (CipherSuiteId::Tls_ChaCha20_Poly1305_Sha256, 32, 32, 32),
        (CipherSuiteId::Tls_Aes_128_Ccm_Sha256, 32, 16, 16),
        (CipherSuiteId::Tls_Aes_128_Ccm_8_Sha256, 32, 16, 16),
    ] {
        let suite = Suite13::for_id(id).expect("a TLS 1.3 suite");
        let mut schedule = KeySchedule::new(crypto, suite, DTLS13_LABEL_PREFIX)?;
        schedule.enter_handshake(crypto, &[1; 32], &vec![2; hash_len])?;
        let secret = schedule.server_handshake_traffic.clone().unwrap();
        assert_eq!(secret.len(), hash_len, "{id}");
        let keys = schedule.traffic_keys(crypto, secret.as_ref())?;
        assert_eq!(keys.key.len(), key_len, "{id}");
        assert_eq!(keys.iv.len(), 12, "{id}");
        assert_eq!(keys.sequence_number_key.len(), mask_key_len, "{id}");
        // The three are separate keys: none is a prefix of another.
        assert_ne!(
            keys.key.as_ref()[..12],
            keys.iv.as_ref()[..],
            "{id}: key and iv"
        );
        assert_ne!(
            keys.key.as_ref(),
            &keys.sequence_number_key.as_ref()[..key_len.min(mask_key_len)],
            "{id}: key and sn key"
        );
        let verify_data =
            schedule.finished_verify_data(crypto, secret.as_ref(), &vec![3; hash_len])?;
        assert_eq!(verify_data.len(), hash_len, "{id}");

        schedule.enter_application(crypto, &vec![4; hash_len])?;
        let application = schedule.client_application_traffic.clone().unwrap();
        let next = schedule.next_application_traffic_secret(crypto, application.as_ref())?;
        assert_eq!(next.len(), hash_len);
        assert_ne!(
            next.as_ref(),
            application.as_ref(),
            "{id}: a key update changes the secret"
        );
    }
    Ok(())
}

#[test]
fn the_exporter_depends_on_label_context_and_length() -> Result<()> {
    let provider = provider();
    let crypto = provider.crypto();
    let mut schedule = KeySchedule::new(crypto, AES128, DTLS13_LABEL_PREFIX)?;
    schedule.enter_handshake(crypto, &[1; 32], &[2; 32])?;
    schedule.enter_application(crypto, &[3; 32])?;
    let exporter = schedule.exporter.clone().unwrap();
    let export = |label: &str, context: &[u8], length| {
        schedule
            .export(crypto, exporter.as_ref(), label, context, length)
            .map(|secret| secret.as_ref().to_vec())
    };
    let srtp = export("EXTRACTOR-dtls_srtp", &[], 60)?;
    assert_eq!(srtp.len(), 60);
    assert_eq!(srtp, export("EXTRACTOR-dtls_srtp", &[], 60)?);
    assert_ne!(srtp, export("EXTRACTOR-other", &[], 60)?);
    assert_ne!(srtp, export("EXTRACTOR-dtls_srtp", b"context", 60)?);
    // The length is part of the HkdfLabel, so a shorter output is not a prefix of a longer.
    assert_ne!(srtp[..32], export("EXTRACTOR-dtls_srtp", &[], 32)?[..]);
    Ok(())
}

#[test]
fn a_hello_retry_request_replaces_the_first_client_hello_with_its_hash() -> Result<()> {
    let provider = provider();
    let crypto = provider.crypto();
    let client_hello = [0xabu8; 100];
    let mut transcript = Transcript::default();
    assert!(transcript.is_empty());
    transcript.add(1, &client_hello);
    let hash_of_client_hello = transcript.hash(crypto, AES128)?;

    // RFC 8446 section 4.4.1: message_hash (254), a 24-bit length, Hash(ClientHello1).
    transcript.replace_with_message_hash(crypto, AES128)?;
    let mut expected = vec![254, 0, 0, 32];
    expected.extend_from_slice(&hash_of_client_hello);
    assert_eq!(
        transcript.hash(crypto, AES128)?,
        crypto
            .hash(crypto::HashAlgorithm::Sha256, &expected)
            .unwrap()
    );

    // A server that kept nothing starts from the hash in its cookie and gets the same.
    let mut stateless = Transcript::default();
    stateless.set_message_hash(&hash_of_client_hello);
    assert_eq!(
        stateless.hash(crypto, AES128)?,
        transcript.hash(crypto, AES128)?
    );

    // hash_with is the hash of the transcript with a message appended.
    let mut longer = transcript.clone();
    longer.add(2, b"hello");
    assert_eq!(
        transcript.hash_with(crypto, AES128, &[2, 0, 0, 5, b'h', b'e', b'l', b'l', b'o'])?,
        longer.hash(crypto, AES128)?
    );
    Ok(())
}

#[test]
fn the_certificate_verify_input_is_the_one_rfc_8446_defines() {
    let hash = [0x55u8; 32];
    let server = certificate_verify_input(true, &hash);
    assert_eq!(&server[..64], &[0x20; 64]);
    assert_eq!(&server[64..97], b"TLS 1.3, server CertificateVerify");
    assert_eq!(server[97], 0);
    assert_eq!(&server[98..], &hash);
    let client = certificate_verify_input(false, &hash);
    assert_eq!(&client[64..97], b"TLS 1.3, client CertificateVerify");
    assert_ne!(server, client);
}

/// One RFC 8448 trace as the key schedule sees it: the handshake messages (TLS 1.3 form) in
/// transcript order, where the printed transcript hashes fall in it (the index of the last
/// message each covers), the (EC)DHE secret, and every secret and key the trace prints.
struct Rfc8448Trace {
    messages: &'static [(&'static str, &'static str)],
    hello_retry: bool,
    hs_through: usize,
    ap_through: usize,
    res_through: usize,
    shared: &'static str,
    hs_hash: &'static str,
    c_hs: &'static str,
    s_hs: &'static str,
    s_hs_key: &'static str,
    s_hs_iv: &'static str,
    ap_hash: &'static str,
    c_ap: &'static str,
    s_ap: &'static str,
    exp: &'static str,
    s_ap_key: &'static str,
    s_ap_iv: &'static str,
    res_hash: &'static str,
    res: &'static str,
}

/// The number of RFC 8448 traces of sections 5 to 7 checked below.
const RFC8448_SECTIONS_5_TO_7: usize = 3;

/// Runs a trace through [`Transcript`] and [`KeySchedule`]: each transcript hash the trace
/// prints is the hash of the messages up to that point (the HelloRetryRequest's
/// message_hash substitution included), every secret and key derived from them is the
/// trace's, and the verify_data of both Finished messages is the one they carry.
fn check_rfc8448_trace(name: &str, trace: &Rfc8448Trace) -> Result<()> {
    let provider = provider();
    let crypto = provider.crypto();
    let messages: Vec<Vec<u8>> = trace.messages.iter().map(|(_, m)| hex(m)).collect();
    let mut transcript = Transcript::default();
    let mut hashes = Vec::new();
    for (i, message) in messages.iter().enumerate() {
        let length = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
        assert_eq!(message.len(), 4 + length, "{name}: {}", trace.messages[i].0);
        transcript.add(message[0], &message[4..]);
        if i == 0 && trace.hello_retry {
            transcript.replace_with_message_hash(crypto, AES128)?;
        }
        hashes.push(transcript.hash(crypto, AES128)?);
    }
    assert_eq!(
        hashes[trace.hs_through],
        hex(trace.hs_hash),
        "{name}: hs hash"
    );
    assert_eq!(
        hashes[trace.ap_through],
        hex(trace.ap_hash),
        "{name}: ap hash"
    );
    assert_eq!(
        hashes[trace.res_through],
        hex(trace.res_hash),
        "{name}: res hash"
    );

    let mut schedule = KeySchedule::new(crypto, AES128, TLS13_LABEL_PREFIX)?;
    schedule.enter_handshake(crypto, &hex(trace.shared), &hashes[trace.hs_through])?;
    let client_handshake = schedule.client_handshake_traffic.clone().unwrap();
    let server_handshake = schedule.server_handshake_traffic.clone().unwrap();
    assert_eq!(
        client_handshake.as_ref(),
        hex(trace.c_hs),
        "{name}: c hs traffic"
    );
    assert_eq!(
        server_handshake.as_ref(),
        hex(trace.s_hs),
        "{name}: s hs traffic"
    );
    let keys = schedule.traffic_keys(crypto, server_handshake.as_ref())?;
    assert_eq!(keys.key.as_ref(), hex(trace.s_hs_key), "{name}: hs key");
    assert_eq!(keys.iv.as_ref(), hex(trace.s_hs_iv), "{name}: hs iv");

    // The server's Finished covers the transcript through its CertificateVerify.
    let server_finished = &messages[trace.ap_through];
    assert_eq!(server_finished[0], 20, "{name}: the server's Finished");
    assert_eq!(
        schedule.finished_verify_data(
            crypto,
            server_handshake.as_ref(),
            &hashes[trace.ap_through - 1]
        )?,
        server_finished[4..],
        "{name}: server verify_data"
    );

    schedule.enter_application(crypto, &hashes[trace.ap_through])?;
    assert_eq!(
        schedule
            .client_application_traffic
            .as_ref()
            .unwrap()
            .as_ref(),
        hex(trace.c_ap),
        "{name}: c ap traffic"
    );
    let server_application = schedule.server_application_traffic.clone().unwrap();
    assert_eq!(
        server_application.as_ref(),
        hex(trace.s_ap),
        "{name}: s ap traffic"
    );
    assert_eq!(
        schedule.exporter.as_ref().unwrap().as_ref(),
        hex(trace.exp),
        "{name}: exp master"
    );
    let keys = schedule.traffic_keys(crypto, server_application.as_ref())?;
    assert_eq!(keys.key.as_ref(), hex(trace.s_ap_key), "{name}: ap key");
    assert_eq!(keys.iv.as_ref(), hex(trace.s_ap_iv), "{name}: ap iv");

    // The client's Finished covers everything before it: through the server's Finished, or
    // through the client's CertificateVerify when it authenticated (section 6).
    let client_finished = &messages[trace.res_through];
    assert_eq!(client_finished[0], 20, "{name}: the client's Finished");
    assert_eq!(
        schedule.finished_verify_data(
            crypto,
            client_handshake.as_ref(),
            &hashes[trace.res_through - 1]
        )?,
        client_finished[4..],
        "{name}: client verify_data"
    );
    assert_eq!(
        schedule
            .take_resumption_master_secret(crypto, &hashes[trace.res_through])?
            .as_ref(),
        hex(trace.res),
        "{name}: res master"
    );
    Ok(())
}

/// RFC 8448 sections 5 (a HelloRetryRequest, then P-256), 6 (client authentication) and 7
/// (middlebox compatibility mode) through the transcript and the key schedule, as section 3
/// is above.
#[test]
fn the_key_schedule_reproduces_the_rfc_8448_section_5_to_7_traces() -> Result<()> {
    let traces = [
        ("section 5", &RFC8448_5),
        ("section 6", &RFC8448_6),
        ("section 7", &RFC8448_7),
    ];
    assert_eq!(traces.len(), RFC8448_SECTIONS_5_TO_7);
    for (name, trace) in traces {
        check_rfc8448_trace(name, trace)?;
    }
    Ok(())
}

/// RFC 8448 section 5: the handshake messages in transcript order ({sender}, type).
const RFC8448_5_MESSAGES: &[(&str, &str)] = &[
    (
        "client ClientHello",
        concat!(
            "010000b00303b0b1c5a5aa37c5919f2ed1d5c6fff7fcb7849716945a2b8cee92",
            "58a346677b6f000006130113031302010000810000000b000900000673657276",
            "6572ff01000100000a00080006001d00170018003300260024001d0020e8e8e3",
            "f3b93a25ed97a14a7dcacb8a272c6288e585c6484d05262fcad062ad1f002b00",
            "03020304000d0020001e04030503060302030804080508060401050106010201",
            "0402050206020202002d00020101001c00024001",
        ),
    ),
    (
        "server ServerHello",
        concat!(
            "020000ac0303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e",
            "09e2c8a8339c001301000084003300020017002c0074007271dcd04bb88bc318",
            "9119398a00000000eefafc76c146b823b096f8aacad365dd0030953f4edf6256",
            "36e5f21bb2e23fcc654b1b5b40318d10d137abcbb87574e36e8a1f025f7dfa5d",
            "6e50781b5eda4aa15b0c8be778257d16aa3030e9e7841dd9e4c0342267e8ca0c",
            "af571fb2b7cff0f934b0002b00020304",
        ),
    ),
    (
        "client ClientHello",
        concat!(
            "010001fc0303b0b1c5a5aa37c5919f2ed1d5c6fff7fcb7849716945a2b8cee92",
            "58a346677b6f000006130113031302010001cd0000000b000900000673657276",
            "6572ff01000100000a00080006001d001700180033004700450017004104a6da",
            "7392ec591e17abfd535964b99894d13befb221b3def2ebe3830eac8f01518126",
            "77c4d6d2237e85cf01d6910cfb83954e76ba7352830534159897e8065780002b",
            "0003020304000d0020001e040305030603020308040805080604010501060102",
            "010402050206020202002c0074007271dcd04bb88bc3189119398a00000000ee",
            "fafc76c146b823b096f8aacad365dd0030953f4edf625636e5f21bb2e23fcc65",
            "4b1b5b40318d10d137abcbb87574e36e8a1f025f7dfa5d6e50781b5eda4aa15b",
            "0c8be778257d16aa3030e9e7841dd9e4c0342267e8ca0caf571fb2b7cff0f934",
            "b0002d00020101001c00024001001500af000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
    ),
    (
        "server ServerHello",
        concat!(
            "020000770303bb341d847fd789c47c387172dc0c9bf147fccacb5043d86ca4c5",
            "98d3ff571b9800130100004f003300450017004104583e054b7a66672ae020ad",
            "9d2686fcc85b5ad41a134a0f03ee72b893052bd85b4c8de6776f5b04ac07d835",
            "40eab3e3d9c547bc6528c4317d294686093a6cad7d002b00020304",
        ),
    ),
    (
        "server EncryptedExtensions",
        "080000180016000a0008000600170018001d001c0002400100000000",
    ),
    (
        "server Certificate",
        concat!(
            "0b0001b9000001b50001b0308201ac30820115a003020102020102300d06092a",
            "864886f70d01010b0500300e310c300a06035504031303727361301e170d3136",
            "303733303031323335395a170d3236303733303031323335395a300e310c300a",
            "0603550403130372736130819f300d06092a864886f70d010101050003818d00",
            "30818902818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826",
            "d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced4312",
            "0998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda4308467480",
            "30530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a",
            "8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b060355",
            "1d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5",
            "b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a5",
            "8c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102",
            "702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0",
            "a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b42b4de10000",
        ),
    ),
    (
        "server CertificateVerify",
        concat!(
            "0f0000840804008033ab13d4462707231b5dcae6c8190b63d1dabc74f28c3953",
            "70da0b07e5b83066d0246a31acd95df475bfd799a4a70d33ad93d3a317a9b2c0",
            "d237a5685b219e774112e391a247607d1aeff1bbd0a39f382ee1a5fe88ae99ec",
            "59228e6497e45d48ce275a6d5ef40d169fb6f9d33b052ed3dcdd6b5a48baafff",
            "bcb290128415bd38",
        ),
    ),
    (
        "server Finished",
        "140000208863e6bfb0420a927fa27f34336a70ae426e968e3eb884945b96856dba3976d1",
    ),
    (
        "client Finished",
        "1400002023f52fdb0709a55bd7f79b991f25484087bcfd4d4380b12326a52a28b2e368e1",
    ),
];
const RFC8448_5: Rfc8448Trace = Rfc8448Trace {
    messages: RFC8448_5_MESSAGES,
    hello_retry: true,
    hs_through: 3,
    ap_through: 7,
    res_through: 8,
    shared: "c142ce13ca11b5c2233652e63ad3d97844f1621fbfb9de69d547dc8fedeabeb4",
    hs_hash: "8aa8e828ec2f8a884fec95a3139de01c15a3daa7ff5bfc3f4bfcc21b438d7bf8",
    c_hs: "158aa7ab8855073582b41d674b4055cabcc534728f659314861b4e08e2011566",
    s_hs: "3403e781e2af7b6508da28574f6e95a1abf162de83a97927c37672a4a0cef8a1",
    s_hs_key: "4646bfac1712c426cd78d8a24a8a6f6b",
    s_hs_iv: "c7d395c08d62f297d13768ea",
    ap_hash: "50f63cbf36b0dd049e7a0ba27d6455745ea2aaac54bb167f9950b2b7ce9509da",
    c_ap: "75ecf4b972525aa0dcd057c9944d4cd5d82671d8843141d7dc2a4ff15a21dc51",
    s_ap: "5c74f87df04225db0f8209c9de6429e49435fdefa7cad61864874d12f31cfc8d",
    exp: "7c06d3ae106a3a374ace4837b3985cac67780a6e2c5c04b58319d584df09d223",
    s_ap_key: "f27a5d97bd25550c4823b0f3e5d29388",
    s_ap_iv: "0dd631f7b71cbbc797c35fe7",
    res_hash: "0e8b349158b855fdcd0c11dbbc4e83e43caa6e483c6c65df53151888e50165f4",
    res: "09170c6d472721566f9cf99b08699daff561ec8fb22d5a32c3f94ce009b69975",
};

/// RFC 8448 section 6: the handshake messages in transcript order ({sender}, type).
const RFC8448_6_MESSAGES: &[(&str, &str)] = &[
    (
        "client ClientHello",
        concat!(
            "010000bc03036a472236328b83af40386d3a3e1f1ce624fa4ed89ab865a4ff0f",
            "4144ce3ae2330000061301130313020100008d0000000b000900000673657276",
            "6572ff01000100000a00140012001d0017001800190100010101020103010400",
            "3300260024001d0020089cc2671f738d9a671e5b2e464981d05b76e361aa22ae",
            "a91f1d49ca10a7a362002b0003020304000d0020001e04030503060302030804",
            "0805080604010501060102010402050206020202002d00020101001c00024001",
        ),
    ),
    (
        "server ServerHello",
        concat!(
            "0200005603033b50fdf1c3d572e40e68953e7fff4e2758459c59afa0582c0ea0",
            "32874255fe6e00130100002e00330024001d00206c2e50e865919a6b5a12dfaf",
            "918f92b442567b0f89bc54478c6921366658f062002b00020304",
        ),
    ),
    (
        "server EncryptedExtensions",
        "080000240022000a00140012001d00170018001901000101010201030104001c0002400100000000",
    ),
    (
        "server CertificateRequest",
        concat!(
            "0d000027000024000d0020001e04030503060302030804080508060401050106",
            "0102010402050206020202",
        ),
    ),
    (
        "server Certificate",
        concat!(
            "0b00013b000001370001323082012e3081d5a003020102020107300a06082a86",
            "48ce3d04030230133111300f060355040313086563647361323536301e170d31",
            "36303733303031323430305a170d3236303733303031323430305a3013311130",
            "0f0603550403130865636473613235363059301306072a8648ce3d020106082a",
            "8648ce3d0301070342000408d530161575f4cfe7f154ee3448180086001e8843",
            "1a79ee62ee6e2f83ef38ba61e9fb37f34e007a7df4d2f5b56d1f04ece45d621f",
            "468406f5c3a15158948dd0a31a301830090603551d1304023000300b0603551d",
            "0f040403020780300a06082a8648ce3d0403020348003045022100df30fd4507",
            "f5edd22c1a6ff86db479ca693feeca3b71b3f9ef556b2937c0594d022062e2a4",
            "7250d320fea83c7e2dcb5b76a50e0200c09adbd13fee946e513e011d110000",
        ),
    ),
    (
        "server CertificateVerify",
        concat!(
            "0f00004b040300473045022100d7a4d34bd54f55fee1a89625678c3dd5e5f60d",
            "ac73ec940c5c7b9304a02084a90220289f595ed488b9ac689a3d192b1a8bb38f",
            "34af7874c059c9806a1f38269353e8",
        ),
    ),
    (
        "server Finished",
        "1400002093b70cdf4781985b96345caac701b4e750d3042df1a689d8faca812251113c11",
    ),
    (
        "client Certificate",
        concat!(
            "0b0001bf000001bb0001b6308201b23082011ba003020102020101300d06092a",
            "864886f70d01010b05003011310f300d06035504031306636c69656e74301e17",
            "0d3136303733303031323335395a170d3236303733303031323335395a301131",
            "0f300d06035504031306636c69656e7430819f300d06092a864886f70d010101",
            "050003818d0030818902818100c38175e004a68d093f823b9c379d201fbc0bb7",
            "a1c791905e3fbf76847e44e751ebbcd360bd945c81e5222bcc8846d3a8a0f93e",
            "9bf5bebabd92edf1de1ff19021703e7ab6c0901513f97e39b111f09c9348971c",
            "7b211984a754cd45fe095af0ea4236829bccf7a7fe9b2888e78ab477690a5b9e",
            "1ccbe91c6a4a0f97a7e02842010203010001a31a301830090603551d13040230",
            "00300b0603551d0f040403020780300d06092a864886f70d01010b0500038181",
            "001a7a5a018532b022af0767d486160cff2d167a1915d23835b54594916dc680",
            "be5d2e626076c5d52722ebcc775d7d99f980be2fc94d34acf6cc00ba90cbcfb0",
            "608aa1e7e3971ef0c07a41d47ad8345d1f81fe418a1cf41054429fd217bd777d",
            "c1cf08f05df90799c659361e0f1a8ee4ac0f7897420bdbc823da80a2f2ba2308",
            "1c0000",
        ),
    ),
    (
        "client CertificateVerify",
        concat!(
            "0f00008408040080186b2223b503a759c35dba0e9721b4b579138d5f0f5e6ec7",
            "feaaf27f3ad7f386c2c7bd7cb2be52fbf5ed8393f406ee79369692ec7ac69565",
            "1d858219e672a8eb7b2a677b640b46ab630edc5f3f2f8272b9c0d906f81f84dd",
            "c5b8c7bcf955c78a3cf99e5016f73e04eb7dfcb28833f13e8f75ec2ff3581e2f",
            "098ad4157fd6d6ad",
        ),
    ),
    (
        "client Finished",
        "140000209afe2ba2f63a09d229d8a429e5b37ffd9fcc73bdb5911b82425972aa2892440f",
    ),
];
const RFC8448_6: Rfc8448Trace = Rfc8448Trace {
    messages: RFC8448_6_MESSAGES,
    hello_retry: false,
    hs_through: 1,
    ap_through: 6,
    res_through: 9,
    shared: "7dc114f6475dfa7977be736ef7cbebc48c70329e8e9a74b4d7033c43f9597d4f",
    hs_hash: "88ebc042bd0d5a643b22fca7a47defd4007dfe184949a6261c596c4e002a74a2",
    c_hs: "cec7a30c6872070f22a7eeb065768db67c45e29533db879908ce6dc66f5911de",
    s_hs: "8b02d3c00442a2722c4098ebe8675b23e801510f0d7ed778d8eb0b8f42a19a5e",
    s_hs_key: "6cb6e60619d8c7355c5d4c4bc2be90d5",
    s_hs_iv: "64f239530c3b888fde85e0be",
    ap_hash: "5177a29af5a17f9b4933e431851d128345366c1720d38f8f0465eeeae6740372",
    c_ap: "73c2e890fa8d067258d6d50fa92fe456b098cf00d9727eed91e8892ef4e6f860",
    s_ap: "c49a91faf57f8c545d5048a015bf849ff63942e4a7edcd319f8b438a97c52e21",
    exp: "052e39795e5f2be6e4e0974cfdd86c6a7afe3e57e5589810a3cccf642958beb2",
    s_ap_key: "88b3123ddecadf8c1ba298e2c18176b0",
    s_ap_iv: "4e0978513f9de8327c08e4f3",
    res_hash: "391d004bd84c831b1582444414b4dc8064010ecc76f37f88bfeb1e88fe135c25",
    res: "1006dccbf40eb4eb978bff0392a9e452a4fbad58aa14784d5a241c6b49daccfb",
};

/// RFC 8448 section 7: the handshake messages in transcript order ({sender}, type).
const RFC8448_7_MESSAGES: &[(&str, &str)] = &[
    (
        "client ClientHello",
        concat!(
            "010000dc03034e640a3f2c2738f09c9418bd78edccd7559d0531199276d4d92a",
            "0e9ee9d77d0920a80c165581a8e0d06c0018d54d3a06dd32cfd4051eb026fad3",
            "fd0ba99269e6ef00061301130313020100008d0000000b000900000673657276",
            "6572ff01000100000a00140012001d0017001800190100010101020103010400",
            "3300260024001d00208e7292cf3056dbb0d25fcbe55c107dc9bbf83dd9708f39",
            "203ba341249a7d9b63002b0003020304000d0020001e04030503060302030804",
            "0805080604010501060102010402050206020202002d00020101001c00024001",
        ),
    ),
    (
        "server ServerHello",
        concat!(
            "020000760303e5dd5948c435f7a38f0f0130708dc322d9df09abd4838117c183",
            "a7bb6d994f2c20a80c165581a8e0d06c0018d54d3a06dd32cfd4051eb026fad3",
            "fd0ba99269e6ef130100002e00330024001d00203e30f0f4ba551afd62768341",
            "175f5265e4daf0c8841617aa4fafdd2142320c22002b00020304",
        ),
    ),
    (
        "server EncryptedExtensions",
        "080000240022000a00140012001d00170018001901000101010201030104001c0002400100000000",
    ),
    (
        "server Certificate",
        concat!(
            "0b0001b9000001b50001b0308201ac30820115a003020102020102300d06092a",
            "864886f70d01010b0500300e310c300a06035504031303727361301e170d3136",
            "303733303031323335395a170d3236303733303031323335395a300e310c300a",
            "0603550403130372736130819f300d06092a864886f70d010101050003818d00",
            "30818902818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826",
            "d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced4312",
            "0998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda4308467480",
            "30530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a",
            "8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b060355",
            "1d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5",
            "b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a5",
            "8c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102",
            "702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0",
            "a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b42b4de10000",
        ),
    ),
    (
        "server CertificateVerify",
        concat!(
            "0f00008408040080a2301a68dd1ceee6938fe9d40c46b9201b34d59952a37e06",
            "523a39cf8ba6c9c8b68ae94492af780516ed7b73c82812e99dd3fabea45e09d9",
            "c6848721c2808c61501b0c75e7fcaba5f78bef68a2c2b69b19558b3e40387eea",
            "93d25c7781c1cc00e9f519f7e2e4adb73e76d66089000a2dc866c2ed30bba50a",
            "0d457f19dc6eb9f3",
        ),
    ),
    (
        "server Finished",
        "14000020c8c3a8f1bff5274061f4bc3a7caffbdc9616094ca625caa65f8e76ed46db74d3",
    ),
    (
        "client Finished",
        "14000020692cab155cc6c100ead60733d0617f6fb09b71aa1e8c9accbbbc9e8ed336c1dd",
    ),
];
const RFC8448_7: Rfc8448Trace = Rfc8448Trace {
    messages: RFC8448_7_MESSAGES,
    hello_retry: false,
    hs_through: 1,
    ap_through: 5,
    res_through: 6,
    shared: "eef790559077db5bb63b6684e4169f051e8fb34ce59bafce2f9c8ee68cc4eb79",
    hs_hash: "745c55bac399310b7b5a7c81a2c130b4d56dff6f68c3ab477857601e01f1f8d1",
    c_hs: "2c3cb24a1081edb59518ee6861e89a6b72b3801afe7713e4cbbc21c0795bf831",
    s_hs: "cace3d555cc1c577cf970cff28cf978d6a9800085442e18d695b50f3151d18c8",
    s_hs_key: "041091fdab29f2c8abfb156dc5fc8d54",
    s_hs_iv: "7464d791685de05998fcbadb",
    ap_hash: "0707dcac7b2fa428cc7f691694a2590c806aaa5c0cf5087ed5385012e7f96cd4",
    c_ap: "743e4c6b56cf3909d1b06d01956ccd2c4b37758449aec41d98dae44924eaa299",
    s_ap: "b6b8144aa335ed3059c0c9c8f0ecabf7afc94af6643bdecdfd9210188fab7451",
    exp: "fb69121cea334db459e12272d179baca2369b643d11a6ac72b8b27a5c964feb1",
    s_ap_key: "edc4cbd0041c28cc7167441d7ca53e6a",
    s_ap_iv: "bf6c7d8e0a9545b427dcf139",
    res_hash: "a021d3a05bd418a772813875ef79b0af68c5123215427ab7333f8c27722a9fd5",
    res: "0b5d4407cea0a42a3a81dd477647b7fe9180db297e5114f1ad8796b4dc475004",
};
