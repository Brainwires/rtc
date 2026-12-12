//! RFC 8446 appendix C.3: "It is RECOMMENDED that implementations implement "deterministic
//! ECDSA" as specified in [RFC6979]." `DtlsSettings::with_deterministic_ecdsa` (on in
//! the `StrictRfc` profile, built with the `ecdsa-rfc6979` cargo feature) has the peer
//! connection's ECDSA certificate key sign its handshakes by RFC 6979. Between two engines in
//! memory on a virtual clock: the signatures each side makes that way are the ones the other
//! side verifies (DTLS 1.3 CertificateVerify, DTLS 1.2 ServerKeyExchange and CertificateVerify),
//! so the association comes up and carries data. The signer itself, against the RFC 6979
//! vectors, is tested in rtci-crypto (`rfc6979_test.rs`) and on the transport's key
//! (`deterministic_ecdsa_signs_the_certificate_key_by_rfc_6979`).

mod dc_common;

use anyhow::Result;
use dc_common::Pair;
use dtls::cipher_suite::CipherSuiteId;
use rtci::peer_connection::configuration::BehaviourProfile;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;

#[test]
fn peers_that_sign_by_rfc_6979_connect_over_dtls_1_3_and_1_2() -> Result<()> {
    for (version, suites) in [
        ("DTLS 1.3", vec![]),
        (
            "DTLS 1.2",
            vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256],
        ),
    ] {
        for strict_profile in [false, true] {
            let settings = || {
                let builder = if strict_profile {
                    SettingEngineBuilder::new().with_behaviour_profile(BehaviourProfile::StrictRfc)
                } else {
                    SettingEngineBuilder::new().dtls(|s| s.with_deterministic_ecdsa(true))
                };
                builder.dtls(|s| s.with_cipher_suites(suites.clone()))
            };
            let mut pair = Pair::with_setting_engines(
                "127.0.0.1:50010",
                settings(),
                "127.0.0.1:50011",
                settings(),
            )?;
            let local = pair.open_channel("data")?;
            assert!(
                pair.deliver(false, local, b"signed by RFC 6979")?,
                "{version}, StrictRfc {strict_profile}"
            );
        }
    }
    Ok(())
}
