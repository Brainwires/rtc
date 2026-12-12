use super::*;

#[test]
fn test_parse_signature_schemes() -> Result<()> {
    let tests = vec![
        (
            "Translate",
            vec![
                SignatureScheme::EcdsaWithP256AndSha256 as u16,
                SignatureScheme::EcdsaWithP384AndSha384 as u16,
                SignatureScheme::EcdsaWithP521AndSha512 as u16,
                SignatureScheme::Pkcs1WithSha256 as u16,
                SignatureScheme::Pkcs1WithSha384 as u16,
                SignatureScheme::Pkcs1WithSha512 as u16,
            ],
            vec![
                SignatureHashAlgorithm {
                    hash: HashAlgorithm::Sha256,
                    signature: SignatureAlgorithm::Ecdsa,
                },
                SignatureHashAlgorithm {
                    hash: HashAlgorithm::Sha384,
                    signature: SignatureAlgorithm::Ecdsa,
                },
                SignatureHashAlgorithm {
                    hash: HashAlgorithm::Sha512,
                    signature: SignatureAlgorithm::Ecdsa,
                },
                SignatureHashAlgorithm {
                    hash: HashAlgorithm::Sha256,
                    signature: SignatureAlgorithm::Rsa,
                },
                SignatureHashAlgorithm {
                    hash: HashAlgorithm::Sha384,
                    signature: SignatureAlgorithm::Rsa,
                },
                SignatureHashAlgorithm {
                    hash: HashAlgorithm::Sha512,
                    signature: SignatureAlgorithm::Rsa,
                },
            ],
            false,
            None,
        ),
        (
            "InvalidSignatureAlgorithm",
            vec![
                SignatureScheme::EcdsaWithP256AndSha256 as u16, // Valid
                0x04FF, // Invalid: unknown signature with SHA-256
            ],
            vec![],
            false,
            Some(Error::ErrInvalidSignatureAlgorithm),
        ),
        (
            "InvalidHashAlgorithm",
            vec![
                SignatureScheme::EcdsaWithP256AndSha256 as u16, // Valid
                0x0003,                                         // Invalid: ECDSA with MD2
            ],
            vec![],
            false,
            Some(Error::ErrInvalidHashAlgorithm),
        ),
        (
            "InsecureHashAlgorithmDenied",
            vec![
                SignatureScheme::EcdsaWithP256AndSha256 as u16, // Valid
                SignatureScheme::EcdsaWithSha1 as u16,          // Insecure
            ],
            vec![SignatureHashAlgorithm {
                hash: HashAlgorithm::Sha256,
                signature: SignatureAlgorithm::Ecdsa,
            }],
            false,
            None,
        ),
        (
            "InsecureHashAlgorithmAllowed",
            vec![
                SignatureScheme::EcdsaWithP256AndSha256 as u16, // Valid
                SignatureScheme::EcdsaWithSha1 as u16,          // Insecure
            ],
            vec![
                SignatureHashAlgorithm {
                    hash: HashAlgorithm::Sha256,
                    signature: SignatureAlgorithm::Ecdsa,
                },
                SignatureHashAlgorithm {
                    hash: HashAlgorithm::Sha1,
                    signature: SignatureAlgorithm::Ecdsa,
                },
            ],
            true,
            None,
        ),
        // RFC 8446 section 4.2.3: MD5 "MUST NOT be offered or negotiated by any
        // implementation". Dropped by default; `with_insecure_hashes(true)` keeps it, an
        // opt-in departure listed in docs/conformance.md.
        (
            "Md5DeniedByDefault",
            vec![
                SignatureScheme::EcdsaWithP256AndSha256 as u16,
                0x0103, // ecdsa with MD5
            ],
            vec![SignatureHashAlgorithm {
                hash: HashAlgorithm::Sha256,
                signature: SignatureAlgorithm::Ecdsa,
            }],
            false,
            None,
        ),
        (
            "Md5KeptWithInsecureHashes",
            vec![0x0103],
            vec![SignatureHashAlgorithm {
                hash: HashAlgorithm::Md5,
                signature: SignatureAlgorithm::Ecdsa,
            }],
            true,
            None,
        ),
        (
            "OnlyInsecureHashAlgorithm",
            vec![
                SignatureScheme::EcdsaWithSha1 as u16, // Insecure
            ],
            vec![],
            false,
            Some(Error::ErrNoAvailableSignatureSchemes),
        ),
        (
            "Translate",
            vec![SignatureScheme::Ed25519 as u16],
            vec![SignatureHashAlgorithm {
                hash: HashAlgorithm::Ed25519,
                signature: SignatureAlgorithm::Ed25519,
            }],
            false,
            None,
        ),
        (
            "TranslateMlDsa87AndRsaPss512Distinct",
            vec![
                SignatureScheme::MlDsa87 as u16,
                SignatureScheme::PssWithSha512 as u16,
            ],
            vec![
                SignatureHashAlgorithm {
                    hash: HashAlgorithm::MlDsa,
                    signature: SignatureAlgorithm::MlDsa87,
                },
                SignatureHashAlgorithm {
                    hash: HashAlgorithm::Ed25519,
                    signature: SignatureAlgorithm::RsaPssRsaeSha512,
                },
            ],
            false,
            None,
        ),
        (
            "RejectUnsupportedMlDsa44",
            vec![0x0904],
            vec![],
            false,
            Some(Error::ErrInvalidSignatureAlgorithm),
        ),
    ];

    for (name, inputs, expected, insecure_hashes, want_err) in tests {
        let output = parse_signature_schemes(&inputs, insecure_hashes);
        if let Some(err) = want_err {
            if let Err(output_err) = output {
                assert_eq!(
                    err.to_string(),
                    output_err.to_string(),
                    "Expected error: {err:?}, got: {output_err:?}"
                );
            } else {
                panic!("expect err, but got non-err for {name}");
            }
        } else if let Ok(output_val) = output {
            assert_eq!(
                expected, output_val,
                "Expected signatureHashAlgorithm:\n{expected:?}\ngot:\n{output_val:?}",
            );
        } else {
            panic!("expect non-err, but got err for {name}");
        }
    }

    Ok(())
}

#[test]
fn ml_dsa_87_scheme_code_and_tls13_only_invariants() {
    let mldsa = SignatureHashAlgorithm::from_scheme_code(0x0906);
    assert_eq!(mldsa.hash, HashAlgorithm::MlDsa);
    assert_eq!(mldsa.signature, SignatureAlgorithm::MlDsa87);
    assert_eq!(mldsa.scheme_code(), 0x0906);
    assert!(mldsa.is_tls13_signature());
    assert_eq!(
        mldsa.crypto_scheme().unwrap(),
        crypto::SignatureScheme::MlDsa87
    );
    assert!(
        mldsa.tls12_schemes().is_empty(),
        "ML-DSA-87 must never be offered or selected in DTLS 1.2"
    );

    // Must not collide with rsa_pss_rsae_sha512 (0x0806), which shares low byte 0x06.
    let pss512 = SignatureHashAlgorithm::from_scheme_code(0x0806);
    assert_eq!(pss512.hash, HashAlgorithm::Ed25519);
    assert_eq!(pss512.signature, SignatureAlgorithm::RsaPssRsaeSha512);
    assert_eq!(pss512.scheme_code(), 0x0806);
    assert_ne!(mldsa, pss512);
}
