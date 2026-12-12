# CNSA 2.0, FIPS 140-3, and FIPS 204 `ML-DSA-87` in `rtci`

This guide documents how `rtci` implements the NSA Commercial National Security Algorithm
Suite 2.0 (CNSA 2.0), FIPS 140-3 validated cryptography (`crypto-aws-lc-fips`), and FIPS 204
`ML-DSA-87` (`0x0906`) DTLS 1.3 authentication.

---

## 1. CNSA 2.0 Algorithm Mapping

| Function | NSA CNSA 2.0 Requirement | `rtci` Implementation | Wire / OID Identifier |
|---|---|---|---|
| Transport protocol | TLS 1.3 / DTLS 1.3 only | `DtlsVersion::Dtls1_3` (`min = max`) | `0xFEFC` (DTLS 1.3), `0x0304` (TLS 1.3) |
| Key establishment | ML-KEM-1024 (FIPS 203; hybrid P-384 during transition) | `NamedCurve::SecP384r1MlKem1024` (RFC 10024) | `0x11ED` (1,665 B client/server share) |
| Digital signatures (strict PQ) | ML-DSA-87 (FIPS 204) | `SignatureScheme::MlDsa87` (`draft-ietf-tls-mldsa`) | `0x0906`, OID `2.16.840.1.101.3.4.3.19` |
| Digital signatures (transitional) | ML-DSA-87 preferred, ECDSA P-384 + SHA-384 permitted | `Cnsa20Policy::transitional()` | `0x0906`, `0x0503` |
| DTLS symmetric AEAD + HKDF | AES-256-GCM + SHA-384 | `CipherSuiteId::Tls_Aes_256_Gcm_Sha384` | `0x1302` |
| SRTP / SRTCP media encryption | AES-256-GCM (RFC 7714) | `SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm` | `0x0008` |
| SDP certificate fingerprints | SHA-384 (RFC 8122 §5) | Emits `sha-384` only; verifies `sha-384` / `sha-512` only | `a=fingerprint:sha-384 ...` |
| TURN-over-TLS (`turns:` / `stuns:`) | TLS 1.3 + `SecP384r1MLKEM1024` + `TLS_AES_256_GCM_SHA384` | `rtci_dtls::rustls_provider::cnsa_2_0_crypto_provider` | `0x11ED` + `0x1302` |
| TURN-over-DTLS | DTLS 1.3 + `Cnsa20Policy` | `ConfigBuilder::with_cnsa_2_0(policy)` | `0xFEFC` + `0x11ED` + `0x1302` |

---

## 2. Quick-Start Configuration

Enable `crypto-aws-lc-rs` (or `crypto-aws-lc-fips` for FIPS 140-3 mode) in `Cargo.toml`:

```toml
[dependencies]
rtci = { version = "0.9", default-features = false, features = ["crypto-aws-lc-fips"] }
```

### Strict CNSA 2.0 (ML-DSA-87 only, auto-generated certificate)

```rust
use std::sync::Arc;
use std::time::Instant;
use rtci::crypto::providers::AwsLcRsProvider;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::setting_engine::{Cnsa20Policy, SettingEngineBuilder};

let provider = Arc::new(AwsLcRsProvider::new());
// Verify FIPS 140-3 module activation when built with `crypto-aws-lc-fips`.
assert!(rtci::crypto::providers::is_fips_mode());

let setting_engine = SettingEngineBuilder::new()
    .with_crypto_provider(provider)
    .with_cnsa_2_0(Cnsa20Policy::strict())
    .build();

// Automatically generates a self-signed FIPS 204 ML-DSA-87 certificate and emits
// `a=fingerprint:sha-384 ...` only in SDP offers and answers.
let pc = RTCPeerConnectionBuilder::new()
    .with_setting_engine(setting_engine)
    .build(Instant::now())?;
```

### Transitional CNSA 2.0 (ML-DSA-87 preferred, ECDSA P-384 + SHA-384 permitted)

```rust
let setting_engine = SettingEngineBuilder::new()
    .with_crypto_provider(provider)
    .with_cnsa_2_0(Cnsa20Policy::transitional())
    .build();
```

### Explicit ML-DSA-87 Certificate Generation & PEM Persistence

```rust
use rtci::crypto::SignatureScheme;
use rtci::peer_connection::certificate::{RTCCertificate, RTCCertificateParams};

let cert = RTCCertificate::generate(
    provider.crypto(),
    SignatureScheme::MlDsa87,
    RTCCertificateParams::new(vec!["peer.example.gov".to_owned()]),
)?;
let pem = cert.export_pem()?;
let fingerprints = cert.get_fingerprints(provider.crypto())?;
```

---

## 3. FIPS 140-3 Module Boundary (`crypto-aws-lc-fips`)

The additive `crypto-aws-lc-fips` feature is wired across `rtci-crypto`, `rtci-dtls`, `rtci-srtp`,
`rtci-sframe`, `rtci-stun`, `rtci-ice`, `rtci-turn`, root `rtci`, and `rtci-c`. It activates:

- `aws-lc-rs/fips` (`aws-lc-fips-sys`, AWS-LC's CMVP-validated FIPS 140-3 module)
- `rustls/fips` (for TURN-over-TLS and WebPKI verification)
- `rcgen/fips` (for X.509 certificate signing)

### Closed Cipher Boundary in `rtci-crypto`

Outside FIPS mode (`crypto-aws-lc-rs`), `AwsLcRsCrypto` uses RustCrypto for AES-ECB/CTR/CBC
and (on SHA hardware) HMAC-SHA1. When `crypto-aws-lc-fips` is active (`aws_lc_rs::try_fips_mode().is_ok()`),
`AwsLcRsCrypto` routes **all** of these operations inside the AWS-LC FIPS 140-3 module boundary:

- `block_encrypt` (SRTP key derivation, RFC 3711 §4.3.3 / RFC 6188 §3) -> `aws_lc_rs::cipher::EncryptingKey::ecb`
- `new_stream_cipher` (SRTP AES-CM / SFrame CTR) -> `aws_lc_rs::cipher::EncryptingKey::ctr`
- `new_cbc` (DTLS 1.2 AES-256-CBC) -> `aws_lc_rs::cipher::{EncryptingKey, DecryptingKey}::cbc`
- `new_hmac` (all HMAC-SHA1/256/384/512) -> `aws_lc_rs::hmac::Key`
- `AwsLcRsRandom::fill` and `fill_secret` -> `aws_lc_rs::rand::SystemRandom` (SP 800-90A DRBG)
- `new_aead` (AES-128-GCM / AES-256-GCM), `new_header_mask`, `ML-KEM-1024`, `P-384`, `ML-DSA-87`, `SHA-384` -> AWS-LC FIPS module

Note: Legacy non-FIPS primitives (MD5 for STUN long-term credential hashing, AES-CCM, ChaCha20-Poly1305)
are never negotiated under `Cnsa20Policy`.

### Build Prerequisites & Verification

Building `aws-lc-fips-sys` requires `cmake`, `ninja`, `go`, and `perl` on Linux/macOS:

```bash
# Ubuntu / Debian
sudo apt-get install -y cmake ninja-build golang perl

# Query runtime FIPS status (confirms aws-lc-fips-sys linked + POST passed)
rtci::crypto::providers::is_fips_mode() // -> true
AwsLcRsCrypto::fips_self_test_passed()  // -> true
```

> [!NOTE]
> CMVP validation applies to the unmodified `aws-lc-fips-sys` module built in accordance with
> AWS-LC's Security Policy on a validated OS/architecture platform. See
> [docs/security-audit-scope.md](security-audit-scope.md) for deployment validation boundaries.

---

## 4. FIPS 204 `ML-DSA-87` (`0x0906`) Wire & Fragmentation Details

- **TLS SignatureScheme code point:** `0x0906` (`draft-ietf-tls-mldsa`), DTLS 1.3 only
  (`tls12_schemes()` is empty; never offered or accepted in DTLS 1.2).
- **X.509 SPKI OID:** `2.16.840.1.101.3.4.3.19` (`id-ml-dsa-87`, RFC 9881). Per RFC 9881 §3,
  `rtci-dtls` strictly requires `AlgorithmIdentifier.parameters` to be **absent** (`None`);
  certificates carrying trailing `NULL` or non-empty parameters are rejected with `bad_certificate`.
- **Key and signature sizes:** 2,592-byte raw public key; 4,627-byte `CertificateVerify` signature.
- **Flight size and RFC 9147 §5.8.3 pacing:** A mutual-authentication DTLS 1.3 handshake with
  `SecP384r1MLKEM1024` (1,665 B shares) + `ML-DSA-87` certificates (~3.5 KB DER + 4,627 B
  `CertificateVerify` per side) produces a ~10–14 KB server flight. At the default 1,200-byte
  DTLS MTU, `rtci-dtls` fragments all handshake messages to `<= 1200` bytes and paces bursts to
  `MAX_RECORDS_PER_TRANSMISSION = 10` records per RFC 9147 §5.8.3, completing smoothly over
  delayed-ACK / retransmit timers (`dtls13::handshake_test::ml_dsa_87_mutual_auth_handshake_over_mtu_1200`).

---

## 5. Downgrade-Refusal Guarantees

A peer configured with `SettingEngineBuilder::with_cnsa_2_0(policy)` (or
`dtls::config::ConfigBuilder::with_cnsa_2_0(policy)`) **hard-fails** (never silently falls back)
against every non-compliant configuration or peer:

| Downgrade / Misconfiguration Vector | Enforcement Point | Result |
|---|---|---|
| `ring` provider or provider lacking `ML-DSA-87` / `SecP384r1MLKEM1024` | `RTCPeerConnection::build` / `ConfigBuilder::build` | `Error::Cnsa20PolicyViolation` |
| `disable_certificate_fingerprint_verification(true)` or `allow_insecure_verification_algorithm(true)` | `RTCPeerConnection::build` / `ConfigBuilder::build` | `Error::Cnsa20PolicyViolation` |
| Local P-256 / Ed25519 / RSA cert (or P-384 cert under `strict()`) | `RTCPeerConnection::build` / `ConfigBuilder::build` | `Error::Cnsa20PolicyViolation` |
| Local DTLS AES-128 or SRTP AES-128 override | `RTCPeerConnection::build` / `ConfigBuilder::build` | `Error::Cnsa20PolicyViolation` |
| Remote DTLS 1.2-only peer | DTLS 1.3 handshake | Fatal alert / handshake failure |
| Remote classical-curves-only or `X25519MLKEM768`-only peer | DTLS 1.3 `supported_groups` / `key_share` | Fatal alert (`insufficient_security` / `handshake_failure`) |
| Remote DTLS `TLS_AES_128_GCM_SHA256`-only peer | DTLS 1.3 cipher suite negotiation | Fatal alert / handshake failure |
| Remote SRTP AES-128-only peer (`use_srtp_required`) | DTLS `use_srtp` negotiation | Fatal alert / handshake failure |
| Remote SDP with `sha-256` / `sha-1` fingerprint only | `set_remote_description` & `verify_peer_certificate` | `Error::ErrUnsupportedFingerprintAlgorithm` / `bad_certificate` |
| Remote P-256 / RSA peer cert (or P-384 under `strict()`) | DTLS 1.3 `signature_algorithms` / `CertificateVerify` | Fatal alert / handshake failure |

All positive and negative cases are pinned in `tests/cnsa_2_0_compliance_rtc2rtc.rs`,
`tests/dtls_mldsa87_certificate_rtc2rtc.rs`, and `rtci-dtls/src/dtls13/handshake_test.rs`.
