# Key erasure in rtci-dtls, rtci-srtp and rtci-crypto

The rule: memory a secret was in is overwritten before it is freed. Every struct holding secret
key material derives `Zeroize` and `ZeroizeOnDrop`, or holds each secret in a type that does
(`crypto::SecretVec`, `zeroize::Zeroizing`). Key material is never built in a buffer that
grows: a `Vec` that grows moves to a new allocation and frees the old one as it is. Clauses:
RFC 5246 section 8.1 (the premaster secret is deleted once the master secret exists), RFC 8446
section 7.1 (a secret is erased once what derives from it is computed), RFC 7714
section 13.1 (SRTP keys, and a secret master salt, erased when no longer needed; RFC 3711 itself
has no erasure clause: its section 3.2.1 has the master key "kept secret").

## What holds what

| Secret | Where it lives | Erased (0.1.0) | Erased now | Test |
|---|---|---|---|---|
| (EC)DHE private scalar | the provider's key-exchange object (`ring::agreement::EphemeralPrivateKey`, AWS-LC) | ring: no (the freed key-exchange object kept it: 1 block per exchange, X25519 and P-256, measured with the 0.1.0 code path as mutation m6) | ring: yes (`ErasedOnDrop`; `into_inner` overwrites the slot when `agree_ephemeral` consumes the key; the stack copy is scrubbed after key agreement); AWS-LC: its own, not measured | `ring_ecdhe_private_key_and_shared_secret_are_erased` (scalar drawn from a known seed through the test-support seam) |
| X25519MLKEM768: the ML-KEM-768 decapsulation key (its seed `d`, `z` and the expanded `dk_PKE`), the ML-KEM shared secret, the encapsulation randomness `m` | ring provider: `ml-kem`'s `DecapsulationKey` (boxes of its own) inside `RingHybridKeyExchange`; `Zeroizing` buffers for the seed, `m` and the hybrid secret being built; the X25519 half as the row above. AWS-LC: its own | n/a (ring had no hybrid before 0.6.5) | ring: yes (`ml-kem`'s `Drop` with its `zeroize` feature overwrites `dk_PKE`, `d` and `z`; the buffers are `Zeroizing`; the X25519 key in `ErasedOnDrop`); AWS-LC: its own, not measured | `ring_hybrid_decapsulation_key_and_shared_secret_are_erased` (`d`, `z`, the X25519 scalar and the 64-byte secret found live, none in freed memory) |
| X25519MLKEM768 and SecP384r1MLKEM1024 on aws-lc-rs: the hybrid shared secret as `rtci-crypto` assembles it (ML-KEM part and ECDH part) | the Rust heap: a `Zeroizing` buffer allocated at the secret's full length (64 or 80 bytes), then the `SecretVec` | no (up to 0.6.6: the X25519MLKEM768 secret started as a 32-byte copy of the ML-KEM secret and grew, leaving that copy in the freed block) | yes (0.6.7: allocated at full length, so it never moves; `Zeroizing` on every exit path) | `aws_lc_rs_hybrid_secret_erasure.rs::the_aws_lc_rs_hybrid_secrets_leave_no_freed_rust_block` (every block freed during the exchange copied and searched for both halves; control `a_secret_grown_after_its_first_part_is_found_in_a_freed_block`; mutation `train-067-mutant-768-realloc` @ e1506872, agent-test run 47478329447: the test failed) |
| SecP384r1MLKEM1024 (RFC 10024): the P-384 private scalar, the ML-KEM-1024 decapsulation key (`d`, `z`, `dk_PKE`), the ML-KEM shared secret, the encapsulation randomness `m`, the 80-byte hybrid secret | ring provider: ring's P-384 `EphemeralPrivateKey` in an `ErasedOnDrop` and `ml-kem`'s `DecapsulationKey<MlKem1024>` inside `RingP384MlKem1024KeyExchange`; `Zeroizing` buffers for the seed, `m` and the hybrid secret (allocated at its full 80 bytes, so it never moves). AWS-LC: its own; the hybrid secret is assembled in a `Zeroizing` buffer of its full length | n/a (new in 0.6.7) | ring: yes (as for X25519MLKEM768: `ml-kem`'s `Drop` is generic over the parameter set); AWS-LC: its own, every AWS-LC block overwritten on release | `ring_p384_mlkem1024_decapsulation_key_and_shared_secret_are_erased` (`d`, `z`, the P-384 scalar and the 80-byte secret found live, none in freed memory); `aws_lc_heap_erasure.rs::aws_lc_overwrites_every_block_it_releases` (SecP384r1MLKEM1024 among the key exchanges) |
| (EC)DHE shared secret / DTLS 1.2 premaster secret | `SecretVec` from the provider; `State.pre_master_secret` | no: `into_bytes` to a plain `Vec`, `State` field plain, flight 4's local plain on error paths | yes: `SecretVec` end to end, forgotten once the master secret exists; the stack scrubbed after the provider computes it | `tests/dtls_secret_erasure.rs` (all DTLS 1.2 tests, process test) |
| PSK from the application's callback, PSK premaster secret | flight 3/4 locals | no (plain `Vec`) | yes (`SecretVec` on receipt; premaster built at its size) | `dtls12_psk_and_its_premaster_secret_are_erased` |
| DTLS 1.2 master secret | `State.master_secret`, sessions, tickets | no: `State` field plain; replaced without erasure | yes (`SecretVec`) | `dtls12_secrets_are_erased_for_every_cipher_suite_family`, ticket and serialization tests |
| PRF output and its `A(i)` values (master secret, key block, exporter output) | `prf_p_hash` | no: plain vectors, growing output buffer, truncated copy | yes: zeroizing buffers sized up front, HMAC keyed once | `tests/dtls_srtp_keying_material_erasure.rs::dtls12_*`, `dtls12_secrets_*` |
| Key block: client/server write keys, MAC keys, write IVs | `EncryptionKeys`; the record ciphers' IVs | no; `EncryptionKeys` printed every key in `Display`/`Debug` | yes: `EncryptionKeys` and `CryptoGcm`/`CryptoCcm`/`CryptoChaCha20` derive `Zeroize`, `ZeroizeOnDrop`; `Debug` prints lengths; `Display` removed | `dtls12_secrets_*` (the 4-byte AES-GCM/CCM implicit nonces are too short to search for; ChaCha20's 12-byte IVs are searched) |
| Record cipher key schedules | AES-CBC, AES-CCM: RustCrypto `aes` in the crate's objects; AES-GCM, ChaCha20: the provider | CBC/CCM no (`aes` without `zeroize`) | CBC/CCM yes (`aes`, `ctr` with `zeroize`); stack scrubbed after each is built | `dtls12_secrets_*`, `dtls13_secrets_*` (CCM) |
| Finished verify data inputs | master secret / finished keys (above) | as above | as above | as above (verify_data itself is sent, not secret) |
| DTLS-SRTP exporter output | `export_keying_material` returns `SecretVec` | DTLS 1.2: no (PRF); DTLS 1.3: yes | yes | `dtls_srtp_keying_material_erasure.rs` |
| DTLS 1.3 key schedule secrets, traffic secrets, exporter/resumption secrets | `KeySchedule`, `ReadEpoch.secret`, sessions | yes (`SecretVec`) | yes | `dtls13_secrets_are_erased_across_key_updates` |
| DTLS 1.3 traffic keys, record-number keys | the provider's AEAD and header-mask objects | ring: no; AWS-LC: yes | yes: ring's objects in an `ErasedOnDrop` allocation, overwritten after the drop | as above (ring's objects no longer left out of the search); `rtci-crypto/tests/ring_key_object_erasure.rs` |
| DTLS record keys of the AES-GCM and ChaCha20-Poly1305 suites; PRF, HKDF and cookie HMAC keys (HMAC-SHA-256/384) | ring provider: `ring::aead::LessSafeKey`, `ring::hmac::Key`; AWS-LC: its own | ring: no | yes (`ErasedOnDrop`) | `dtls12_secrets_*`, `ring_key_objects_are_erased_when_dropped` (the HMAC states are searched for there) |
| DTLS 1.3 record IVs | `RecordKeys` | no: inline in epochs kept in vectors that grow (copies freed), plain store in `Drop` | yes: `SecretVec` in the heap | `dtls13_secrets_*` (found in 0.1.0 code by the scan) |
| Resumption PSK (1.3), ticket keys, ticket plaintexts | `TicketIssuer`, `seal`/`open` | keys yes; plaintexts grew while built (copies freed) | yes: plaintexts sized up front; keys drawn with `fill_secret` | `dtls12_ticket_keys_*`, `dtls13_resumption_*` |
| External PSK (1.3) | `ExternalPsk` (`SecretVec`) | yes | yes | `dtls13_resumption_and_external_psk_secrets_are_erased` |
| Cookie secrets (1.2 HelloVerifyRequest, 1.3 HelloRetryRequest) | `CookieSecrets` in the endpoint; the HRR secret | no: the previous secret (after a rotation) was never erased; drawn from the buffered generator, whose output buffer kept them (the current secret taken out with `take()` was not observed left behind) | yes: both overwritten in place; drawn with `RTCRandom::fill_secret` | `cookie_secrets_are_erased_with_the_endpoint` (rotates, looks for both) |
| Serialized `State` (`marshal_binary`) | the returned bytes; `SerializedState` | intermediate copies freed as they were | intermediate copies erased, output written once at its size | `dtls12_state_serialization_leaves_no_master_secret_behind` |
| Certificate private key (PKCS#8) and the provider's parsed key pair | provider `SigningKey` (`pkcs8_der: SecretVec`; ring's `Ed25519KeyPair` / `EcdsaKeyPair` / `RsaKeyPair`); PEM import copy | ring key pair: no (1 freed block per key, Ed25519 and P-256, measured with the 0.1.0 layout as mutation m7); import copy plain | ring Ed25519/P-256 key pairs: yes (`ErasedOnDrop`); `pkcs8_der` and the import copy `SecretVec`; ring's RSA key pair keeps its private limbs in heap allocations of ring's own, which the crate cannot reach (by reading ring 0.17.14; not measured); the application's own copies (`pem`/`rcgen` buffers, the PKCS#8 it supplies) are its to protect | `ring_signing_key_objects_are_erased_when_dropped` (Ed25519 secret prefix, P-256 scalar in ring's Montgomery form) |
| SRTP master keys and salts | `SessionKeys` | yes (manual `Drop`) | yes (`Zeroize`, `ZeroizeOnDrop`) | `rtci-srtp/tests/key_erasure.rs` |
| SRTP session keys, salts, KDF output | `SecretVec` | yes | yes | `rtci-srtp/tests/key_schedule_erasure.rs` |
| SRTP AES-CM key schedules (payload cipher of the AES-CM profiles; RFC 6904 header-extension keystream of every profile) | 0.2.0: the key in a `SecretVec`, expanded into both AES schedules on the stack for every packet. Now: the expanded schedule in the boxed cipher object (`AesCtr`), used through a reference | heap: yes; stack: no (never observed in 0.1.0 / 0.2.0; measured for this change: both schedules of the SRTCP and header-extension keys in dead stack frames after every packet) | yes: nothing is expanded per packet; the object is overwritten whole when dropped and built over overwritten stack | `rtci-srtp/tests/key_residue.rs`, `key_schedule_erasure.rs` |
| SRTP HMAC-SHA1 states (AES-CM, NULL profiles) | ring provider, and the AWS-LC provider on a CPU with SHA instructions outside FIPS mode: RustCrypto `hmac` / `sha1` in a boxed object (`common::RustCryptoHmacSha1`); AWS-LC otherwise: `HMAC_CTX` | ring: heap no in 0.1.0, yes in 0.2.0; stack no (each MAC was computed on a copy of the keyed object in a stack frame) | yes (`hmac` 0.13, `sha1` 0.11 with `zeroize`; computed in the keyed object, in place; on a CPU without SHA instructions each MAC under the record overwrite). AWS-LC's `HMAC_CTX`: heap yes, stack under the record overwrite (below) | `with_ring_no_key_is_left_in_freed_rust_memory`, `key_residue.rs` |
| SRTP AES-GCM keys and round keys | the provider's AEAD object | ring: no; AWS-LC: yes | yes: ring's `LessSafeKey` in an `ErasedOnDrop` allocation, overwritten after the drop; what building it leaves on the stack is overwritten (`on_erased_stack`) | `with_ring_no_key_is_left_in_freed_rust_memory`, `key_residue.rs`, `aws_lc_*` |
| What building an SRTP context, re-deriving session keys and adding a master key leave on the stack (the master key and both of its AES schedules, session round keys, GHASH key, HMAC states) | dead stack frames of the calling thread | no | yes: run under `crypto::on_erased_stack` | `key_residue.rs` (build, rekey steps) |
| SFrame `base_key`, `sframe_key`, `sframe_salt`, ratchet base keys, HKDF intermediates | `SenderKeyRatchet.base_key` (`SecretVec`), `KeySalt` / `KeyContext.salt` (`Zeroizing`), `hkdf_extract` / `hkdf_expand` blocks (`Zeroizing` arrays), the keyed AEAD / AES-CTR / HMAC objects of the provider (`SuiteAead`) | not tested | must-3: the test found one freed block per session with the ring provider (CI at 980a587c): the store kept key contexts, salt inline, by value in a `HashMap`, whose moves (a removed key, a growing table) leave the bytes in a table freed unerased. Now each context is boxed and built over stack overwritten before and after | `rtci-sframe/tests/key_erasure.rs::sframe_keys_are_erased_when_dropped_with_every_provider` (heap: every suite, every provider of the build; AWS-LC's C allocations not seen) |
| STUN `MESSAGE-INTEGRITY` keys, TURN long-term key and password | `MessageIntegrity.key`, `LongTermCredentials.password`, the session key, the TURN client's `Session.key` (`SecretVec`) | yes | yes | by type; not searched for |
| ICE password (`a=ice-pwd`), TURN password (`RTCIceServer.credential`, `Url::password`) | the ICE agent's credential slots (local, remote, pending restart, the restart undo, the previous generation); the agent's TURN `Url`s; the peer connection's configuration; also the application's own `Credentials` / `RTCIceServer` / `AgentConfig` values, the session descriptions' SDP text, and transient `Url` lists and configuration copies inside the peer connection | no | must-3: the agent's slots (`ErasedCredentials`, overwritten on drop and on replacement), the agent's TURN `Url`s (on drop and in `set_ice_servers`) and the peer connection's configuration (on drop and in `set_configuration`). **Not erased** (1.0 items, they need public types changed): `Credentials::pwd`, `RTCIceServer::credential`, `Url::password` and `AgentConfig::local_pwd` are public `String` fields, so the values the application holds are its own and a value of those types cannot erase itself; the ICE password is also in every local and remote description's SDP string. **Not yet erased, internal (no API break needed; follow-up):** the `Url` lists the peer connection builds from its configuration (validation, `set_configuration`'s comparison, the reflexive and TURN engines' copies, `EngineSrflx` / `EngineTurn`) and configuration clones (`get_ice_servers`). Not RFC 7714 keys: exchanged through the application's signalling in the clear | `rtci-ice/tests/credential_erasure.rs::the_agents_ice_and_turn_passwords_are_erased` (heap) |
| `Debug`/log output | `SecretVec`, sessions, `SessionKeys`, `CryptoPrivateKey`: redacted | `EncryptionKeys`, `SerializedState` printed keys | redacted / no `Debug` | review |

## The ring provider's key objects

ring does not erase its own key objects when they are dropped (its maintainer decided against
destructor-based zeroization, ring issue #15, closed 2025-02-25). Since 0.2 the ring provider
keeps each key object it makes in an allocation of its own, `ErasedOnDrop<T>`
(`rtci-crypto/src/providers/ring.rs`): a `Box<MaybeUninit<T>>` lent out only as `&T`; on drop
the value is dropped in place and then the `size_of::<T>()` bytes are overwritten with volatile
writes before the box is freed. After the drop in place the slot holds no value, so the overwrite
is a write to the crate's own memory and does not depend on ring's layout. It covers
`ring::aead::LessSafeKey` (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305), `aead::quic::HeaderProtectionKey`
(DTLS 1.3 record-number keys) and `hmac::Key` (HMAC-SHA-256/384/512: the PRF, HKDF and cookie
keys). In ring 0.17 these keep their whole key schedule inline (AES round keys, the GHASH table,
the ChaCha20 key, the two SHA-2 states), with no allocation of their own. Measured: every one is
found live and none is left in freed memory after the drop
(`rtci-crypto/tests/ring_key_object_erasure.rs`, Linux x86_64, macOS arm64, Windows x86_64); the
SRTP and DTLS scans find no key of either provider after the drop, in the heap on every platform
and in the whole process on Linux. Mutations caught: the overwrite removed; the value moved to
another heap block before the drop.

What remains with ring:

- The ECDHE private key (`agreement::EphemeralPrivateKey`) and the Ed25519 and ECDSA P-256
  signing key pairs are kept in `ErasedOnDrop` too (since the second zeroize round); the
  private key is consumed by value by `agree_ephemeral`, so `into_inner` reads it out and
  overwrites the slot. Measured: found live, left in no freed block (before: one freed block
  each). The shared secret is in no freed block either. An RSA signing key pair keeps its
  private limbs in heap allocations of ring's own, freed by ring without erasure: out of the
  crate's reach, the provider's limit (from ring 0.17.14's source; not measured).
- Stack copies in DTLS. Building a key object leaves copies in the dead stack frames of the
  functions that built it, and a value moved out of the wrapper would be a copy it cannot
  reach (the wrapper never moves its value out). The DTLS crate calls `crypto::scrub_stack()`
  after building keyed objects and after key agreement. What the tests show for DTLS: copies
  carried from dead frames into heap padding were found and the scrub removes them (its
  removal is caught, m13 of the first round); DTLS has no stack measurement of the kind SRTP
  has (next section), so for a copy that stays on the stack DTLS is "scrubbed, not measured".
  `scrub_stack` is one bulk zero fill of a buffer in a never-inlined frame (32 KiB in an
  optimised build, 128 KiB in an unoptimised one: `debug_assertions`), made
  observable to the optimiser (`black_box` and a compiler fence) so it is not dropped as a
  dead store; it reaches the stack below its caller only, never registers or the frames above.
  Tested (zeroize3, ubuntu): its body emptied, the DTLS erasure tests fail in debug and release
  builds (runs 45659948616, 45659954724); the fill left unobservable, they fail in a release
  build (45659972471) and pass in a debug build (45659963417: at opt-level 0 nothing is
  removed, so the two cannot be told apart there). Cost: about 0.5 to 0.7 µs per call in an
  optimised build.

Since 0.6.5 the ring provider also has X25519MLKEM768, its ML-KEM-768 half from RustCrypto's
`ml-kem` (ring has no ML-KEM): the decapsulation key is `ml-kem`'s own type, which keeps its
secret parts in heap boxes and overwrites them when dropped (its `zeroize` feature; "Inside the
providers" below cites the lines), so it is held directly and not in an `ErasedOnDrop`; the
X25519 half is ring's `EphemeralPrivateKey` in an `ErasedOnDrop` as for the plain exchange; the
seed, the encapsulation randomness and the hybrid secret being assembled are `Zeroizing`
buffers, and `ml-kem`'s shared-key value is overwritten as soon as it is copied out
(`RingHybridKeyExchange`, `rtci-crypto/src/providers/ring.rs`). Measured:
`ring_key_object_erasure.rs::ring_hybrid_decapsulation_key_and_shared_secret_are_erased`.
Since 0.6.6 a TLS client may complete the X25519 half alone, when the server chose the X25519
share it sent beside the hybrid's (`complete_classical_component`, for rustls's
`complete_hybrid_component`): the X25519 key leaves its `ErasedOnDrop` through `into_inner` as in
`complete`, the X25519 secret goes straight into a `SecretVec`, and the unused decapsulation
key is dropped, which overwrites it as above. The erasure test covers `complete`; this path holds
no secret that `complete` does not.

Since 0.6.7 both providers also have SecP384r1MLKEM1024 (RFC 10024: P-384 ECDH and ML-KEM-1024).
On ring it is built like X25519MLKEM768 (`RingP384MlKem1024KeyExchange`,
`rtci-crypto/src/providers/ring.rs`): the P-384 half is ring's `EphemeralPrivateKey` in an
`ErasedOnDrop`, the ML-KEM-1024 decapsulation key `ml-kem`'s own type (the same generic `Drop`),
the seed, `m` and the 80-byte secret `Zeroizing` buffers, the secret's allocated at its full
length so that appending the ML-KEM part never moves the P-384 part. Measured:
`ring_key_object_erasure.rs::ring_p384_mlkem1024_decapsulation_key_and_shared_secret_are_erased`.
On aws-lc-rs (`P384MlKem1024KeyExchange`) the P-384 key and the ML-KEM-1024 state are AWS-LC's,
covered by `aws_lc_heap_erasure.rs::aws_lc_overwrites_every_block_it_releases`, and the secret is
assembled in a `Zeroizing` buffer of its full length.

## SRTP keys on the stack: what is guaranteed, and how it is known

RFC 7714 section 13.1: "If the master salt is to be kept secret, it MUST be properly erased when
no longer needed", and "The secret master key and all keys derived from it MUST be kept secret.
All keys MUST be properly erased when no longer needed."

**The measurement** (`rtci-srtp/tests/key_residue.rs`). Each step of a session's life runs on a
worker thread whose stack the test maps itself and fills with a known byte: building the
contexts, protecting and unprotecting RTP and RTCP (with RFC 6904 header-extension encryption),
re-keying (an MKI and a key derivation rate of two packets: session keys derived again on the
packet path, a second master key added and the first removed), tearing down. The contexts go
from one worker to the next as boxes, so what a worker's dead frames hold is what that step
left, and the test reads those bytes while the worker waits. Every key the session derives is
looked for in every form: the keys, the AES round keys of both schedules, the GHASH key (as
`H`, as two host-order words, and as the `H·x` table entry of carry-less-multiplication code),
the HMAC padded keys and both SHA-1 states in both word orders, the header-extension keys, each
key derivation epoch, the master key and the master salt. On Linux the whole process is searched
as well, while the contexts are alive (the search must find the keys where they are kept, and
must not find a master-key schedule in the heap) and after the teardown (nothing may be left
outside the workers' dead frames). A control leaves a key on a stack, in the heap, in a freed
block and in static data and finds each, and does not find an erased one. The inventories are
identical, digest for digest, in the test-environment image (glibc 2.39) and on GitHub's
runners (glibc 2.43) with one compiler.

**What 0.2.0 left** (ring provider, rustc 1.99.1, x86-64 Linux: 1943 key forms over the ten
profiles and both ways of keying, 2137 with rustc 1.100; 1995 on AArch64 macOS, the same
picture; the AWS-LC provider 1817):

| Step | `Context::new` | with an MKI and a key derivation rate |
|---|---|---|
| building | 298: the master key and both of its AES schedules (227), SRTCP HMAC-SHA1 states, SRTCP and SRTP round keys, for AES-GCM the GHASH key and table entry | the same |
| packets | 273: both AES schedules of the SRTCP and header-extension encryption keys, HMAC-SHA1 states | 537: the same and, from deriving again, the master key |
| re-keying | n/a | 537, for the new master key |
| tearing down | 0 | 0 |

Nothing outside dead stack frames, ever: no heap block, no other mapping. What a step leaves
is what the last calls at each depth wrote; later calls overwrite earlier residue, so the SRTP
keys are mostly hidden under the SRTCP ones in this table.

**What is done about it**

- Building a context, deriving session keys again and adding a master key run under
  `crypto::on_erased_stack`: the work runs in a frame of its own and the stack below it is
  overwritten afterwards (`scrub_stack`), 32 KiB of it in an optimised build and 128 KiB in an
  unoptimised one. The built-in providers use about 3 KiB there in an optimised build and 42 to
  47 KiB in an unoptimised one, where every temporary has a stack slot of its own: the deepest
  part is the AES key schedules of the key derivation (`common::block_encrypt` holds a cipher
  object of each AES key length in its frame, and `aes` builds the decryption schedule from the
  encryption one in frames below it). With one 32 KiB depth for every build, rustc 1.99.1's
  unoptimised build (the test environment's compiler) left the master key and its AES round
  keys 37.7 to 42.2 KB below the measurement's starting point, beyond the overwrite, in all 20
  measurements of the ring provider (run 45970063627); with rustc 1.100 nothing was left beyond it.
  The unoptimised depth is the deepest use measured (47 KiB) times 2.7. A measured depth (fill
  the stack below with a marker first, overwrite down to the lowest byte the work changed) was
  not taken: it writes the region, reads it back and writes it again instead of writing it once, and in an optimised build, where the
  work uses a tenth of the 32 KiB, it would only add cost to the set-up (row `zeroize-3` of
  docs/performance.md); the optimised depth and cost are unchanged.
- AES-CM: the expanded schedule lives in the boxed cipher object and a packet runs the counter
  mode over a reference to it; nothing is expanded per packet. `aes`'s cipher types are unions
  of a hardware and a larger portable schedule and the bytes of the variant not in use are
  never written by it (they are what the stack held where the value was built), so the object
  is overwritten whole when dropped, used bytes or not, and is built over stack that has just
  been overwritten.
- HMAC-SHA1 (ring provider; AWS-LC provider on SHA hardware since erase-2): since erase-2 the
  crate's own RFC 2104 composition over `sha1` 0.11's compression function
  (`common::RustCryptoHmacSha1`): the keyed object (both padded-key states) is boxed and erased on
  drop, and a MAC works in locals the crate overwrites before returning. Before, `hmac` 0.13's
  `HmacReset` computed it in the boxed object, but its `reset` built the inner state in a stack
  temporary it moved into the object (`self.digest = self.ipad_digest.clone()`), never erased:
  measured with erase-2's `aes` 0.9 on AArch64, the NULL profiles' SRTP / SRTCP and the DTLS
  AES-CBC suite's inner states were left in dead frames in optimised builds on macOS arm64 (run
  46375229220), where earlier a later AES call had happened to overwrite them. With
  `hmac` 0.12, as in 0.2.0, each MAC was computed on a copy of the whole keyed object in a
  stack frame: with everything else of this change in place that alone left 42 key forms in an
  optimised build on x86-64 Linux and 36 on AArch64 macOS.
- RustCrypto's AES on AArch64 (since erase-2): rtci-crypto uses `aes` 0.9.4 there, which takes
  the ARMv8 AES instructions whenever the CPU has them with no configuration; with `aes` 0.8.4
  they needed `--cfg aes_armv8`, which only this repository's own `.cargo/config.toml` passed, so
  every dependent's build on Apple silicon, Graviton or Android ran the portable fixsliced AES for
  each AES-CM packet, under the record overwrite of that path (`RUSTCRYPTO_AES_PORTABLE`). The
  repository no longer has that file, so its CI builds what a dependent builds;
  `secret.rs::rustcrypto_aes_hardware_on_aarch64` asserts the hardware path on the macOS arm64
  jobs. x86-64 and every other architecture keep `aes` 0.8.4: `aes` 0.9 adds VAES backends that
  copy all the round keys, widened to 256 bits, into a stack frame on every call (`x86_vaes256.rs`
  `broadcast_keys`, spilled to the stack in the generated code: `vbroadcastf128 48(%rdi), %ymm0;
  vmovups %ymm0, 400(%rsp)` and on), which would leave the AES-CTR key in a dead frame after every
  SRTP packet on CPUs with VAES (GitHub's x86-64 runners among them) and put the overwrite back on
  that path. The AArch64 backend of `aes` 0.9.4 reads its round keys from the cipher object
  (generated code: only zeros and a keystream block are stored to the stack).
- ring's AES-GCM `seal` / `open` were measured to leave no form of the key in a stack frame
  (x86-64 with AES-NI, AArch64 with the ARMv8 extensions): nothing to do there. On its portable
  path (no AES-NI / CLMUL: vpaes or no-hardware AES, fallback GHASH) they leave the GHASH key
  `H*x` (runs 46346020725 / 46346025637), so there each record runs under the overwrite
  (`record_depth::RING_AES_GCM_PORTABLE`, `providers::ring::ring_aes_gcm_hardware`).

**What is guaranteed, by which test**

| Claim | Where it is asserted |
|---|---|
| ring provider (the default), unoptimised and optimised builds, every profile, both ways of keying: no key the session derives is found in any form in the dead stack frames of the thread that built the contexts, protected and unprotected packets, re-keyed or tore down | `with_ring_key_handling_leaves_no_key_in_dead_stack_frames`, CI job `key_residue`: x86-64 Linux with the workspace's `rust-version` (the oldest supported compiler) and with stable, AArch64 macOS with stable |
| the same thread, the same build: nothing is left anywhere else in the process after the teardown, and no master-key schedule is in the heap while the contexts live | the same test, Linux (whole-process search) |
| either provider, unoptimised and optimised builds: building and tearing down leave nothing in dead stack frames | the same test and `with_aws_lc_building_and_tearing_down_leave_no_key_in_dead_stack_frames`: CI job `key_residue` (both builds, the same compilers and platforms), the ordinary test jobs (Linux, macOS, stable, unoptimised) and the test environment (rustc 1.99.1, unoptimised) |
| HMAC-SHA1 computed in the keyed object is correct and the object is reusable | `rtci-crypto/tests/hmac_sha1_vectors.rs` (RFC 2202 cases 1 to 7), and the SRTP, DTLS and STUN vectors of their crates |

Each part of the fix is held by the first test (mutations): without the overwrite in
`on_erased_stack`, building leaves 874 key forms (run 45886867130); with the overwrite 32 KiB
deep in an unoptimised build too, building leaves the master key and its round keys with rustc
1.99.1 (run 45970063627, where it was found; the mutation `mut/zeroize-4-scrub-32k-in-debug`
reproduces it, run 45983076469: 242 key forms after building, the same inventory digest as the
test environment's failure); with `hmac` and `sha1`
built without `zeroize`, 480 HMAC-SHA1 states are left in freed heap after the teardown
(45886871614); with the AES-CM cipher object built over stack that was not overwritten first,
round keys of the master key are in the heap while the contexts live (45886877182: the unused
bytes of `aes`'s union, carried from the stack). Cost: docs/performance.md, row `zeroize-3`.

**What is not guaranteed**

- **The AWS-LC provider's packet path: erased since must-3.** Each AWS-LC AEAD and HMAC call now
  runs in a frame of its own with the stack below overwritten afterwards (since erase-2 its
  HMAC-SHA1 is RustCrypto's on a CPU with SHA instructions outside FIPS mode, computed in place
  with nothing left and no overwrite, as the ring provider's; AWS-LC's own HMAC-SHA1 and its
  overwrite remain on CPUs without SHA instructions and in FIPS mode)
  (`crypto::set_record_stack_erasure`, on by default; `with_aws_lc_key_handling_leaves_no_key_in_dead_stack_frames`
  asserts every step; `with_aws_lc_and_the_record_overwrite_off_the_packet_path_leaves_keys` shows
  the residue returns with it off on hardware paths — since `aws-lc-rs` 1.20.0 moved `HMAC_CTX`
  into a wiped heap box and wipes one-shot `sign`/`verify` working state, only the CLMUL/PMULL
  AES-GCM `H*x` table entry remains with the overwrite off (6 forms on x86-64 Linux), so on the
  emulated portable pass (`RTCI_EXPECT_PORTABLE_CRYPTO`) the negative control prints the count
  without asserting `> 0`, matching `rtci-dtls/tests/key_residue.rs`). Before: AWS-LC computes each HMAC on a copy of the keyed
  context in a stack frame of its own, and its AES-GCM leaves a GHASH table entry in one: every
  protected or unprotected packet leaves the SRTP / SRTCP HMAC-SHA1 states (AES-CM and NULL
  profiles) or a form of the GCM key in dead stack frames, 78 key forms over the profiles in an
  optimised build and 24 in an unoptimised one (where the overwrite after each AES-CTR
  operation, below, also clears most of the HMAC states; 150 without it with rustc 1.89 and
  1.99.1, runs 46030856312, 46030861874). The engine does not overwrite the stack after every
  packet. `known_limit_with_aws_lc_the_packet_path_leaves_keys_in_dead_stack_frames` (ignored)
  is the limit as a test.
- **Unoptimised builds: what rtci-crypto's profile decides.** At opt-level 0 the AES-NI
  intrinsics of `aes` are calls whose vector arguments go through stack copies, so every block
  of the AES-CTR keystream leaves round keys and AES states in stack temporaries: before
  dtls-34, 72 and 84 to 108 round-key forms of the per-packet AES-CTR key with rustc 1.89 and
  1.99.1 on x86-64 Linux, 18 on AArch64 macOS, none with rustc 1.100 on Linux (runs 45983045311,
  46030856312, 46030861874). Since dtls-34 rtci-crypto overwrites 48 KiB of stack after each
  record operation of RustCrypto's AES in a build with `debug_assertions`
  (`scrub_record_stack`; the next section), and the ring provider's packet path leaves 0 forms
  there with every compiler measured, asserted in every build. The gap: `debug_assertions` is
  rtci-crypto's own profile setting; a custom profile that turns it off for rtci-crypto (or
  optimises rtci-crypto) while `aes` stays at opt-level 0 gets no overwrite and the residue
  above. The test's "stack used" includes the overwrites (about 142 KiB unoptimised, 37 KiB
  optimised).
- **CPU registers, and whatever stores them on a stack.** A provider's AES leaves round keys in
  vector registers when it returns. A signal delivered next puts them into the signal frame; on
  Apple systems the lazy set-up of a thread-local saves the vector registers on the caller's
  stack (seen once during this work: one AES-GCM round key of the ring provider, when a
  thread-local was first used in a thread right after a packet). The engine's packet path uses
  no thread-local and installs no signal handler; it cannot speak for the application's.
- **Windows and the portable code paths: measured since must-4.** Windows x86-64 runs both stack
  measurements (`key_residue` CI job, unoptimised and optimised): the worker is a
  `std::thread` with a 4 MiB stack reservation that first enters a frame holding a 1 MiB array
  filled with the marker (the stack probes commit every page of it), then runs the work from the
  same depth through the moat, and parks while the test thread reads the filled area below the
  floor (`rtci-srtp/tests/owned_stack_windows`; no Windows API, the same one read of a parked
  thread's dead frames as the Unix form). The providers' portable paths run in the CI job
  `key_residue_portable` under qemu-user: on ubuntu-latest `-cpu max` without AES-NI, CLMUL, SHA-NI,
  VAES and VPCLMULQDQ (AVX2 present: that image's own dynamic loader executes AVX, `_dl_start` in
  `elf/rtld.c`, so no process starts there without it; run 46317768552,
  `scripts/dev/qemu-sigill-diagnose.sh`), and on ubuntu-22.04 (an x86-64-baseline glibc) `-cpu
  Nehalem` (no AES-NI, CLMUL, SHA, AVX) and `-cpu qemu64` (no SSSE3 or SSE4 either: the generic C
  and Rust code). On those CPUs the providers' portable code keeps keys in other forms, which the needles now
  model from the libraries themselves on the same CPU: RustCrypto `aes`'s fixsliced schedule
  (built with the crate), and ring's and AWS-LC's vpaes / no-hardware schedule (AWS-LC's
  `AES_set_encrypt_key`, which chooses and builds it as both do); a key whose live form is not
  found fails the pass. With them modelled the ring provider's SRTP path left key forms in dead
  stack frames there (run 46320274694): RustCrypto's portable AES and SHA-1 code, which the
  hardware paths do not leave. Since then a RustCrypto AES record operation (AES-CTR, AES-CBC)
  on a CPU without AES hardware, and the ring provider's HMAC-SHA1 on one without SHA
  instructions, run under the record overwrite of their measured depth (`record_depth`
  `RUSTCRYPTO_AES_PORTABLE`, `RUSTCRYPTO_SHA1_PORTABLE`); the hardware paths are unchanged, both providers, the stack and heap
  measurements and the depth probe; `rtci-crypto/tests/portable_paths.rs` fails first if the
  emulated CPU still reports an instruction it should lack. Emulation is the only way for ring
  0.17.14 (`crypto/cpu_intel.c` reads CPUID and no environment variable); AWS-LC also honours
  `OPENSSL_ia32cap` (x86-64) and `OPENSSL_armcap` (Apple AArch64), and RustCrypto's `aes` and
  `sha1` take `--cfg aes_force_soft` / `--cfg sha1_backend="soft"`, but under the emulated CPU
  all three choose their portable paths from CPUID alone. Not measured: AArch64 without the
  crypto extensions (ring reads the CPU from the system there; AWS-LC's `OPENSSL_armcap` is
  read, but no API reports the capabilities it ends up with, so a masked run could not show it
  took effect).

- **Deeper than the overwrite.** `on_erased_stack` overwrites 32 KiB below its frame in an
  optimised build and 128 KiB in an unoptimised one (the depth follows `debug_assertions`: a
  build profile with opt-level 0 and `debug-assertions = false` gets 32 KiB, which rustc 1.99.1
  was measured to exceed). A provider supplied by the application that uses more stack than
  that to build a key object leaves what lies deeper.
- **DTLS.** Measured the same way since zeroize-5: the next section.

**The record overwrite (must-3).** `crypto::set_record_stack_erasure(bool)`, on by default, makes
each call of the paths above (AWS-LC's AEAD and HMAC, ring's ChaCha20-Poly1305, AES-CCM) run under
a frame of its own followed by an overwrite of the stack below, as deep as that path was measured
to dirty (`record_depth` in rtci-crypto/src/secret.rs, optimised: 4 KiB for AWS-LC's AEAD and its DTLS 1.3
record-number mask (added after the AArch64 macOS AWS-LC DTLS measurement still found a record key
with the AEAD and HMAC covered, run 46287924076), ring's
ChaCha20-Poly1305 and AES-CCM, 8 KiB for AWS-LC's HMAC; 128 KiB unoptimised; measured optimised
by the probe, runs 46285590132 / 46285596360, x86-64 Linux / AArch64 macOS: AWS-LC AES-GCM at most
2,752 / 1,160 bytes, ChaCha20-Poly1305 1,192 / 792, HMAC-SHA1 5,256 / 5,304; the high-water probe `each_record_path_dirties_no_more_stack_than_its_overwrite`
fails when a path dirties more than its depth less 512 bytes, and prints each depth). The first
form overwrote 32 KiB per record, which cost about 340 to 370 ns per record (bench run
46281647380: AWS-LC AES-128-GCM DTLS records x2.1, SRTP AES-GCM packets x1.6 to x1.9, ChaCha20-
Poly1305 x1.5, AES-CCM x1.2): over the benchmark gate everywhere. At 4 KiB the AEAD paths cost 50 to 60 ns per record and are
within the gate (bench run 46285582566: AWS-LC AES-128-GCM DTLS records x1.10 to x1.12, SRTP
AES-GCM x1.09; every row `same`); the 8 KiB HMAC overwrite is expected near 100 to 120 ns per
message, measured by `rtci-srtp:bench` `Encrypt/RTP/AES-CM-HMAC-SHA1-80/aws-lc-rs` and
`Decrypt/...` (added for it) and `rtci-dtls:record_protection` AES-256-CBC. Why
an overwrite and not a zeroizing buffer, per path: in each the copy is made inside code the crate
does not control (AWS-LC's C frames for HMAC contexts and the GHASH table; ring's ChaCha20 key
copy; RustCrypto's `aes` round keys under `ccm`), so there is no buffer of the crate's to hold
it. ring's AES-GCM, RustCrypto's AES-CTR and AES-CBC, and RustCrypto's HMAC-SHA1 were measured
to leave nothing on their hardware paths and are untouched there; on their portable paths
(without AES or SHA instructions) each runs under the overwrite of its measured depth. Since
erase-2 the AWS-LC provider's HMAC-SHA1 is RustCrypto's wherever RustCrypto's `sha1` has SHA
instructions and AWS-LC is not in FIPS mode (`providers::aws_lc_rs::rustcrypto_hmac_sha1`), so
the 8 KiB HMAC overwrite runs per packet only on CPUs without SHA instructions (where AWS-LC's
SSSE3 / AVX2 SHA-1 stays) and in FIPS mode; the SHA-2 HMACs keep it (DTLS key derivation, cookies,
SFrame's HMAC suites). The mutation `mut/erase-2-aws-lc-hmac-sha1-no-overwrite` (AWS-LC's
HMAC-SHA1 again, without the overwrite) is caught by the AWS-LC SRTP and DTLS residue tests. The
AWS-LC DTLS 1.3 record-number mask: since erase-2 an AES mask runs under the overwrite only off
AWS-LC's AES hardware path (`providers::aws_lc_rs::aws_lc_aes_hardware`: on AES-NI / the ARMv8
AES extension `AES_encrypt` calls `aes_hw_encrypt` with the round keys behind a pointer and no
C frame holds a copy, `crypto/fipsmodule/aes/aes.c:17`), a ChaCha20 mask always
(`CRYPTO_chacha_20` copies the key into a stack array, `crypto/chacha/chacha.c:127, 196`). The
AWS-LC AEAD's overwrite stays: its AES-GCM seal and open copy the whole GHASH key table into a
`GCM128_CONTEXT` on the stack and return without cleansing it (`crypto/fipsmodule/cipher/e_aes.c:1108-1110,
1179-1181`), and aws-lc-rs reaches AES-GCM only through that EVP_AEAD; the one AWS-LC entry
point that keeps that context in a heap object (the EVP_CIPHER `EVP_aes_*_gcm`) is not part of
aws-lc-rs's API, and calling it through `aws-lc-sys` directly would link a second, non-FIPS
AWS-LC into a FIPS build. Mutation `mut/erase-2-aws-lc-aes-mask-never-overwritten` (fails on
the qemu64 portable leg, where AWS-LC's no-hardware AES expands its schedule on the stack). The cost is measured by `scripts/bench-compare.sh` on
`rtci-srtp:bench` and `rtci-dtls:record_protection` (with `BENCH_FEATURES=crypto-aws-lc-rs` for the
AWS-LC benchmarks); if a path costs more than the benchmark gate allows, its overwrite becomes
an opt-in and that is recorded here and in docs/performance.md.

Before must-3: for an application nothing was asked of it for SRTP with the default provider. With the AWS-LC
provider, the thread that protects and unprotects packets keeps HMAC-SHA1 states or a GCM key
form in its dead stack frames until later calls on that thread overwrite them; call
`crypto::scrub_stack()` from that thread when a session ends if that matters.

The AWS-LC provider (`crypto-aws-lc-rs`) cleanses its `EVP_AEAD_CTX` and `HMAC_CTX` itself: no
freed block and no other part of the process holds a key after the drop, for every SRTP profile
and the DTLS suites tested (where its HMAC-SHA1 is RustCrypto's, the object erases its two states on
drop, as with the ring provider). What its packet path leaves in stack frames is in the next section.

## DTLS keys on the stack: what is guaranteed, and how it is known

RFC 5246 section 8.1 (the premaster secret deleted once the master secret exists), RFC 8446
section 7.1 (a secret erased once what derives from it is computed), RFC 7714 section 13.1 for
the SRTP keying material a DTLS-SRTP association exports (RFC 5764 section 4.2).

**Why it matters.** A key left in a dead stack frame does not stay there: the next value built
over that frame and moved into the heap carries it in bytes no field owns (padding, the
payload of a `None`, the unused arm of a union), and that heap block is later freed with the
key in it, which no `Zeroize` can prevent. The heap quarantine test (`tests/dtls_secret_erasure.rs`)
saw it twice on Windows before this work: the exporter output carried by an `Option<Instant>`,
and an AES-CCM write key in a freed 692-byte block (the worked example below). Fixing a carrier
moves the leak to the next one; the source is the dead frames.

**The measurement** (`rtci-dtls/tests/key_residue.rs`, unix; the `owned_stack` module of the
SRTP measurement). Each step of an association runs on a worker thread whose stack the test
maps itself: the configurations and endpoints, every one-way delivery of the handshake, the
DTLS-SRTP export (client and server), four application records each way, two DTLS 1.3 key
updates, the close_notify exchange, the teardown; for ticket resumption the first association's
teardown and the resumed association's steps too. Scenarios, with each provider: DTLS 1.2 with
AES-128-GCM, AES-128-CCM, ChaCha20-Poly1305, AES-256-CBC-SHA and PSK AES-128-GCM, DTLS 1.2 ticket
resumption, DTLS 1.3 with AES-128-GCM, AES-128-CCM and ChaCha20-Poly1305, DTLS 1.3 ticket
resumption. The secrets come from a provider wrapper that records, inverted, every key that
crosses the provider boundary and the first inputs of each HMAC; the test recomputes the PRF
outputs (master secret, `A(i)`, key block, exporter output) and every `HKDF-Expand-Label`
output with the provider's HMAC, and turns each secret into its forms (AES round keys of both
schedules, the GHASH key forms, HMAC padded keys and SHA-1 / SHA-256 states, raw bytes), on a
scratch worker whose stack is overwritten and unmapped, after every step's worker has been
parked. The needles are checked against what the association used (each record key in a
recomputed key block or equal to an HKDF "key" output; the recomputed exporter output equal to
what was exported), and a control step leaves the exported material on its stack and must be
found. Each form is classed:

- *secrets of key derivation*: (EC)DHE shared secret, premaster and master secret, PRF
  intermediates, HKDF secrets, Finished and binder keys, cookie secrets, the exported keying
  material;
- *record keys*: the AEAD, CBC and record-number keys with their schedules, the CBC suite's
  HMAC-SHA1 MAC key;
- *not keys*: IVs and key-block bytes outside every key. A DTLS 1.3 record's nonce is the IV
  XORed with the sequence number, and `RecordKeys::nonce` copies the whole IV into its frame
  before the XOR, so the nonce of a record with sequence number 0 is the IV itself. An AEAD does
  not need its nonce to be secret, and the IV is an independent HKDF output: knowing it gives
  neither the key nor the traffic secret. Counted and printed, not asserted.

**What was left before** (0.2.0 with the SRTP work of zeroize-3 and zeroize-4, whose DTLS
code is 0.2.0's; runs 46006489538, 46007195162, 46007201947; forms over all scenarios,
unoptimised / optimised):

| | ring | AWS-LC |
|---|---|---|
| x86-64 Linux, rustc 1.100 | 138 / 107 | 162 / 168 |
| x86-64 Linux, rustc 1.99.1 | 294 / 159 | 308 / 166 |
| x86-64 Linux, rustc 1.89 | 269 / 114 | 300 / 172 |
| AArch64 macOS, rustc 1.100 | 160 / 110 | 188 / 186 |

Almost all of it HMAC state of secrets of key derivation: the master secret's HMAC states after
every DTLS 1.2 delivery that runs the PRF (key block, Finished verify_data) and after the export
(ring copies the keyed HMAC context onto the stack for every MAC; AWS-LC both states, many
times); the exported keying material itself; the cookie secrets' states (HelloVerifyRequest,
HelloRetryRequest); in DTLS 1.3 the HMAC states and outputs of the key schedule's secrets
(traffic, exporter, resumption secrets, Finished and binder keys). No AES round key was found
in the set-up of any suite, no ticket key, no (EC)DHE shared secret. The deepest form lay 61.5
KB below the measurement's floor (unoptimised; DTLS 1.3, the first delivery to the server, an
HMAC-SHA-256 key's state), 30.4 KB optimised. Teardown left nothing.

**What is done about it.** Six places that derive keys run under `crypto::on_erased_stack`:
`prf_p_hash` (master secret, extended master secret, key block, verify_data, exporter), the
DTLS 1.2 cookie MAC, the DTLS 1.3 key schedule's `expand_label` (every secret but the extracted
ones) and its Finished HMAC (Finished and binder), the DTLS 1.3 exporter, and the DTLS 1.3
HelloRetryRequest cookie MAC. The record path is unchanged. Eight more wraps were tried and
removed: with each taken away alone, every inventory stayed the same byte for byte (run
46010716061): the five DTLS 1.2 suite set-ups (their PRF is `prf_p_hash`, and each cipher's
constructor already overwrites the stack after every provider call), `RecordKeys::new` (it
already overwrites before and after building its key objects) and the two HKDF-Extract steps
(each caller derives a secret through `expand_label` right after, whose overwrite reaches the
same frames). The overwrite depth is the SRTP one (32 KiB optimised, 128 KiB unoptimised); no
DTLS form of any class lay deeper than 38.2 KB below the floor afterwards.

**Cost.** The six wraps run once per derivation, never per record; the record path is
code-identical to zeroize-4. Measured twice against zeroize-4 (`30ea0f57`) on the same runner per
job with `scripts/bench-compare.sh rtci-dtls:record_protection` (ring): the first run (46014777435,
3 rounds) had every benchmark within the gate and one, `DTLS/Decrypt/AES-128-GCM/ring`, at
x1.127; the repeat (46018059811, 5 rounds, three heads with the same record-path code) gave that
benchmark x0.97 for this head, x1.01 for a head whose engine is zeroize-4's and x1.01 for the
14-wrap head: not a property of the change. `DTLS/Handshake/DTLS-1.2/ring` x1.004 and x1.011.
No ledger row and no allowlist entry.

**After** (head `98e3cbd7`; runs 46015289354, 46015302538, 46015308455): no secret of key
derivation in any form, after any step, in any scenario, with either provider, in either build,
with rustc 1.89, 1.99.1 and 1.100 on x86-64 Linux and 1.100 on AArch64 macOS; nothing at all
after the configurations, the connect, the export and the teardown. What is left is the record
path and IVs (forms, unoptimised / optimised):

| | ring | AWS-LC |
|---|---|---|
| x86-64 Linux, rustc 1.100 | 50 / 27 | 58 / 50 |
| x86-64 Linux, rustc 1.99.1 | 195 / 27 | 203 / 50 |
| x86-64 Linux, rustc 1.89 | 182 / 36 | 193 / 64 |
| AArch64 macOS, rustc 1.100 | 76 / 33 | 83 / 77 |

**What is guaranteed, by which test**

| Claim | Where it is asserted |
|---|---|
| either provider, every build: no secret of key derivation in a dead stack frame after any step; no key of any class after the steps that protect no record | `with_ring_dtls_key_handling_leaves_no_key_in_dead_stack_frames`, `with_aws_lc_dtls_key_handling_leaves_no_key_in_dead_stack_frames`: CI job `key_residue` (x86-64 Linux with `rust-version` and stable, AArch64 macOS with stable, unoptimised and optimised); the ordinary test jobs and the test environment unoptimised |
| ring, every build: no record key of an AES suite (AES-GCM, AES-CBC cipher and MAC keys, AES-CCM) after any step | the ring test; AES-CCM in an optimised build from rustc 1.99.1 on (below) |
| AWS-LC, every build: no AES-CBC cipher key and no AES-CCM key (the record path rtci-crypto composes from RustCrypto's AES) | the AWS-LC test; AES-CCM in an optimised build from rustc 1.99.1 on |

Each wrap is held by these tests: with any one of the six taken away alone, both tests fail in
both builds (run 46014737611, `mut/zeroize-5-gated-wraps-2`). The record-work overwrite of an
unoptimised build (below) is held by them too: with it switched off (`RTCI_MUT=M1`, a gate read
once per process, the frames otherwise the same) both tests fail unoptimised with rustc 1.89,
1.99.1 and AArch64 macOS 1.100: 452, 446 and 119 AES-CCM / AES-CBC forms come back (runs
46030856312, 46030861874; with rustc 1.100 on x86-64 Linux there were none to begin with).

**What is not guaranteed**

- **ring's ChaCha20-Poly1305 record path: erased since must-3** (each ChaCha20-Poly1305 record of
  the ring provider runs under the overwrite of `crypto::set_record_stack_erasure`; the ring
  DTLS test asserts every record key). Before: it copies the key to the stack for every record:
  DTLS 1.2 key-block bytes of the write keys after the deliveries that seal or open records, the
  records and the close (8 to 10 forms optimised, at most 17.8 KB deep; up to 25.8 KB
  unoptimised).
  Removing the suite set-up's wrap did not change them: they come from the records.
- **AWS-LC's record path: erased since must-3** (as its SRTP packet path above; the AWS-LC DTLS
  test asserts every record key). Before: a GHASH table entry of the AES-GCM key for every record (33 to 36
  forms optimised, DTLS 1.2 and 1.3), and the HMAC-SHA1 states of the AES-CBC suite's MAC key
  (10 forms, 22.7 KB deep optimised, 38.2 KB unoptimised), from AWS-LC's own frames.
  `known_limit_with_aws_lc_the_dtls_record_path_leaves_keys_in_dead_stack_frames` (ignored) is
  the limit as a test.
- **AES-CCM with rustc older than 1.99.1, optimised: erased since must-3** (each AES-CCM record
  runs under the overwrite of `crypto::set_record_stack_erasure` in an optimised build too, and
  `RTCI_KEY_RESIDUE_CCM_KNOWN_LIMIT` is gone: asserted with every compiler). Before: AES-CCM is RustCrypto's AES in
  rtci-crypto with either provider. With rustc 1.89 its record path left one to three round keys
  of a DTLS 1.3 AES-CCM record key in the delivery that opens the server's flight, 16.4 to 16.7
  KB below the floor (one, round key 4, with the 14-wrap build, run 46012389383; two with
  zeroize-5's final one, 46015302538; three with dtls-34, 46030485783: the number follows the
  layout; repeats within a run identical). None with 1.99.1 or 1.100. Not fixed in an
  optimised build: it would need an overwrite after every record there.
  `RTCI_KEY_RESIDUE_CCM_KNOWN_LIMIT=1` turns that assertion into a printed count;
  `scripts/key-residue-report.sh` and the `key_residue` CI job set it for any compiler older
  than 1.99.1 (the versions between 1.89 and 1.99.1 are unmeasured and treated as the limit).
- **Unoptimised builds: what rtci-crypto's profile decides.** At opt-level 0 the AES-NI
  intrinsics of `aes` are calls whose vector arguments go through stack copies: every block of
  the AES-CCM and AES-CBC record path left round keys and AES states in stack temporaries (97
  to 100 AES-CCM and 44 to 47 AES-CBC forms with rustc 1.89 and 1.99.1, 26 and 7 on AArch64
  macOS, none with 1.100 on Linux). Since dtls-34 rtci-crypto runs each record operation of
  RustCrypto's AES (AES-CCM, AES-CBC, AES-CTR) in a frame of its own and overwrites 48 KiB of
  stack below it afterwards, with `debug_assertions` only (`scrub_record_stack`); an optimised
  build compiles none of it. Depth: the deepest AES-CCM / AES-CBC form measured lay 31,288 bytes
  below the measurement's floor (rustc 1.89, the AES-CCM records step, run 46015302538), and the
  record call lies below that floor, so it lay less than that below the call; 48 KiB is that
  times 1.5. The forms 36.8 to 38.2 KB deep are AWS-LC's HMAC-SHA1 states of the AES-CBC MAC key,
  not RustCrypto's AES. The gap: `debug_assertions` is rtci-crypto's own profile setting; a
  custom profile that turns it off for rtci-crypto (or optimises rtci-crypto) while `aes` and
  `ccm` stay at opt-level 0 gets no overwrite and the residue above.
- **IVs** (above): 7 to 26 forms per provider and build.
- **Run-to-run variation.** Within a run the repeats agree digest for digest, except one form
  more or less in a few legs (AWS-LC optimised on Linux, 50 / 51; ring unoptimised on Linux,
  50 / 51; ring optimised on macOS, 33 / 35): all of them record-path or IV forms.
- **CPU registers, signal frames, Windows, other architectures**: as for SRTP above. On Windows
  the evidence is the heap side, the quarantine tests of `tests/dtls_secret_erasure.rs` and
  `tests/dtls_srtp_keying_material_erasure.rs`, and it is a detector, not a proof (the worked
  example below): whether a key in a dead frame reaches a freed block depends on where later
  values happen to lie.
- **What the measurement cannot see**: forms the test does not compute (AWS-LC's internal
  representations other than the ones above, SHA-384 / SHA-512 HMAC states: no measured suite
  uses them), and a provider wrapper is in the measured stack (it adds a frame to each provider
  call and handles keys only by reference and only inverted).

### A worked example: an AES-CCM key reaching the heap on Windows

The heap quarantine test failed on Windows only, with the DTLS 1.2 AES-128-CCM suite only, in
2 or 3 rounds of 3 (runs 46018046209, 46025525728; dtls-32 on its own showed the same,
45927483372): "block 1 of the PRF key expansion = an AEAD key (16 bytes)", the raw client write
key, "in a freed block of 692 bytes". What it took to find out what that was:

- **The block** (an allocation-site trace of every 692-byte block, run 46024198829): a hashbrown
  table of `(HandshakeType, HandshakeMessage)`, 4 buckets of 168 bytes and 20 control bytes,
  allocated by `HashMap::insert` in `HandshakeCache::full_pull_map`, called by `flight4::parse`.
  The one live bucket holds a `ClientKeyExchange` (its 65-byte public key at entry offsets 24 to
  63); the key lies at entry offset 72, past every field that variant writes. `full_pull_map`
  builds each message on the stack (`Handshake::unmarshal`) and moves it into the map whole:
  the bytes the smaller variant never writes are whatever the stack held there.
- **Around the key** (the same dump): round key 0 (the key), 16 other bytes, round key 1, 16
  other bytes, part of round key 2: round keys paired with AES states, the shape of per-block
  work, not of the key schedule's set-up. Wrapping the AES-CCM suite's set-up in
  `on_erased_stack` did not remove it (2 of 3 rounds still failed).
- **Where the bytes came from** (run 46026969169, three rounds each, an unoptimised control
  failing in 2 of 3 in the same job): absent in an optimised build, absent with the `aes` and
  `ccm` crates alone optimised, absent with the portable AES (`--cfg aes_force_soft`), and absent
  with the stack overwritten after each AES-CCM call (46026978042). So it is the unoptimised
  AES-NI code of `aes`, which passes its vector arguments through stack copies, during the
  CCM decryption of the client's Finished (with the client write key), which the server does
  between two parses of the client's flight: the second parse builds its messages over those
  frames. Not CPU registers: those would survive an optimised build.
- **Why Windows, why it came and went.** The carrier is wherever a later value's unwritten bytes
  fall, which moves with every layout change: zeroize-5 with dtls-31 alone was clean
  (46024205258), dtls-32's changes (a new `DTLSConn` field, the handshaker's code) made it appear, and with the record-work
  overwrite switched off but its wrapper in place the Windows test passes six rounds of six too
  (46030868260, where the gate reads its variable once and writes no frames of its own): the
  wrapper's own frame moved the carrier off the key. That is why the Windows heap test is no
  proof that the overwrite works, and is not cited as one: it cannot tell the overwrite from a
  layout change. The proof is the stack measurement, which reads the frames themselves: with
  the overwrite off the AES-CCM / AES-CBC forms are back in the dead frames (452 with rustc
  1.89), with it on there are none (46030856312, 46030861874).

## What the tests look at

`rtci-dtls/tests/key_residue.rs` is the DTLS stack measurement described above.
`tests/dtls_secret_erasure.rs` runs associations over a provider wrapper that records every
secret crossing the provider boundary (kept inverted) and derives what the association
computes from them; a test allocator keeps every block freed during the association (and
tracks those still allocated after it) and searches them all. On Linux the whole process is
searched after a worker thread has dropped the association. The two thread stacks are taken
from `pthread_getattr_np` and handled by exact address range: the searching thread's is left
out, hits in the worker's are named as its stack, and nothing else of the mapping that holds
either is. (Until 0.6.2 the search left out, or excused, the whole `/proc/self/maps` line
holding a stack. qemu-user's emulated maps joins neighbouring mappings with the same
permissions, so that line held more: master run 46921082127 missed the live exported keying
material in the no-AES-NI cell. Measured on GitHub-hosted Ubuntu 26.04 under that cell's
emulated CPU, 300 runs at each commit, run 47119106974: the old search passed 300 of 300, the
exact-range search 300 of 300 with no page unreadable, and every one of its runs reported a
stack's maps line holding more than the stack; in the run whose lines the log kept, the line
holding the searching thread's 2 MiB stack spanned 5 MiB with the worker's stack inside it, so
the old search searched neither. The change removes those exclusions and found no
residue in what they hid; `scripts/dev/maps-merge-reps.sh` repeats it.) A chunk that cannot
be read is read again page by page, and pages that still cannot are reported rather than
skipped silently. `rtci-srtp/tests/key_*` do the
same for SRTP contexts with keys they compute themselves; `rtci-srtp/tests/key_residue.rs` is
the stack measurement described above, with the whole-process search on Linux. It computes the
keys it looks for on a worker whose stack is overwritten and unmapped before anything is
searched, so no stack of a test thread ever holds one, and leaves nothing out of the search.
(The process search it replaced left out the whole mapping that held the searching thread's
stack, which with glibc 2.42 and later is also the mapping of the worker's stack; and the
stack of a thread that has ended is mostly given back to the kernel by glibc. It therefore saw
part of the residue in one environment and none in another:
`investigate_how_the_c_library_treats_thread_stacks` prints the facts.)

The association a new one replaces while the new one's handshake runs (RFC 8842 section 5.5,
`PreviousAssociation` in `src/peer_connection/transport/dtls/mod.rs`) is the same
`rtci_dtls::endpoint::Endpoint`, kept in a box beside the current one: closing it drops it
through the same `Drop` these tests measure, so they cover it. What this adds is a bound on
how long its keys live: until the new handshake completes, the transport fails or closes, the
peer closes it, or at the latest `PREVIOUS_ASSOCIATION_MAX` (30 seconds) after it was replaced;
at most one is kept (`previous_association_test.rs`). Telling its records from the new
association's on a shared 5-tuple tries a protected record with it first: a failed attempt
leaves no key behind (it is the record layer's ordinary authentication failure).

## Serialized state

`State::marshal_binary` returns the session's master secret in the clear inside its bytes, and
`unmarshal_binary` reads it from bytes the caller holds: protecting and erasing those bytes is
the application's responsibility. The format is unchanged.

## Inside the providers (must-4)

Owner ruling, 2026-11-29 (`docs/conformance/audit/RULES.md`, "Key erasure inside a dependency"):
memory inside a provider is covered when the provider overwrites it before releasing it, at the
version the workspace resolves. Versions cited (checked by `scripts/check-provider-versions.py`):
`rtci-ring` 0.17.14 (rtci's fork of ring 0.17.14, library name `ring`), `aws-lc-sys` 0.48.0, `aws-lc-rs` 1.20.0, `aes` 0.8.4, `ctr` 0.9.2, `ccm` 0.5.0 (every architecture but AArch64), `aes` 0.9.4, `ctr` 0.10.1, `ccm` 0.6.1 (AArch64; since erase-2, rtci-crypto's Cargo.toml says why),
`sha1` 0.11.0, `ml-kem` 0.3.8 (with `module-lattice` 0.2.7; the ring provider's ML-KEM-768 and ML-KEM-1024), `openssl-sys` 0.9.118, `openssl-src` 300.6.1+3.6.3. Classes:
observed (a test sees the memory when it is released), from source. AWS-LC's C heap is observed
since run 46320241307 (`rtci-crypto/tests/aws_lc_heap_erasure.rs`: 1,609 blocks released, unoptimised,
and 1,911, optimised, none holding a non-zero byte; its control passed).

| Object | Provider | Where it lives | Erased before release | Citation | Class |
|---|---|---|---|---|---|
| Every AWS-LC allocation (`EVP_AEAD_CTX` of AES-GCM / ChaCha20-Poly1305 record keys, `EVP_PKEY` / `EC_KEY` of ECDH private scalars and signing keys, ML-KEM state, all else) | AWS-LC | AWS-LC's C heap (`OPENSSL_malloc`; aws-lc-rs `aead/aead_ctx.rs:246` allocates the AEAD context so) | yes | `aws-lc/crypto/mem.c:195` `OPENSSL_cleanse(ptr, size + OPENSSL_MALLOC_PREFIX);` in `OPENSSL_free`, before `free` / `sdallocx`; `ec_key.c:110` `ec_wrapped_scalar_free(r->priv_key)` | observed: `rtci-crypto/tests/aws_lc_heap_erasure.rs` (every block AWS-LC releases is zero; Linux; run 46320241307) |
| HMAC contexts (PRF, HKDF, cookie MACs; SRTP HMAC-SHA1 only on a CPU without SHA instructions or in FIPS mode) | aws-lc-rs | `LcHmacCtx(Box<MaybeUninit<HMAC_CTX>>)` in aws-lc-rs's `hmac::Key` (`src/hmac.rs:218`), in our boxed `AwsLcRsHmac` | yes | `src/hmac.rs:249` `HMAC_CTX_cleanup` in `Drop` (and `CleanseOnDrop` at `:258`); `aws-lc/crypto/fipsmodule/hmac/hmac.c:285` `OPENSSL_cleanse(ctx, sizeof(HMAC_CTX));` | observed: `key_schedule_erasure.rs::aws_lc_leaves_no_key_in_freed_rust_memory`, `dtls_secret_erasure.rs` |
| DTLS 1.3 record-number keys (AES, ChaCha20) | aws-lc-rs | `SymmetricCipherKey` / `ChaCha20Key` inline in `HeaderProtectionKey` | yes | `src/cipher/key.rs:55-71` `Drop`: `key_bytes.zeroize()`; `src/cipher/chacha.rs:24` `self.0.zeroize()` | observed: `dtls_secret_erasure.rs` (DTLS 1.3) |
| FIPS-mode AES block / CTR / CBC keys (`crypto-aws-lc-fips`) | aws-lc-rs | `AesKey(Box<AesKeySchedules>)` inside `EncryptingKey` / `DecryptingKey` (`aws_lc_rs::cipher`), expanded in place on the heap | yes | `aws-lc-rs` 1.20.0 `src/cipher/key.rs:81, 118-128` `impl Drop for AesKey`: `OPENSSL_cleanse` over the whole `AesKeySchedules` box before drop; SRTP key-derivation `aws_lc_block_encrypt` scrubs its stack frame unconditionally (`record_depth::AWS_LC_CIPHER`), and non-hardware/debug CTR/CBC calls run under `erased_record_call` | from source (`aws-lc-rs` 1.20.0) |
| FIPS 204 ML-DSA-87 signing key pairs (`SignatureScheme::MlDsa87`) | aws-lc-rs | `PqdsaKeyPair` (`LcPtr<EVP_PKEY>` on AWS-LC C heap) plus PKCS#8 `SecretVec` in `AwsLcRsSigningKey` | yes | `EVP_PKEY_free` -> `OPENSSL_free` (`OPENSSL_cleanse` before free); `SecretVec` is `ZeroizeOnDrop`; `generate` and `sign` scrub the calling thread's stack via `scrub_stack()` | from source (`aws-lc-rs` 1.20.0) |
| PKCS#8 of the keys the provider generates | aws-lc-rs | its `Document` / `Buffer`, Rust heap | yes | `src/pkcs8.rs:30` `impl Drop for Document { ... self.bytes.zeroize() }`; `src/buffer.rs:27` `b.zeroize()` (re-read 2026-12-12 from `aws-lc-rs` 1.19.0 / `aws-lc-sys` 0.47.0 to 1.20.0 / 0.48.0: all release points unchanged) | from source |
| AEAD keys (`LessSafeKey`), record-number keys (`HeaderProtectionKey`), HMAC keys (`hmac::Key`), ECDH private keys (`EphemeralPrivateKey`), Ed25519 and ECDSA key pairs | ring | inline in ring's types; ring implements no erasing `Drop` (its only `impl Drop` is in `src/testutil.rs`) | yes, by the engine | `rtci-crypto/src/providers/ring.rs` `ErasedOnDrop`: the value dropped in place, then its whole slot overwritten with volatile writes before the box is freed | observed: `ring_key_object_erasure.rs::ring_key_objects_are_erased_when_dropped`, `ring_ecdhe_private_key_and_shared_secret_are_erased`, `ring_signing_key_objects_are_erased_when_dropped` |
| C allocations | ring | none: ring's C and assembly allocate nothing (no `malloc` in `crypto/`) | n/a | `crypto/` | from source |
| ML-KEM-768 decapsulation key of X25519MLKEM768 and ML-KEM-1024 decapsulation key of SecP384r1MLKEM1024 (`dk_PKE`, the seed halves `d` and `z`) | RustCrypto `ml-kem` 0.3.8 (the ring provider) | Rust heap: `MaybeBox<DecryptionKey>`, `Option<MaybeBox<B32>>`, `MaybeBox<B32>` inside `DecapsulationKey` (`module-lattice-0.2.7/src/maybe_box.rs`: a `Box` with the `alloc` feature) | yes (`zeroize` feature, workspace `Cargo.toml`) | `ml-kem-0.3.8/src/decapsulation_key.rs:159-169` `impl<P> Drop for DecapsulationKey<P> { fn drop(&mut self) { self.dk_pke.zeroize(); if let Some(d) = self.d.as_mut() { d.zeroize(); } self.z.zeroize(); } }`; `ml-kem-0.3.8/src/pke.rs:65` `impl<P> Zeroize for DecryptionKey<P> { fn zeroize(&mut self) { self.s_hat.zeroize(); } }` over `module-lattice-0.2.7/src/algebra.rs:525` `impl<F: Field, K: ArraySize> Zeroize for NttVector<F, K>` (`s_hat`, the NTT form of the secret vector `s`, all of `dk_PKE`; `algebra.rs:261` is the same for `Vector`). The shared secret `K` and the encapsulation randomness `m` the provider receives are copied into `Zeroizing` buffers and the library's values overwritten at once (`rtci-crypto/src/providers/ring.rs` `RingHybridKeyExchange`); what `ml-kem` leaves in its own stack frames (`decapsulate`: `Kp`, `Kbar`; `from_seed`: the seed copies; since 0.3.5 also the Montgomery-form copy of `s_hat` that key generation multiplies by (`prepare`, `algebra/montgomery.rs` `PreparedNtt`), the `i32` accumulators of `multiply_accumulate` in decryption, and `sample_poly_cbd`'s `[i16; 256]`) is scrubbed by the caller as for every key the provider builds. Re-read 2026-12-08 from 0.3.4 / 0.2.4 to 0.3.7 / 0.2.6 (diff of the published crates and their changelogs: 16-bit Montgomery NTT kernels from `module-lattice` 0.2.5, constant-time `Compress_d` on Cortex-M3 and multiplies on RV32I, the public matrix `A_hat` cached in `EncryptionKey`), and re-read 2026-12-12 from 0.3.7 / 0.2.6 to 0.3.8 / 0.2.7 (AVX2/NEON SIMD NTT kernels in `ml-kem/src/algebra/montgomery/{avx2,neon}.rs`, fused stack `compress_encode`/`decode_decompress`, and `module-lattice` `encoding.rs`/`fixed_width.rs` bit-packing refactor): `decapsulation_key.rs`, `maybe_box.rs`, and `algebra.rs` are byte-identical, the `DecryptionKey` and `NttVector` / `Vector` erasure is unchanged, the `zeroize` feature wiring is unchanged, and the new code allocates nothing outside tests (its temporaries are fixed-size arrays on the stack; the one new heap value, `A_hat`, is public, derived from `rho`) | observed: `ring_key_object_erasure.rs::ring_hybrid_decapsulation_key_and_shared_secret_are_erased` (`d`, `z`, the X25519 scalar and the hybrid secret found live, none in freed memory) |
| RSA key pair (`RsaKeyPair`: primes, CRT exponents, `qInv`, private-operation intermediates) | `rtci-ring` 0.17.14 | ring's Rust heap: `BoxedLimbs` (`src/arithmetic/bigint/boxed_limbs.rs`), `PrivateExponent` (`private_exponent.rs`) | yes, by the fork (ring 0.17.14 itself: no `Drop`) | rtci-ring `boxed_limbs.rs` `impl<M> Drop for BoxedLimbs<M>` and `private_exponent.rs` `impl Drop for PrivateExponent`: volatile zeroing and a compiler fence before the allocation is freed (https://github.com/Brainwires/rtci-ring, tag `v0.17.14-rtci.1`; the fork's `tests/rsa_erasure_tests.rs` fails on ring 0.17.14 and passes on the fork, Linux, macOS, Windows) | observed: `ring_key_object_erasure.rs::ring_rsa_signing_key_limbs_are_erased_when_dropped` (Linux 46320241307, macOS 46320245317, Windows 46320251231; fails with upstream ring: `mut/must-4-test-only-ring-rsa-limbs`, run 46320255121) |
| AES key schedules (AES-CM, AES-CBC, AES-CCM, SRTP key derivation) | RustCrypto `aes` | inline in our cipher objects | yes (`zeroize` feature, workspace `Cargo.toml`; rtci-crypto's Cargo.toml for AArch64) | `aes-0.8.4/src/ni.rs:195`, `soft.rs:119` `zeroize::Zeroize::zeroize(...)`; `aes-0.9.4/src/lib.rs:419` `impl Drop for $name { ... zeroize::zeroize_flat_type(self); }` (the whole value, both arms of its union) | observed: `key_schedule_erasure.rs`, `key_erasure.rs` |
| CTR keystream state | RustCrypto `ctr` | inline | yes (`zeroize`) | `ctr-0.9.2/src/ctr_core.rs:148` `impl ZeroizeOnDrop for CtrCore`; `ctr-0.10.1/src/flavors/ctr128.rs:26` `impl Drop for CtrNonce128 { ... self.ctr.zeroize(); self.nonce.zeroize(); }` | observed: as above |
| CCM | RustCrypto `ccm` | holds the block cipher only | yes, through `aes` | `ccm-0.5.0/src/lib.rs:98`, `ccm-0.6.1/src/lib.rs:145` `pub struct Ccm<C, M, N>` (the cipher `C`) | observed: `dtls_secret_erasure.rs` (AES-CCM) |
| HMAC-SHA1 states (ring provider; AWS-LC provider on SHA hardware outside FIPS mode) | the crate's HMAC over RustCrypto `sha1`'s compression function | inline in our boxed `RustCryptoHmacSha1` | yes (`ZeroizeOnDrop`; a MAC's locals overwritten before `sign` returns) | `rtci-crypto/src/common.rs` `RustCryptoHmacSha1` (`#[derive(Zeroize, ZeroizeOnDrop)]`, `erase_words`, `erase_bytes`); `sha1-0.11.0/src/block_api.rs:95` `impl Drop for Sha1Core { ... self.h.zeroize(); ... }` (long keys hashed with `Sha1`) | observed: `key_schedule_erasure.rs::with_ring_no_key_is_left_in_freed_rust_memory` |
| AES-CTR context (rtci-srtp's `openssl` feature, vendored) | OpenSSL 3.6.3 | OpenSSL's C heap | yes | `crypto/evp/evp_enc.c:84` `EVP_CIPHER_CTX_reset(ctx); OPENSSL_free(ctx);`; `providers/implementations/ciphers/cipher_aes.c:27` `aes_freectx`: `OPENSSL_clear_free(ctx, sizeof(*ctx));` | from source; a system OpenSSL (the feature without `vendored-openssl`) has no version the workspace can cite and is not claimed |

Upstream ring 0.17.14 is still in the graph, used by other crates, not by the provider: `rustls`
(TURN over TLS and `stuns:` reflexive discovery: the TLS record keys of those sessions are in
ring's `LessSafeKey` inside rustls, not erased on drop; `rtci-dtls` uses rustls only for its
certificate-verifier traits, public keys), `rustls-webpki` (certificate verification: public keys),
and `rcgen` (certificate building; it holds a ring key pair only in an `rcgen::KeyPair` the
application passes to `RTCCertificate::from_key_pair`). Key material outside RFC 7714 found on
the way (reported, not part of RFC7714-13.1-3): those rustls session keys; an application's `rcgen::KeyPair` passed to `RTCCertificate::from_key_pair`
(rcgen keeps the PKCS#8 in a plain `Vec<u8>`, `serialized_der`, freed unerased when the engine
drops it; the engine's own PKCS#8 copy is now `Zeroizing`). The ring RSA key pair is erased since
the switch to `rtci-ring`.

## The audit row (must-4)

RFC 7714 section 13.1: "The secret master key and all keys derived from it MUST be kept secret.
All keys MUST be properly erased when no longer needed." RFC7714-13.1-3 is
`tested`: every copy in memory the engine owns and every copy its calls leave on its stack (the
measurements above), and every key-holding object inside the providers (the table above, each
observed or from source). CPU registers and signal frames are not storage a program can erase
and are outside the clause by the owner's ruling of 2026-11-29. (Earlier in must-4 the row was
split in two, the providers' memory a `partial` remainder; the ruling closed that remainder on the
providers' source and the AWS-LC heap test, so the two are one row again.)
