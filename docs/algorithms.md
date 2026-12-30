---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Providers

Every algorithm on this page is done by one provider, chosen in one place, the algorithm table `src/cryptotable.rs`:

- **bergshamra** 0.12.3 (BSD-2-Clause), on its RustCrypto provider, does XML Signature (canonicalization, Reference digests, SignatureValue, the HTTP-Redirect query signature) and XML Encryption (key transport, key agreement, content decryption). It is run in its strictest modes: only the identity provider's configured keys (`trusted_keys_only`; a KeyInfo certificate is never trusted), the reference-position check against signature wrapping (`strict_verification`), every Reference digest computed locally, and a document that carries one ID twice is refused. The element this library reads next is the subtree bergshamra reports it verified.
- **josekit** 0.11.1 (MIT OR Apache-2.0), with its RustCrypto backends and without OpenSSL, parses every compact JWS (the header, `alg`, the signing input) and verifies the classic algorithms.
- **This crate** (`iya` in the table) does what no released version of either library supports yet, behind the same interfaces: its post-quantum and composite JWS verifier is a josekit `JwsVerifier`, and its ML-KEM key transport hands the content key to bergshamra, which decrypts the content.

| Algorithm | Provider | Why not the standard library yet |
|---|---|---|
| `Ed25519` (JWS) | this crate | josekit 0.11.1 accepts only the `EdDSA` name, not RFC 9864's `Ed25519` |
| `ML-DSA-44`/`-65`/`-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` (JWS) | this crate | josekit 0.11.1 has no post-quantum JWS |
| every composite `ML-DSA-*-*` (JWS) | this crate | josekit 0.11.1 has no composite JWS (the draft is not an RFC) |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s` (signed by the library) | this crate | bergshamra 0.12.3 has no SHAKE SLH-DSA XML method |
| `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`/`768`/`1024` key transport | this crate (the key), bergshamra (the content) | bergshamra 0.12.3 has no ML-KEM in XML Encryption |
| everything else on this page | bergshamra (XML) or josekit (JWS) | |

What an algorithm is allowed to do is decided above both providers and is the same for either: the allow-lists, RSA of 2048 bits or more, the key chosen from the configuration or the JWKS and never from the message, `crit` refused, one Reference to the element consumed, the AES-CBC switch and the one decryption error. Base64url segments are decoded strictly. Moving a row to the standard library is a change of that row, a run of the vectors below, and the deletion of the code it no longer reaches; `cryptotable::tests` lists every `iya` row with what is missing. `src/provider_concurrency_test.rs` verifies and decrypts with both providers at once from threads released together.

## Signature algorithms

This library verifies every signature iya-sts can put on what this service provider receives. The algorithm comes from the library's own list and must fit the key; it is never taken on trust from the token. Security Event Tokens go through `verify_compact_jws`, which accepts `JWS_ALGORITHMS`. XML signatures on the Response, the assertion and the ArtifactResponse go through the same check, which accepts `XML_METHODS` by exact URI against the identity provider's certificates from its metadata or the configuration. A KeyInfo certificate is never trusted on its own.

### Verified

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | JWS, RSASSA-PKCS1-v1_5 SHA-256 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `RS384` | JWS, RSASSA-PKCS1-v1_5 SHA-384 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `RS512` | JWS, RSASSA-PKCS1-v1_5 SHA-512 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `PS256` | JWS, RSASSA-PSS SHA-256 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `PS384` | JWS, RSASSA-PSS SHA-384 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `PS512` | JWS, RSASSA-PSS SHA-512 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `ES256` | JWS, ECDSA | Security Event Tokens | `EC` key on `P-256`; signature fixed-width `r \|\| s` |
| `ES384` | JWS, ECDSA | Security Event Tokens | `EC` key on `P-384`; fixed-width `r \|\| s` |
| `ES512` | JWS, ECDSA | Security Event Tokens | `EC` key on `P-521`; fixed-width `r \|\| s` |
| `ES256K` | JWS, ECDSA (RFC 8812) | Security Event Tokens | `EC` key on `secp256k1`; a high `s` is accepted |
| `EdDSA` | JWS, EdDSA (RFC 8037) | Security Event Tokens | `OKP` key; Ed25519 or Ed448, the key's `crv` decides |
| `Ed25519` | JWS, EdDSA | Security Event Tokens | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | JWS, ML-DSA | Security Event Tokens | `AKP` key, `alg` `ML-DSA-65` |
| `ML-DSA-87` | JWS, ML-DSA | Security Event Tokens | `AKP` key, `alg` `ML-DSA-87` |
| `SLH-DSA-SHA2-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP` key, `alg` `SLH-DSA-SHA2-128s`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | JWS, SLH-DSA | Security Event Tokens | `AKP` key, `alg` `SLH-DSA-SHAKE-128s` |
| `ML-DSA-44-ES256` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-44 + ECDSA P-256 |
| `ML-DSA-65-ES256` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-65 + ECDSA P-256 |
| `ML-DSA-65-ES384` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-65 + ECDSA P-384 (-07 only) |
| `ML-DSA-87-ES384` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-87 + ECDSA P-384 |
| `ML-DSA-44-Ed25519` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-44 + Ed25519 |
| `ML-DSA-65-Ed25519` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-65 + Ed25519 (-03 name) |
| `ML-DSA-87-Ed448` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-87 + Ed448, SHAKE256 pre-hash of 64 octets (-03 name) |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA (RFC 9231) | Response, assertion, ArtifactResponse; HTTP-Redirect query | RSA certificate, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA | Response, assertion, ArtifactResponse; HTTP-Redirect query | as rsa-sha256 |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA | Response, assertion, ArtifactResponse; HTTP-Redirect query | as rsa-sha256 |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA (RFC 9231) | Response, assertion, ArtifactResponse; HTTP-Redirect query | EC certificate on P-256, P-384 or P-521; SignatureValue raw `r \|\| s`, DER also accepted |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA | Response, assertion, ArtifactResponse; HTTP-Redirect query | as ecdsa-sha256 |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA | Response, assertion, ArtifactResponse; HTTP-Redirect query | ML-DSA-44 certificate (RFC 9881); pure, empty context |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA | Response, assertion, ArtifactResponse; HTTP-Redirect query | ML-DSA-65 certificate |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA | Response, assertion, ArtifactResponse; HTTP-Redirect query | ML-DSA-87 certificate |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA | Response, assertion, ArtifactResponse; HTTP-Redirect query | SLH-DSA-SHA2-128s certificate (RFC 9909); pure, empty context |

- **Certificates.** The identity provider's metadata may carry RSA, EC P-256/P-384/P-521, ML-DSA-44/65/87 (`2.16.840.1.101.3.4.3.17`-`.19`) or SLH-DSA (`2.16.840.1.101.3.4.3.20`, and SHAKE-128s `.26`) keys; metadata with any other key is refused. The method must match the key's type and, for ML-DSA and SLH-DSA, its parameter set. An RSA key under 2048 bits never verifies an XML signature. An SLH-DSA-SHAKE-128s certificate is read, but no XML method uses it, so it verifies nothing.
- **HTTP-Redirect binding.** A Response sent on HTTP-Redirect may carry a query signature. Its `SigAlg` must be one of the XML SignatureMethod URIs in the table (the same set as XML signatures; anything else, SHA-1 included, is refused), and it is checked by the same code as an XML signature, over the query octets, against the identity provider's configured metadata certificates only: the key must be of the method's type (RSA for `rsa-sha*`, EC for `ecdsa-sha*`, the exact ML-DSA or SLH-DSA parameter set), an RSA key must have 2048 bits or more, and an ECDSA `Signature` is raw `r || s` or DER. An XML signature inside that Response is still checked with the full list above. What the service provider signs itself is under [Signed by the library](#signed-by-the-library).
- **Composites.** draft-ietf-jose-pq-composite-sigs-07 and -03 encodings are both accepted (the ECDSA half's key as `0x04 || x || y` or `x || y`, its signature DER or fixed-width), and both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. `ML-DSA-44`/`-65`/`-87` are registered (RFC 9964), as are `ES256K` (RFC 8812) and `EdDSA` (RFC 8037); the `SLH-DSA-*` JWS names and every composite name are draft names. The post-quantum XML URIs come from an individual Internet-Draft (draft-eastlake-rfc9231bis-xmlsec-uris-11) and may change.
- **Keys.** A Security Event Token's key comes from the transmitter's JWKS, by `kid` when the header has one. Its `kty` must fit the algorithm, an `EC` key must be on the algorithm's curve, an `OKP` key's `crv` must be one the algorithm allows, and an `AKP` key's `alg` must equal the token's. A key whose own `alg` names another algorithm, or whose `use` is not `sig`, is skipped. RSA under 2048 bits is refused.
- **Refused.** A token with no `alg`, `none`, `HS256`/`HS384`/`HS512`, `Ed448`, `ESP256`/`ESP384`/`ESP512` and any other name not in the table; a `crit` header; any XML SignatureMethod not in the table, SHA-1 included. The XML digest must be SHA-256, SHA-384 or SHA-512.
- **Canonicalization.** A Reference that lists no canonicalization Transform (none at all, or only `enveloped-signature`) is serialized with inclusive Canonical XML 1.0, as XML Signature section 4.4.3.2 requires. Exclusive C14N and inclusive C14N 1.0, with or without comments, are accepted.
- **iya-sts ECDSA assertions (rcbj/iya-sts#2692).** Until that defect is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested in a Response, because iya-sts omits the exclusive-c14n Transform and the nested assertion picks up `xmlns:samlp` under inclusive C14N. A signed Response, or an ECDSA assertion on its own, verifies. This library follows XML Signature and does not work around it.
- **Runtime.** bergshamra 0.12.3 (BSD-2-Clause) and josekit 0.11.1 (MIT OR Apache-2.0) are the standard libraries (see [Providers](#providers)); underneath them and in this crate's own code RustCrypto crates do the cryptography (all MIT OR Apache-2.0 unless noted): `rsa` 0.10, `p256`/`p384`/`p521`/`k256` 0.14, `ed25519-dalek` 3 (BSD-3-Clause), `ed448-goldilocks` pinned `=0.14.0-pre.15` (a pre-release, but the only Ed448 crate for `signature` 3), `ml-dsa` 0.1.3, `slh-dsa` 0.2.0, `sha2` 0.11, `shake` 0.1 and `signature` 3; `x509-cert` 0.3 reads certificates and `ua-cryptography-xml-c14n` (MIT) canonicalizes. The minimum supported Rust version is 1.89 (`rust-version` in `Cargo.toml`): `aes` 0.9 (assertion decryption) needs 1.89, and `sha2` 0.11 and the `icu_*` 2.4 crates under `url` need 1.88. CI builds with the current stable `rust:1` image.
- **Interop.** `src/sig_interop_test.rs` runs the vectors made by iya-sts's own signer (`src/tests/sig_interop/`) through `verify_compact_jws`, the XML signature check and `validate_response`: every valid vector verifies and every altered one, or one with the wrong certificate, fails. `every_listed_jws_algorithm_has_a_vector_that_verifies` and `every_listed_xml_method_has_a_vector_that_verifies` fail if an allowed algorithm has no passing vector.

### Signed by the library

Everything the service provider signs, it signs with the one key in `privateKey` (PEM: PKCS#8, SEC 1 `EC PRIVATE KEY` or PKCS#1), which must match `certificate`, with one SignatureMethod (`src/xmlsign.rs`, on `src/sigsign.rs`, the signer shared with oidc-caep-risc-rust and gnap-caep-risc-rust). The method is the key's own unless `signatureAlgorithm` (a short name below or its URI) names another that fits the key. No Cargo feature changes the list.

| Method (`signatureAlgorithm`) | SignatureMethod URI | DigestMethod | Key (`privateKey`) | Default for |
|---|---|---|---|---|
| `rsa-sha256`, `rsa-sha384`, `rsa-sha512` | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` / `#rsa-sha384` / `#rsa-sha512` (RSASSA-PKCS1-v1_5) | SHA-256 / SHA-384 / SHA-512 | RSA, 2048 bits or more (iya-sts's product floor is 3072) | RSA: `rsa-sha256` |
| `ecdsa-sha256`, `ecdsa-sha384`, `ecdsa-sha512` | `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` / `#ecdsa-sha384` / `#ecdsa-sha512` (raw `r \|\| s`, XML Signature 1.1) | SHA-256 / SHA-384 / SHA-512 | EC P-256, P-384, P-521 (any of the three hashes with any of the curves; the curve from the key's OID) | P-256 `ecdsa-sha256`, P-384 `ecdsa-sha384`, P-521 `ecdsa-sha512` |
| `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` / `#ml-dsa-65` / `#ml-dsa-87` (pure, empty context, hedged; the raw signature) | SHA-256 / SHA-384 / SHA-512 | ML-DSA of that set (RFC 9881 PKCS#8 with the seed) | itself |
| `slh-dsa-sha2-128s`, `slh-dsa-shake-128s` | `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` / `#slh-dsa-shake-128s` (pure, empty context) | SHA-256 | SLH-DSA of that set (RFC 9909) | itself |

The ML-DSA and SLH-DSA URIs come from draft-eastlake-rfc9231bis-xmlsec-uris (an individual draft), as iya-sts reads them. Refused as `privateKey`: Ed25519, Ed448, secp256k1, composite and RSA under 2048 bits (no XML method this library offers takes them; there is no composite XML URI), and `signatureAlgorithm` naming a method that does not fit the key.

| What is signed | How | How it is chosen |
|---|---|---|
| `AuthnRequest` on HTTP-POST | enveloped XML Signature after `saml:Issuer`: the method above, its DigestMethod, `http://www.w3.org/2000/09/xmldsig#enveloped-signature` then exclusive C14N `http://www.w3.org/2001/10/xml-exc-c14n#` (also the CanonicalizationMethod); `KeyInfo` carries `certificate` (`canon::sign_enveloped`) | `requestBinding` (or `LoginOptions::request_binding`) `post` |
| `AuthnRequest` on HTTP-Redirect | `SigAlg` = the method URI, the signature over the query octets as sent (`SAMLRequest`, `RelayState`, `SigAlg`; `bindings::redirect_query`) | `requestBinding` `redirect` (the default) |
| `ArtifactResolve` (SOAP, HTTP-Artifact response binding) | as the HTTP-POST `AuthnRequest` (`artifact::resolve_artifact`) | `responseBinding` `artifact` |
| Embedded PEP's RFC 7523 client assertion and DPoP proofs (Cargo features `pep` / `local` only) | `ES256` or `RS256`, signed by the `iya-pep` crate, not by this crate | `pep.assertionKey` (EC P-256 or RSA 2048+); it must differ from `privateKey` and `ssf.clientKey` |

Not signed: the SP metadata (`saml2-sp metadata`, `metadata_document`) carries no `ds:Signature`; it declares `AuthnRequestsSigned="true"`. The library sends no LogoutRequest or LogoutResponse (it has no Single Logout). The Shared Signals receiver signs nothing: it authenticates by mutual TLS (`ssf.clientCertificate` / `ssf.clientKey`, else the SP key pair when it is RSA or EC; an ML-DSA or SLH-DSA SP key is never offered to TLS, so give `ssf.clientCertificate`/`clientKey`).

**Keys and certificates.** `saml2-sp generate-keys --key-type <type>` makes the signing key and a self-signed certificate: `rsa-2048`/`rsa-3072` (default)/`rsa-4096` (sha256WithRSAEncryption, built by `src/certgen.rs`), `ec-p256`/`ec-p384`/`ec-p521`, `ml-dsa-44`/`-65`/`-87`, `slh-dsa-sha2-128s`, `slh-dsa-shake-128s` (this crate's own X.509 builder, `src/certgen.rs`, signed with the key itself). `generate-keys --encryption ml-kem-768` (or `-512`, `-1024`) makes an ML-KEM decryption key and a certificate for it (keyUsage keyEncipherment, RFC 9935) issued by the signing key, written to `encryptionPrivateKey`/`encryptionCertificate`. With OpenSSL 3.5 or later the same can be made by hand (not run by the test suite): `openssl genpkey -algorithm ML-KEM-768 -out enc.key`, `openssl pkey -in enc.key -pubout -out enc.pub`, then `openssl x509 -new -subj "/CN=saml2-sp service provider/O=saml2-sp" -force_pubkey enc.pub -CA sp.crt -CAkey sp.key -days 1095 -extfile <(printf 'keyUsage=critical,keyEncipherment\n') -out enc.crt`; the key file must carry the seed (this library refuses an expanded-only ML-KEM key).

**Tested:** `src/outbound_test.rs` signs the POST and Redirect `AuthnRequest` and an `ArtifactResolve` with every method above, each with a key of its type made by `generate-keys`'s code, and verifies each with the certificate's key; the method/key refusals. With `OUTBOUND_ARTIFACTS=<dir>` it writes the POST and Redirect messages for sig-interop-vectors' harness (`outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`, iya-sts's own verifiers): all 22 accepted in development and in product mode (#74).

## Encryption algorithms

The library encrypts nothing. It decrypts what the identity provider encrypts to it, in `src/encryption.rs` (`decrypt_element`), for `saml:EncryptedAssertion` in a Response, `saml:EncryptedID` in the assertion's Subject, and `saml:EncryptedAttribute` in an AttributeStatement. A bare `xenc:EncryptedData` anywhere else is not decrypted. The `xenc:EncryptedKey` may sit in the `EncryptedData`'s `KeyInfo` or beside it; the first one found is used. The decryption key is `encryptionPrivateKey` (with `encryptionCertificate`) when given, else `privateKey` when it is RSA or EC.

| Key management (by the decryption key's type) | Content encryption | Refused | Config |
|---|---|---|---|
| **RSA** (2048 bits or more): `http://www.w3.org/2009/xmlenc11#rsa-oaep` and `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`. The OAEP DigestMethod (`xmldsig#sha1`, the default; `xmlenc#sha256`; `xmldsig-more#sha384`; `xmlenc#sha512`) and the MGF1 hash (`rsa-oaep-mgf1p`: SHA-1; `xmlenc11#rsa-oaep`: `xenc11:MGF` `mgf1sha1` (default)/`256`/`384`/`512`) are independent, so `rsa-oaep-mgf1p` with a SHA-256 digest works (it was refused before #74). No OAEPparams label.<br>**EC P-256/P-384/P-521**: `http://www.w3.org/2009/xmlenc11#ECDH-ES` with `xmlenc11#ConcatKDF` (SHA-256 only; OtherInfo = AlgorithmID ‖ PartyUInfo ‖ PartyVInfo, each after its padding-count octet), then `xmlenc#kw-aes128`/`192`/`256` unwraps the content key; the originator key from `dsig11:ECKeyValue` on the same named curve.<br>**ML-KEM-512/768/1024**: `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`/`768`/`1024` with `2021/04/xmldsig-more#hkdf` (PRF `hmac-sha256`, `-sha384`, `-sha512`; no salt; the message's `Info`; `KeyLength` must be the cipher's key length): the HKDF output is the content key, nothing is wrapped (draft-eastlake-rfc9231bis-xmlsec-uris, OUTBOUND_SPEC section 10). The key is an RFC 9935 PKCS#8 key with the seed (seed or seed-and-expanded form). | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (12-octet IV, 128-bit tag); `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` **only with `allowCbcEncryption: true`** (refused by default, before any key is used); CBC padding is read as XML Encryption defines it: only the last octet (1 to 16) counts, the other padding octets are not checked. | RSA PKCS#1 v1.5 (`xmlenc#rsa-1_5`); key wrap without ECDH-ES; ConcatKDF with another digest; an HKDF salt or another PRF; X25519/X448 agreement; any other content algorithm (Triple DES included); AES-CBC without the switch; no `EncryptedKey` | `privateKey` or `encryptionPrivateKey`/`encryptionCertificate`; `allowCbcEncryption`; `wantAssertionsEncrypted` (default `false`) refuses an unencrypted assertion and does not narrow the algorithms. |

**One error.** Once the algorithms are read, every failure (a wrong key, a bad OAEP block, a failed key unwrap, a content key that is not exactly the cipher's length, a bad GCM tag, bad CBC padding, a malformed ciphertext, and decrypted content that does not parse or starts with a byte order mark or an XML declaration) is the same `decryption` error, `DECRYPT_FAILED` ("the encrypted content could not be decrypted with this service provider's key"). Refusals of an algorithm itself (above) name the algorithm, which is public. With `allowCbcEncryption` on, AES-CBC has no integrity of its own, and a failure found after decryption (no Assertion inside, a signature that does not verify) is a different error from the decryption error. That is one more reason CBC stays off unless an identity provider cannot use AES-GCM.

**Encryption keys in SP metadata.** `metadata_document` publishes `certificate` in a `KeyDescriptor use="signing"`, and the decryption key's certificate (`encryptionCertificate`, else `certificate` when `privateKey` is RSA) in a `KeyDescriptor use="encryption"` with `EncryptionMethod` `xmlenc11#aes256-gcm`, `xmlenc11#aes128-gcm` and the key's transport (`xmlenc11#rsa-oaep` and `xmlenc#rsa-oaep-mgf1p`, or the `ml-kem-*` URI). iya-sts ignores `md:EncryptionMethod` and picks the algorithms from the key type. **An EC encryption key is not published**: iya-sts refuses SP metadata whose `use="encryption"` key is EC (rcbj/iya-sts#2710); until that is fixed, set the EC certificate as the application's `samlEncryptionCertificate` at iya-sts, which works (ECDH-ES). An ML-DSA or SLH-DSA `privateKey` without an encryption key publishes no encryption key, so iya-sts sends assertions in the clear in development and refuses in product (`STS-SAML-0011`). AES-CBC is not advertised.

**Tested:** `src/outbound_test.rs` decrypts every vector in `src/tests/outbound/xmlenc/` (made by iya-sts's own encryption code: ML-KEM-512/768/1024, RSA `rsa-oaep` and `rsa-oaep-mgf1p`, EC P-256 ECDH-ES) and requires the one error with a wrong key of the same and of another type; OAEP digest/MGF combinations; CBC padding and the switch; an ML-KEM key from `generate-keys`'s code published in the metadata and used.

TLS (identity provider metadata, `ArtifactResolve`, the Shared Signals calls) is rustls on the aws-lc-rs provider, TLS 1.2 or 1.3, preferring the hybrid X25519MLKEM768 key exchange (X25519 is still offered), trusting the operating system's store plus `idpCa`. No JWE is read or produced.

**Other cryptography.** AuthnRequest and ArtifactResolve IDs are 160 random bits from the operating system's CSPRNG (`rand::rng()`, `artifact::new_id`). An HTTP-Artifact's SourceID is checked as the SHA-1 of the identity provider's entityID, as SAML Bindings 3.6.4 defines it (an identifier, not a signature). Certificate fingerprints are SHA-256 (`KeyMaterial::fingerprint256`). The replay cache (`MemoryReplayCache`) keys on the assertion ID as received, unhashed. With the `pep` feature, keys are compared by RFC 7638 JWK thumbprint (SHA-256). Session cookies belong to the host application (the demo), not the library. Runtime crates added by #74: `ml-kem` 0.3.8, `aes-kw` 0.3.1, `hkdf` 0.13.0 (RustCrypto, MIT OR Apache-2.0; `ml-kem` says it has never been independently audited).
