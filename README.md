# saml2-sp

Server-side SAML 2.0 service provider for Rust. It sends a signed `AuthnRequest` on HTTP-Redirect or HTTP-POST, accepts a `Response` on HTTP-POST, HTTP-Redirect, or HTTP-Artifact, verifies XML signatures, decrypts encrypted assertions, and can poll a Shared Signals transmitter for CAEP and RISC events.

License: MIT. `develop` and `main` are one commit. A pull request merged into `main` publishes the crate to crates.io after the test workflow succeeds on that commit. A direct push does not. The token is the `CARGO_REGISTRY_TOKEN` repository secret. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## Usage

```rust
let sp = saml2_sp::ServiceProvider::from_file("saml.json", None, None)?;
let request = sp.login(&saml2_sp::LoginOptions { relay_state: Some("/home".into()), ..Default::default() })?;
let who = sp.acs(method, raw_url, &saml2_sp::AcsBody::Text(body), &[request.id])?;
```

The crate is `saml2-sp`. `saml.json` uses the same keys as the Python service provider: `entityId`, `acsUrl`, `privateKey`, `certificate`, `idpMetadata`, and the optional `requestBinding`, `responseBinding`, `idpCa`, `idpEntityId`, `nameIdFormat`, `clockSkewSeconds`, `wantAssertionsSigned`, `wantAssertionsEncrypted`, `allowUnsolicited`, `signatureAlgorithm`, `encryptionPrivateKey` and `encryptionCertificate` (both or neither), `allowCbcEncryption`, `signals`, and (with the `pep` feature) `pep`. A value may be PEM text, a file path, or an `env:` / `file:` placeholder. `signals` omitted or `true` leaves the Shared Signals receiver available and is omitted from the resolved configuration. `false` turns it off, does not require transmitter metadata, and is stored as `signals: false`. Any other value is a configuration error: `signals must be true or false`. SAML does not send OAuth scopes, so the flag does not change the `AuthnRequest`.

`login` returns a redirect URL or `post_form_html` fields. `acs` accepts a POST body as text or a list of fields. Artifact resolution is a signed SOAP `ArtifactResolve`. What it signs, verifies and decrypts, and with which algorithms, is under [Signature algorithms](#signature-algorithms) and [Encryption algorithms](#encryption-algorithms). Success is `urn:oasis:names:tc:SAML:2.0:status:Success`.

```sh
docker compose build
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-rust-demo \
  saml2-sp generate-keys --config demo/saml.json
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-rust-demo \
  saml2-sp metadata --config demo/saml.json
```

## Signature algorithms

`src/sigalg.rs` (JWS) and `src/xmlsigalg.rs` (XML Signature) verify every signature iya-sts can put on what this service provider receives. The algorithm comes from the library's own list and must fit the key; it is never taken on trust from the token. Security Event Tokens go through `verify_compact_jws`, which accepts `JWS_ALGORITHMS`. XML signatures on the Response, the assertion and the ArtifactResponse go through the same check, which accepts `XML_METHODS` by exact URI against the identity provider's certificates from its metadata or the configuration. A KeyInfo certificate is never trusted on its own.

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
- **Runtime.** RustCrypto crates do the cryptography (all MIT OR Apache-2.0 unless noted): `rsa` 0.10, `p256`/`p384`/`p521`/`k256` 0.14, `ed25519-dalek` 3 (BSD-3-Clause), `ed448-goldilocks` pinned `=0.14.0-pre.15` (a pre-release, but the only Ed448 crate for `signature` 3), `ml-dsa` 0.1.3, `slh-dsa` 0.2.0, `sha2` 0.11, `shake` 0.1 and `signature` 3; `x509-parser` 0.18 reads certificates and `ua-cryptography-xml-c14n` (MIT) canonicalizes. The minimum supported Rust version is 1.89 (`rust-version` in `Cargo.toml`): `aes` 0.9 (assertion decryption) needs 1.89, and `sha2` 0.11 and the `icu_*` 2.4 crates under `url` need 1.88. CI builds with the current stable `rust:1` image.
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

**Keys and certificates.** `saml2-sp generate-keys --key-type <type>` makes the signing key and a self-signed certificate: `rsa-2048`/`rsa-3072` (default)/`rsa-4096` (rcgen, sha256WithRSAEncryption), `ec-p256`/`ec-p384`/`ec-p521`, `ml-dsa-44`/`-65`/`-87`, `slh-dsa-sha2-128s`, `slh-dsa-shake-128s` (this crate's own X.509 builder, `src/certgen.rs`, signed with the key itself). `generate-keys --encryption ml-kem-768` (or `-512`, `-1024`) makes an ML-KEM decryption key and a certificate for it (keyUsage keyEncipherment, RFC 9935) issued by the signing key, written to `encryptionPrivateKey`/`encryptionCertificate`. With OpenSSL 3.5 or later the same can be made by hand (not run by the test suite): `openssl genpkey -algorithm ML-KEM-768 -out enc.key`, `openssl pkey -in enc.key -pubout -out enc.pub`, then `openssl x509 -new -subj "/CN=saml2-sp service provider/O=saml2-sp" -force_pubkey enc.pub -CA sp.crt -CAkey sp.key -days 1095 -extfile <(printf 'keyUsage=critical,keyEncipherment\n') -out enc.crt`; the key file must carry the seed (this library refuses an expanded-only ML-KEM key).

**Tested:** `src/outbound_test.rs` signs the POST and Redirect `AuthnRequest` and an `ArtifactResolve` with every method above, each with a key of its type made by `generate-keys`'s code, and verifies each with the certificate's key; the method/key refusals. With `OUTBOUND_ARTIFACTS=<dir>` it writes the POST and Redirect messages for sig-interop-vectors' harness (`outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`, iya-sts's own verifiers): all 22 accepted in development and in product mode (#74).

## Encryption algorithms

The library encrypts nothing. It decrypts what the identity provider encrypts to it, in `src/encryption.rs` (`decrypt_element`), for `saml:EncryptedAssertion` in a Response, `saml:EncryptedID` in the assertion's Subject, and `saml:EncryptedAttribute` in an AttributeStatement. A bare `xenc:EncryptedData` anywhere else is not decrypted. The `xenc:EncryptedKey` may sit in the `EncryptedData`'s `KeyInfo` or beside it; the first one found is used. The decryption key is `encryptionPrivateKey` (with `encryptionCertificate`) when given, else `privateKey` when it is RSA or EC.

| Key management (by the decryption key's type) | Content encryption | Refused | Config |
|---|---|---|---|
| **RSA** (2048 bits or more): `http://www.w3.org/2009/xmlenc11#rsa-oaep` and `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`. The OAEP DigestMethod (`xmldsig#sha1`, the default; `xmlenc#sha256`; `xmldsig-more#sha384`; `xmlenc#sha512`) and the MGF1 hash (`rsa-oaep-mgf1p`: SHA-1; `xmlenc11#rsa-oaep`: `xenc11:MGF` `mgf1sha1` (default)/`256`/`384`/`512`) are independent, so `rsa-oaep-mgf1p` with a SHA-256 digest works (it was refused before #74). No OAEPparams label.<br>**EC P-256/P-384/P-521**: `http://www.w3.org/2009/xmlenc11#ECDH-ES` with `xmlenc11#ConcatKDF` (SHA-256 only; OtherInfo = AlgorithmID ‖ PartyUInfo ‖ PartyVInfo, each after its padding-count octet), then `xmlenc#kw-aes128`/`192`/`256` unwraps the content key; the originator key from `dsig11:ECKeyValue` on the same named curve.<br>**ML-KEM-512/768/1024**: `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`/`768`/`1024` with `2021/04/xmldsig-more#hkdf` (PRF `hmac-sha256`, `-sha384`, `-sha512`; no salt; the message's `Info`; `KeyLength` must be the cipher's key length): the HKDF output is the content key, nothing is wrapped (draft-eastlake-rfc9231bis-xmlsec-uris, OUTBOUND_SPEC section 10). The key is an RFC 9935 PKCS#8 key with the seed (seed or seed-and-expanded form). | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (12-octet IV, 128-bit tag); `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` **only with `allowCbcEncryption: true`** (refused by default, before any key is used); CBC padding is read as XML Encryption defines it: only the last octet (1 to 16) counts, the other padding octets are not checked. | RSA PKCS#1 v1.5 (`xmlenc#rsa-1_5`); key wrap without ECDH-ES; ConcatKDF with another digest; an HKDF salt or another PRF; X25519/X448 agreement; any other content algorithm (Triple DES included); AES-CBC without the switch; no `EncryptedKey` | `privateKey` or `encryptionPrivateKey`/`encryptionCertificate`; `allowCbcEncryption`; `wantAssertionsEncrypted` (default `false`) refuses an unencrypted assertion and does not narrow the algorithms. |

**One error.** Once the algorithms are read, every failure (a wrong key, a bad OAEP block, a failed key unwrap, a bad GCM tag, bad CBC padding, a malformed ciphertext) is the same `decryption` error, `DECRYPT_FAILED` ("the encrypted content could not be decrypted with this service provider's key"). Refusals of an algorithm itself (above) name the algorithm, which is public.

**Encryption keys in SP metadata.** `metadata_document` publishes `certificate` in a `KeyDescriptor use="signing"`, and the decryption key's certificate (`encryptionCertificate`, else `certificate` when `privateKey` is RSA) in a `KeyDescriptor use="encryption"` with `EncryptionMethod` `xmlenc11#aes256-gcm`, `xmlenc11#aes128-gcm` and the key's transport (`xmlenc11#rsa-oaep` and `xmlenc#rsa-oaep-mgf1p`, or the `ml-kem-*` URI). iya-sts ignores `md:EncryptionMethod` and picks the algorithms from the key type. **An EC encryption key is not published**: iya-sts refuses SP metadata whose `use="encryption"` key is EC (rcbj/iya-sts#2710); until that is fixed, set the EC certificate as the application's `samlEncryptionCertificate` at iya-sts, which works (ECDH-ES). An ML-DSA or SLH-DSA `privateKey` without an encryption key publishes no encryption key, so iya-sts sends assertions in the clear in development and refuses in product (`STS-SAML-0011`). AES-CBC is not advertised.

**Tested:** `src/outbound_test.rs` decrypts every vector in `src/tests/outbound/xmlenc/` (made by iya-sts's own encryption code: ML-KEM-512/768/1024, RSA `rsa-oaep` and `rsa-oaep-mgf1p`, EC P-256 ECDH-ES) and requires the one error with a wrong key of the same and of another type; OAEP digest/MGF combinations; CBC padding and the switch; an ML-KEM key from `generate-keys`'s code published in the metadata and used.

TLS (identity provider metadata, `ArtifactResolve`, the Shared Signals calls) is the platform's: `native-tls`, TLS 1.2 at least. No JWE is read or produced.

**Other cryptography.** AuthnRequest and ArtifactResolve IDs are 160 random bits from the operating system's CSPRNG (`rand::rng()`, `artifact::new_id`). An HTTP-Artifact's SourceID is checked as the SHA-1 of the identity provider's entityID, as SAML Bindings 3.6.4 defines it (an identifier, not a signature). Certificate fingerprints are SHA-256 (`KeyMaterial::fingerprint256`). The replay cache (`MemoryReplayCache`) keys on the assertion ID as received, unhashed. With the `pep` feature, keys are compared by RFC 7638 JWK thumbprint (SHA-256). Session cookies belong to the host application (the demo), not the library. Runtime crates added by #74: `ml-kem` 0.3.8, `aes-kw` 0.3.1, `hkdf` 0.13.0 (RustCrypto, MIT OR Apache-2.0; `ml-kem` says it has never been independently audited).

## Thread safety

The library is meant for a web application serving many users at once on many threads.

* **`ServiceProvider`** is `Send + Sync`. Share one behind an `Arc` across request threads: `login`, `acs`, `metadata`, `decide` and `decide_session` take `&self`. Its replay cache records an assertion ID atomically, so a Response replayed on several threads at once is accepted exactly once. **`refresh_metadata(&mut self)` cannot run on a shared provider**: it needs the only reference. To pick up new identity provider metadata while serving, build a new `ServiceProvider` and swap it in (for example an `Arc<RwLock<Arc<ServiceProvider>>>` whose readers clone the inner `Arc`, or rebuild at a restart); a request already holding the old one finishes with it.
* **`decide_session(index, local_id, login, access)`** permits only when `local_id` is still tracked AND `login` is the sign-in it was tracked for (the same IdP session, and, where recorded, the same email and person). Pass the `SamlLogin` you stored with that local session; another user's login is a Deny.
* **`SignalsReceiver`** is `Clone + Send + Sync` (clones share one receiver). `track`, `untrack`, `on`, `poll_once`, `start` and `stop` may be called from any thread. `track` and `untrack` never wait on the network: they change the session index and queue Add/Remove Subject under one lock, so concurrent sign-ins and sign-outs for the same person always leave the transmitter told the right final state. Concurrent `start`s make one stream and one poll thread; concurrent `poll_once`s share one request; `stop` waits for a poll in flight.
* **`MemorySessionIndex`** and **`MemoryReplayCache`** are internally locked and may be shared (`Arc`) and used from any thread.
* Handlers registered with `on` and `on_end_sessions` run on the receiver's poll thread, one event at a time; they must not block for long and must be `Send + Sync`.

The concurrency tests are `src/concurrency_test.rs` (and the demo's `concurrency_` tests in `src/bin/demo.rs`); they run in the normal suite.

## Shared Signals

```rust
let receiver = saml2_sp::SignalsReceiver::new(saml2_sp::ReceiverOptions {
    transmitter: "https://idp.example".into(),
    on_end_sessions: Some(std::sync::Arc::new(|_ids, _event| Ok(()))),
    ..Default::default()
})?;
receiver.track(local_id, &login, None);
receiver.start()?;
receiver.stop();
```

**The receiver's TLS client identity.** The receiver authenticates to the transmitter's stream management and poll endpoints by mutual TLS. `Config::ssf_tls()` gives the options: the configuration's `ssf.clientCertificate` and `ssf.clientKey` (both or neither; PEM text, a path relative to the configuration, or an `env:`/`file:` placeholder; any key type, e.g. EC P-256) when present, else the SP key pair (`certificate`/`privateKey`), which also signs AuthnRequests and decrypts assertions. Against iya-sts, use a TLS client certificate the realm issues the application (`urn:sts:application:<entityID>`): the install script does this, so the SAML key pair stays only in the SP metadata.

The receiver discovers the transmitter, keeps one poll stream (`urn:ietf:rfc:8936`), and verifies each Security Event Token against the published JWKS. `stop` waits until a poll already running has finished. By default a session ends on `session-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, and `sessions-revoked`.

**Subjects (SSF 1.0 Add Subject / Remove Subject).** A transmitter may send a stream only events about the subjects it was told of (`default_subjects` NONE), and iya-sts sends an application's stream only events about people with an active session at that application (iya-sts#2234). So `track` (every sign-in) queues an Add Subject for each identifier events are matched on: `{"format": "iss_sub", "iss": <the transmitter's issuer>, "sub": <the subject attribute>}` and `{"format": "email", ...}` (with `verified: true`). Ending a local session (`untrack` at sign-out or single logout, or a CAEP/RISC event that ends it) queues Remove Subject for each identifier no other local session still holds, so the last session for a person removes them. The calls go to the metadata's `add_subject_endpoint` / `remove_subject_endpoint`, with the stream's TLS client certificate and headers, from the receiver's own poll thread just before each poll (no new timer; sign-in never waits on the transmitter; before `start` they wait for the first poll). Each is sent once: a refusal is reported and never retried (a 403 is expected when the transmitter knows no active session for the person yet, a race; it goes to the logger at `warn`, any other failure at `error`, and the latest to `SignalsReceiver::subject_error()`). Nothing is sent when the metadata has no such endpoint, with `ReceiverOptions::add_subjects` false (`"ssf": {"addSubjects": false}` in a configuration file, read by `ssf_add_subjects()`; default true, a non-boolean is a configuration error), or with signals off (no receiver). A session that only expires sends no Remove Subject. The demo tracks every sign-in (`remember_sign_in`) and untracks it at Sign out; it has no SAML single logout endpoint.

## Embedded PEP (features `pep` and `local`)

Ask iya-sts's authorization policy whether a signed-in person may act on a resource, through the embedded Remote PEP (the shared [`iya-pep`](https://github.com/rcbj/iya-pep-rust) crate; iya-sts [#1206](https://github.com/rcbj/iya-sts/issues/1206)). **[docs/remote-pep.md](docs/remote-pep.md) is the full guide**: setting up iya-sts, choosing `central` or `local`, every configuration member, obligations, policy-change events, operating it and troubleshooting.

```toml
saml2-sp = { version = "…", features = ["pep"] }    # central: AuthZEN at iya-sts
saml2-sp = { version = "…", features = ["local"] }  # local too: decided in process
```

```json
"pep": { "name": "pep-orders", "mode": "local", "assertionKey": "pep-key.pem" }
```

```rust
let decision = sp.decide_session(&receiver.session_index(), &local_id, &login, &Access::new("read", "order", "42"));
let status = decision.http_status(); // 200 for a Permit, 403 for anything else
match decision {
    Decision::Permit { obligations, .. } => { /* discharge them, then serve */ }
    Decision::Deny { .. } => { /* 403 */ }
    Decision::Unavailable { .. } => { /* 403: fail closed, never a Permit */ }
}
```

The section is off unless present, and a build without the feature refuses it. A section that names no `mode` is `local`; a build with `pep` alone must name `"mode": "central"`. The PEP's key must be its own, and only the claims the realm's AuthZEN catalogue declares are sent. The subject's id is the username from the assertion's attributes (`SamlLogin::username()`), else the NameID. Every PEP failure is a 403: a panic while deciding is `Unavailable`, `http_status()` is 403 for it as for a Deny, and in `central` mode a failed evaluation or heartbeat empties the Permit cache. The receiver, given the PEP (`ReceiverOptions::pep`), asks its stream for `pep-policies-changed` and tells the PEP whether the stream is up, so a `local` PEP polls while it cannot hear. The demo protects `GET /orders/<id>` and `GET /attribute-protected` with the PEP.

## The demo with its embedded PEP

With iya-sts running (one with #2026–#2028, the embedded-PEP support), one run of the install script registers the demo and sets up its PEP, then the demo starts with it:

```sh
docker compose build
docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD/demo:/app/demo" -e ADMIN_API_CLIENT_SECRET -e IYA_STS_URL \
  saml2-sp-rust-demo python3 scripts/configure_iya_sts.py --pep local
docker compose up --build
```

`--pep local` (or a bare `--pep`: local is the default) or `--pep central` picks the mode, and running it again switches it, keeping the PEP's account, its key (`demo/generated/pep-key.pem`, 0600, never in the image) and the demo application's own policy. It never changes the realm's root policy. Sign in, then `GET /orders/42` is allowed and any other method is denied. `GET /attribute-protected` is allowed when your directory attribute `attr1` is `abc123`: the install script gives the test user that value (defining the realm's custom attribute `attr1` with an `admin:security` token) and the application's own policy a rule for it, and the PEP asks iya-sts's PIP for the value, which the assertion does not carry. Every PEP failure is a 403, as a Deny is. The signed-in page has three tabs, and every block of text on them is a collapsible pane (a **Collapse all** / **Expand all** toggle on each tab opens or closes them together): **Identity** (`/`): the protections in effect, the sign-in (NameID, issuer, AuthnInstant, AuthnContextClassRef, SessionNotOnOrAfter and every attribute of the assertion), the demo's session cache, and the credentials (the assertion's ID, binding, encryption and signature; the session cookie and the SessionIndex by a SHA-256 fingerprint, never their values; the assertion's XML is not kept); **CAEP & RISC events** (`/?tab=events`): every event the service provider's stream delivered, for every user (a demonstration only: a real application shows a person only their own), live from `GET /api/signals`, and **Ask for a verification event** (`POST /signals/verify`); **Policy enforcement** (`/?tab=pep`): the embedded PEP's `status()` as four panes (Decisions, Cached policy, The PEP, Control plane), redrawn every 2 s by `demo/public/pep.js` from `GET /pep-status.html`, which keeps a pane you closed closed, and a **Try it** pane linking the two pages the PEP decides; `GET /pep-status` is the same as JSON. All of these need a sign-in and carry nothing secret. The top bar links **Demo home**, **Attribute-protected** and **Order 42**, and a user menu at its right names the person (the username from the assertion's attributes, the NameID only when there is none) and holds **Sign in with another account** (ForceAuthn) and **Sign out**. [docs/remote-pep.md](docs/remote-pep.md#the-demo) lists what it does.

## Credentials

Every key, certificate and secret the demo and its install script use, with who makes each one, where it is kept, and what it proves. No value appears here. Paths under `demo/generated/` are relative to the checkout. That directory is never committed, and only `idp-ca.pem` from it goes into the demo image.

### The application's own credentials

| Credential | Type | Made or issued by | Where it lives | Used for | How iya-sts learns of it | Rotation |
|---|---|---|---|---|---|---|
| SP key pair | RSA-3072 key, self-signed certificate valid 1095 days, subject `CN=saml2-sp-rust demo SP, O=saml2-sp`, subjectAltName URI = the entityID | `saml2-sp generate-keys` (run by the install script inside the demo image, `--cn "saml2-sp-rust demo SP" --entity-id <entityID>`; the CLI's own default CN is `saml2-sp service provider`) | `privateKey` → `demo/generated/sp.key` (0600), `certificate` → `demo/generated/sp.crt` (0644) | Signing the AuthnRequest and the `ArtifactResolve`; decrypting the encrypted assertion (iya-sts encrypts to it: AES-256-GCM, the key wrapped with RSA-OAEP) | In the SP metadata the install script registers (`/admin-api/applications/create`, or `/admin-api/saml2/upload-metadata` when the application already exists) | `--new-sp-keys` replaces the pair and registers the new metadata. The old certificate's SHA-256 goes to `demo/generated/retired-sp-certificates.txt`, so its old trust anchor and stored copy are removed from iya-sts |
| Shared Signals client certificate | EC P-256 key and a certificate from the realm's TLS client Issuing CA, named `urn:sts:application:<entityID>` (leaf and chain in one file) | iya-sts: `/admin-api/applications/issue-tls-client-certificate` (`keyAlg` `ec-p256`). The key comes back once, encrypted with a one-time password, and the script opens it with `openssl pkey -passin env:` | `ssf.clientKey` → `demo/generated/ssf-client.key` (0600, never printed), `ssf.clientCertificate` → `demo/generated/ssf-client.crt` | Mutual TLS for the receiver's calls to `/ssf/*`: discovery, stream management, Add/Remove Subject, polling. iya-sts accepts it as the application (the entityID) and grants what the application's `oauthAllowedScope` and its SSF_MANAGE membership allow | iya-sts issued it and lists it on the application. Nothing is added to the process-wide client-certificate truststore | Kept on later runs while the application's page lists it `valid`. When it is revoked, or the iya-sts is a different one, the next run issues a new one |
| Fallback for Shared Signals | The SP key pair | — | — | Without `ssf.clientCertificate` and `ssf.clientKey`, `Config::ssf_tls()` presents the SP key pair. iya-sts then knows it only if an administrator stores it on the application, or trusts it some other way. The install script no longer adds it to the truststore, and removes the anchor and stored copy earlier runs added | — | — |
| Test user's password | Password | `$SAML_DEMO_USER_PASSWORD`, or iya-sts generates one when the user is created | Generated: `demo/generated/<user>.password` (created 0600). Only the path is printed | Signing in to the demo as `saml-demo-user` | iya-sts holds the user | Set `SAML_DEMO_USER_PASSWORD` and run the script again: it replaces the password of an existing user |
| Demo session key | Random bytes, or `$SESSION_SECRET` | The demo, at start | In memory | HMAC on the demo's own `saml_pending` cookie | iya-sts never sees it | A restart makes a new one, unless `SESSION_SECRET` is set |

### The embedded PEP's credentials

| Credential | Type | Made or issued by | Where it lives | Used for | Rotation |
|---|---|---|---|---|---|
| Service account `pep-saml2-sp-rust-demo` (`--pep-name`) | A directory account with no password, owned by `admin-write`, in the group `remote-peps` | The install script (`/admin-api/users/create`, only when `/users?user=` says it is unknown; `/admin-api/groups/add-member`) | iya-sts | The PEP's identity at the service. Its key is bound to it, and through it to the application (the entityID) | Deleting it in iya-sts and running the script again makes a new account and certifies the key again |
| PEP key | EC P-256 key | Made locally with `openssl genpkey` by the install script, only when the file is missing | `pep.assertionKey` → `demo/generated/pep-key.pem` (0600, never printed, kept out of the image by `.dockerignore`, mounted into the container) | Signing the PEP's RFC 7523 self-assertion for a DPoP-bound access token (RFC 9449) and every DPoP proof. That token authorizes registration, the heartbeat, the policy and catalogue pulls, AuthZEN evaluation (`central`), the PIP and decision records | Certified and bound by `/admin-api/xacml/issue-pep-credential` (its CSR and `application` = the entityID) when the key or the account is new. Otherwise `/admin-api/xacml/set-pep-application` binds the kept key again | Delete `pep-key.pem` and run the script again: a new key is made and certified. The PEP reads the file again when it changes |

The PEP key must be its own. `ServiceProvider` refuses a PEP key whose JWK thumbprint matches `privateKey` (it signs AuthnRequests, decrypts assertions, and is the receiver's TLS key when there is no `ssf.clientKey`) or `ssf.clientKey` (the receiver's realm-issued TLS key). `SignalsReceiver::new` also refuses a PEP whose key matches the receiver's TLS client key, whether that is the separate key or the SP key pair it falls back to. Sharing a key would let anything holding one credential act as the other, and revoking one would revoke both. The error names both keys. [docs/remote-pep.md](docs/remote-pep.md#credentials) has the details.

### Install-time only

| Credential | Where it comes from | Used for |
|---|---|---|
| `ADMIN_API_CLIENT_SECRET` (or `STS_ADMIN_API_CLIENT_SECRET`) | The environment, passed to `docker run` as `-e NAME`. It is never written to a file and never printed | The client secret of iya-sts's `sts-api-client`. The script mints client-credentials tokens with it (HTTP Basic at `/oauth2/token`, `resource` `<base>/admin-api`) carrying `admin:read admin:write` for every management call |
| A second token, `admin:read admin:security` | Minted from the same secret, only for defining the realm's custom attribute `attr1` (`/admin-api/policies/define-person-attribute`) and used for that call alone | iya-sts seeds `sts-api-client` in SECURITY_ADMIN. When that role was taken away, the definition is refused, and the script says what a Security Administrator adds on the console |
| The one-time password for the SSF certificate's key | Generated by the script for each issue | It encrypts the key iya-sts hands back. The script opens the key with it once and discards it |

The demo itself needs none of these at run time.

### Trust material

| Material | Where | Verifies |
|---|---|---|
| iya-sts's TLS listener CA chain | `idpCa` → `demo/generated/idp-ca.pem`, written by the install script from `GET /tls/server-certificate` (else the handshake's chain), trust on first use; built into the demo image | iya-sts's TLS certificate on every call the library makes: the metadata fetch, artifact resolution, the Shared Signals receiver, and the PEP (`pep.tlsCa` defaults to `idpCa`). Compare the printed anchor with the Root CA on iya-sts's PKI page |
| IdP metadata | `idpMetadata` → `demo/generated/idp-metadata.xml`, fetched by the install script | Its signing certificates verify the Response and assertion signatures. It names the SSO and artifact-resolution endpoints |
| The transmitter's JWKS | Fetched by the receiver from `jwks_uri` in `/.well-known/ssf-configuration` | The signature of every Security Event Token, `pep-policies-changed` included |
| The realm's TLS client CA | Held by iya-sts | iya-sts checks the receiver's `ssf-client.crt` against it. The demo keeps no copy |

### Development and product iya-sts

- **The SAML key pair and the PEP's credential are the same in both modes.** Registration by metadata, issue-pep-credential and the DPoP-bound token do not change with the mode.
- **Shared Signals.** A TLS client certificate the realm issued is checked in both modes. iya-sts maps it to the application, requires that the application still holds it, and applies the same scope rules. HTTP Basic at `/ssf/*` differs by mode: development mode accepts any password except the reserved `invalid`, and product mode verifies it. The demo does not use Basic.
- **Client-credential tokens.** In product mode (RFC 9700) a client's token subject is `urn:sts:client:<client_id>` rather than the bare client_id. iya-sts accounts for this when it finds a stream's owner, and nothing in the demo depends on it.
- **The truststore.** An outside or self-signed certificate is trusted only through an anchor in the process-wide client-certificate truststore and a copy stored on one entry (iya-sts #1061). That trust reaches every realm on the port. The realm-issued certificate needs neither, which is why the install script stopped adding them.

## Tests

```bash
docker build --target test .
```

The suite runs in a container: `cargo test`, then `cargo test --all-features` (the embedded PEP). It includes the demo's own tests (`src/bin/demo.rs`) and the install script's (`src/configure_test.rs`, which runs the script's functions with fakes under `python3`).

**AuthZEN cases (the embedded PEP).** `src/authzen/cases.json` is this library's own table: catalogue rows, policies (`src/authzen/*.alfa`, given to iya-sts, and `*.xml`, what iya-sts stored for them), a directory person, and 45 cases, each a `SamlLogin`, an `Access` and the answer the host must see (Permit with its obligations, Deny or Unavailable). `src/authzen_test.rs` runs them in the suite through a `local` ServiceProvider against a stub PDP. `IYA_STS_IMAGE=<image> python3 scripts/live_authzen.py` runs them live: it registers this SP on a fresh iya-sts, provisions a `central` and a `local` PEP (each its own key, bound to the SP), the rows and the policies, and requires every case to answer the same in both modes and as the table says. On 2026-11-24 all 45 answered the same in both modes and as the table says (see [docs/remote-pep.md](docs/remote-pep.md#testing-central-against-local)).

**The demo's protected pages.** `src/bin/demo.rs`'s `protected_pages` tests (feature `local`) send requests through the demo's own router (`route()`) to `GET /attribute-protected` and `/orders/42`, decided by a `local` PEP that holds the demo application's own policy: `src/authzen/demo-orders.xml`, the XACML iya-sts stores for the install script's `orders_policy()` ALFA (the live `--pep` run checks it still is, and `--write-xml` rewrites it from iya-sts). A stub iya-sts in the test serves the PEP's token, registration, catalogue (the `subject.acr` row), the policy pull and the PIP, which answers `attr1` per person (the assertion never carries it). They check: a person with `attr1=abc123` and an AuthnContextClassRef gets 200 on both pages, and `attr1` came from the PIP; `attr1=not-abc123`, and no `attr1` at all, get 403 on `/attribute-protected` (and 200 on `/orders/42`); `POST` (and `DELETE`) `/orders/42` is 403; a sign-in without an AuthnContextClassRef gets 403 on `/orders/42`; signed out (or after Sign out) is 401 on both; a PEP that holds no policy (the pull fails) is 403 on both with "No decision". Every status is compared with the decision's `http_status()` as well as the expected number, and each page's text is checked. The App now holds its service provider (`App::sp`, built on first use as before) instead of a process-wide static, so a test can hand it one.

Signatures and decryption are real (RSA, exclusive XML canonicalization). The stub identity provider is in the test files. No live iya-sts. Keys are generated in the test.

`python3 scripts/live_iya_sts.py` is the live half. It builds this demo image, starts the latest main branch of iya-sts in memory mode with persistence and clustering off when `IYA_STS_URL` is unset (`IYA_STS_IMAGE` uses an image already built), copies the checkout (without `demo/generated`) to a scratch build context, runs `scripts/configure_iya_sts.py` inside the demo image there (which writes the trust chain where `idpCa` names it), builds the demo image again so it carries that chain, checks the image's copy matches, runs the demo with only the key pair and the IdP metadata mounted, signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. It needs only Docker and the host's standard-library `python3`; Cargo never runs on the host. No script prints a password or secret, or a URL (trace lines carry fixed labels). Secrets reach `docker run` as `-e NAME`, the value in the child's environment. A generated test-user password goes to `demo/generated/<user>.password` (created 0600) and only that path is printed. Every `ssl` context in `scripts/` sets TLS 1.2 as the minimum. Its ports are 18518 (iya-sts) and 18618 (the demo), replaced by `LIVE_STS_PORT` and `LIVE_DEMO_PORT`; it never binds 3000, 8081, or 18481 to 18495. With `--pep` (`IYA_STS_IMAGE` with #2026–#2028) it also sets up the embedded PEP through the install script and, in both modes, checks `GET /orders/42` 200 and `POST` 403 and `GET /attribute-protected` 200 for the test user (`attr1=abc123`) and 403 for a second user, `saml-demo-denied`, whom it creates after the install script defines `attr1` and gives `attr1=not-abc123` (`/admin-api/users/set-attribute`); that user signs in with a client of their own, also reads `/orders/42` (200), and signs out. The result JSON carries both statuses under `pep.<mode>.attributeProtected`. On 2026-11-25 against `iya-sts:local` (iya-sts feature/2028) every check passed, the policy flip took 1.1 s by event, and `demo-orders.xml` matched what iya-sts stored. The nightly workflow (`.github/workflows/nightly.yml`, 07:10 UTC) runs the unit suite and `live_iya_sts.py` once every 24 hours. Push CI stays the unit suite.

**A real browser.** `IYA_STS_IMAGE=<image> python3 scripts/live_ui.py` provisions the same way (a fresh iya-sts `iya-sts-ui-saml2-sp-rust` on 18519, the demo `saml2-sp-rust-ui-demo` on 18619, `LIVE_UI_STS_PORT` / `LIVE_UI_DEMO_PORT`; the install script with `--pep local`; both users), then runs `scripts/ui_browser.py` in Playwright's official image (`mcr.microsoft.com/playwright/python:v1.49.0-noble`, `PLAYWRIGHT_IMAGE`, with the `playwright` package added in a derived image built once; nothing is installed on the host) on the host network. Headless Chromium opens the demo, clicks Sign in, follows the SAML redirect to iya-sts's sign-in page, types the username and password and presses Sign in, returns through the POST binding (the ACS answers 303), and opens `/attribute-protected` and `/orders/42` by address and by the top bar's links, checking each page response's status and visible text: 200 and 200. It signs out from the user menu (then `/attribute-protected` is 401), clicks Sign in again, is signed straight back in by iya-sts's lingering session, so uses **Sign in with another account** (ForceAuthn) and signs in as `saml-demo-denied`: `/attribute-protected` 403, `GET /orders/42` 200, and `POST /orders/42` 403 both by `page.request` with the browser's cookies and by `fetch()` from the page. Playwright's request sender leaves out a Secure cookie on plain http, which the browser itself sends on loopback, so `page.request` is given the browser's cookies for the demo's host explicitly. Screenshots go to `LIVE_UI_OUT` (else a new scratch directory), never into the checkout; the JSON summary is printed last and any mismatch exits 1. The browser does not verify the throwaway iya-sts's certificate (the demo does, with the saved chain). On 2026-11-25 against `iya-sts:local`: 16 of 16 checks passed.

## Demo

`docker compose up --build`. `GET /healthz` is `200` with body `ok` and does not dial an identity provider. Pages: sign-in, `/login` (redirect or POST form), `/saml/acs`, and logout. `GET /live-status` is JSON: `signedIn` (true when any local session exists), `subject` (the person's username, as the page names them), the receiver state, and the Shared Signals events this process has accepted (`type` and `jti` only). No assertions. A `session-revoked` event ends only the sessions it is about: the receiver ends those whose IdP session, person or email matches, and when the event names an IdP session the demo does not hold (the assertion SessionIndex is not always the CAEP session id) the demo ends the local sessions of the event's person or email address, never anybody else's. The demo serves requests on a fixed pool of 16 threads with a queue of 64 accepted connections; beyond that a connection is answered 503 at once, so a slow or idle client holds one worker (for at most the 20 s read timeout) and every other user is still served. Sessions are per browser (the `sid` cookie); the CAEP & RISC events tab shows every received event to every signed-in user, by design. Loopback entityID and assertion-consumer URLs follow `PORT` (default 3000). Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL. `demo/saml.json` uses `file:` placeholders and omits `signals`. Do not commit `demo/generated/`.

`scripts/configure_iya_sts.py` is standard-library Python. A key pair it generates is named `CN=saml2-sp-rust demo SP, O=saml2-sp` with the entityID as a subjectAltName URI (`saml2-sp generate-keys --cn … --entity-id …`; without `--cn` the CLI uses `saml2-sp service provider`), so it is recognisable in iya-sts's console; `--new-sp-keys` replaces an existing pair (and registers the new metadata). With Shared Signals on, it has the realm issue the application a TLS client certificate (`/admin-api/applications/issue-tls-client-certificate`, EC P-256) for the receiver: `demo/generated/ssf-client.key` (0600, decrypted with `openssl` from the one-time encrypted PEM, never printed) and `demo/generated/ssf-client.crt` (leaf and chain), named in `ssf.clientKey` / `ssf.clientCertificate`. iya-sts accepts it at `/ssf/*` as the application (SSF_MANAGE). A certificate the realm still lists for the application is kept on later runs. It no longer adds the SP certificate to iya-sts's process-wide client-certificate truststore, and removes the anchor and stored copy earlier runs added once the new certificate is in place. It calls the `saml2-sp` binary on `PATH` (the demo image has one) for keys, metadata, and the identity-provider summary, and falls back to `cargo run --bin saml2-sp`. In the image: `docker run --rm --network host -v "$PWD/demo:/app/demo" -e ADMIN_API_CLIENT_SECRET -e IYA_STS_URL saml2-sp-rust-demo python3 scripts/configure_iya_sts.py`. The container `PORT` wins over the shell `PORT`.

## iya-sts trust chain (`idpCa`)

`idpCa` names iya-sts's TLS listener CA trust chain; in `demo/saml.json` it is `file:generated/idp-ca.pem` (relative to `demo/`). The library adds every certificate in that file to its trust store, so a whole chain works and OpenSSL ends the path at the self-signed Root. The library reads it for the metadata fetch, artifact resolution, and the Shared Signals receiver.

`scripts/configure_iya_sts.py` writes it on every run: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain the TLS handshake presents when that endpoint is missing. It prints the path, the trust anchor's subject, and its SHA-256; compare the anchor with the Root CA on iya-sts's Server configuration, PKI page. The fetch itself is not verified (trust on first use).

**Plain http.** Identity-provider metadata from a URL, artifact resolution and every Shared Signals transmitter call use https. A plain `http://` URL is refused before any connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`), because metadata carries the signing keys, an `ArtifactResolve` returns the assertion, and Shared Signals carry SETs and the bearer token. A redirect gets the same check. A URL with userinfo is never loopback, and a URL (or redirect target) holding whitespace or a control character is refused outright, so no two parsers can disagree about its host. The `SamlError` keeps the fetch's code (`metadata`, `artifact`, `ssf`) and its message names the scheme and host only. There is no opt-out, as in saml2-sp-nodejs, saml2-sp-go, saml2-sp-c and saml2-sp-java. The SP's own entityID and ACS URL may stay http: they are never fetched.

The demo image build copies that file in: `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated/` (keys and metadata stay out), and `COPY demo demo` puts it at `/app/demo/generated/idp-ca.pem`, where `idpCa` names it. A build with no chain file yet (a fresh clone, CI) still succeeds and carries none. Run the install script, then build the image; after running it against a different iya-sts, rebuild (`docker compose up --build`). Compose also mounts `demo/generated`, which holds the same file.
