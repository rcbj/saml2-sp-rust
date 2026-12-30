---
title: Session and replay state security
---

# Session and replay state security

This library keeps no OAuth tokens. It keeps two kinds of state in the process. The **replay cache** holds the SAML assertions it has accepted, until they expire. The Shared Signals receiver's **session index** records which local session belongs to which person, email address and identity provider session. The application's own session (a cookie, a server-side store) belongs to the application. Everything below is in `src/token_cache.rs`, the replay cache and the session index. `token_cache.rs` is the same file in the four Rust client libraries (oidc-caep-risc-rust, gnap-caep-risc-rust, saml2-sp-rust, wsfed-caep-rust).

**A fresh install needs nothing new.** With only the required configuration, the library works as it did before. It needs no key, no external store, no KMS and no Shared Signals transmitter.

## Defaults

| Feature | Default | How to change it |
|---|---|---|
| Session index sealed in memory | **On**: every record is AES-256-GCM under a random key generated for the index and held only in memory | Nothing to set |
| Hashed keys | **On**: records are found by HMACs of the local session id, person, email and identity provider session. The replay cache keys assertions by an HMAC of the assertion id | Nothing to set |
| Lifetimes | Unchanged: a record's `expires_at`, an assertion's `NotOnOrAfter`, checked at read | As before |
| Size bounds | Past the bound an expired record goes first, then the oldest, and a full replay cache refuses a new assertion | `MemorySessionIndex::new(max)`, `MemoryReplayCache::new(max)` |
| Compare-and-set | **On**: concurrent takers of one record get it once, and index updates do not lose members | Nothing to set |
| Redaction in `Debug` | **On**: the local session id (the application's session handle) prints `[redacted]`, and no key is ever printed | Nothing to set |
| Wiping keys and plaintext buffers (`zeroize`) | **On** | Nothing to set |
| Ending sessions on Shared Signals events | **On once the application builds a receiver**. Without a receiver nothing changes | `end_on` |
| Key providers for a shared store (`StaticKeyProvider`, `CacheKeyProvider`) | **Off**. They are exported for an application that seals state of its own | Opt-in |
| Process hardening (no core dumps, locked memory) | **Off** | `token_cache::hardening::disable_core_dumps()`, `lock_memory()` |

## Sealed entries

An entry is `{"v":1,"kid","nonce","ct","m"}`, AES-256-GCM from RustCrypto `aes-gcm`, with a fresh 12-byte nonce per write. It also carries `m`, a sign-in marker: a digest of the entry's write-once generation, kept when the entry is touched or re-sealed and new when it is written again. It is not a secret and is never trusted for a read. The additional authenticated data is `iya-token-cache/v1`, the namespace (`saml2-sp/sessions`), the hashed slot and the `kid`, each length-prefixed. An entry that is malformed or fails authentication is deleted and treated as absent. An entry whose key is not available is a miss and is kept. The index's API is unchanged. `sealed_entries()` returns the stored text, for a test that checks that nothing is held in the clear.

## Shared Signals

`default_ending_events()` ends the local sessions of the person an event names, and the receiver calls `on_end` for them:

| Event | What ends |
|---|---|
| CAEP `session-revoked` | The identity provider session it names (only the person's, when it names the person too). Otherwise every session of the person |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | Every session of the person |

An application that wants `credential-change`, `token-claims-change` or `identifier-changed` to end sessions as well adds them to `end_on`. The default list is unchanged, so an upgrade ends nothing it did not end before. The session index has no idle timeout. A record ends at its own expiry, as before.

## State of the application's own

An application that keeps its sessions in a store several processes share can use the same building blocks. `SealedCache` takes a `CacheBackend`: `MemoryBackend`, or your Redis or SQL store with an optional `compare_and_set`. It also takes a `CacheKeyProvider`: `MemoryKeyProvider`, `StaticKeyProvider` for several processes with rotation by `kid`, or your KMS. `by_id` answers `Ok(None)` for an unknown `kid` and `Err` when the KMS is down. Either is a miss that keeps the entry; only a malformed or unauthenticated entry is deleted. Each entry carries a random generation, and the version a read reports combines it with your store's version. So a compare-and-set cannot land on an entry that was deleted and created again, even in a store whose versions restart at 1. `Lifetimes` sets the idle and absolute limits (24 hours and 30 days by default, `0` for off). This crate never depends on a KMS or store SDK.


## Indexes, bounds and versions

- An index list (person, session or grant to entries) is never read as empty, and never overwritten, while its key is unavailable. The operation reports `KeyUnavailable` instead.
- An entry is listed in its indexes before it is written. A listed member whose entry does not exist yet is not pruned for 60 seconds. So a failure part-way leaves a listed entry that does not exist, never a stored entry that an event cannot find.
- At the size bound, an entry past its expiry goes first, then the oldest-written. The choice is made from plaintext, identifier-free metadata, without opening any entry. A sealed index removes an entry together with its index rows, and a live entry's index row is never dropped to make room.
- Versions are below 2^53, so they survive JSON, and they are never reused.
- Base64url is canonical: a padded or otherwise non-canonical envelope is malformed.
- An account-wide event that names `{user, session}` ends every session of the person. Only CAEP `session-revoked` is narrowed to the session it names. An account-wide event that names only a session ends every session at that provider session and every session of the people who own one there.
- A SET ends only sessions signed in at or before min(its `iat`, its arrival) plus 60 seconds, so a late SET does not end a newer sign-in. The sign-in time is kept when a session is tracked again or refreshed, and is sealed with the record; a session whose sign-in time is unknown counts as covered. An `iat` that is not a finite, positive time is treated as absent (the arrival is used). A bare opaque subject is the person's `sub`.

## Accepted limits

- **Seals per key.** Every write is AES-256-GCM under a fresh random 96-bit nonce, which is safe for about 2^32 seals under one key. A sign-in's last-used time is written back at most once a minute (`LAST_USED_WRITE_INTERVAL_MS`), so a busy store shared under one `StaticKeyProvider` key re-seals every active entry each minute. Rotate `current()` (put a new key first) well before a key has sealed 2^32 entries; the process key of the default provider lives only as long as the process.
- **Replay of an old envelope.** Someone who can write to the store can put back an envelope it read earlier, and it opens, because it was sealed under a key still read: the AEAD binds an envelope to its namespace, slot and key, not to a moment. That can bring a removed session back. It is bounded by the absolute lifetime, which is sealed inside the envelope and checked at every read. Protect write access to the store; this is an accepted limit of the design.

## Wiping

Keys are `Zeroizing<[u8; 32]>`, and every sealed plaintext is `Zeroizing` too. The hardening helpers are opt-in, and the library never calls them.
