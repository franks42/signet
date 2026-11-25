# Changelog

## 0.11.0 (unreleased)

### Changed (breaking)

- **libsodium is the default backend** (was JCA). One crypto
  implementation on every platform, secrets in guarded memory by default.
  nacljc 0.6.0 is now a regular dependency. Needs libsodium >= 1.0.19 and,
  on the JVM, JDK 25+. **No silent fallback:** without libsodium, loading
  `signet.impl` fails with an error that names the cause and the opt-in;
  JCA only on explicit request (`-Dsignet.backend=jca`,
  `SIGNET_BACKEND=jca`; the `:jca` alias in deps.edn). An empty
  `SIGNET_BACKEND` now counts as unset. secp256k1 stays on BouncyCastle.
  `bb test:fail-closed` checks the refusal; CI runs it on macOS and Linux.

- **Providers offer operations instead of lending material** (docs/12
  phase 0). `signet.vault/Provider` gains `-sign`, `-x25519-dh`, `-hkdf`,
  `-aead-encrypt`, `-aead-decrypt`, `-argon2id` and `-wrap`; a key's
  material never leaves the provider except through `-export`, and secret
  results (DH outputs, derived keys) are returned as material the caller
  adopts or destroys. `-with-material` moved to a separate `Lending`
  protocol; the new `lending-provider` builds every operation from it, and
  the `:memory` and `:sodium` providers are built that way. So a provider
  that cannot lend (a hardware token, an agent) implements the operations
  only. Every crypto path in signet now runs operations:
  `test/signet/operations_test.clj` runs signing, box, shared keys, Noise
  sessions, password keys and vault files on a provider without `Lending`.
  No behavior change otherwise (full suite and backend parity unchanged).
- **Secret results stay in the provider.** `-x25519-dh`, `-hkdf`,
  `-argon2id` and the new `-unwrap` write their result into a new entry
  the caller names and return nothing; new `-hmac`, `-move!` and
  `-public-key`. The vault keeps such results as hidden temporary entries
  (`vault/temp-entry-count`), and box, shared keys, sessions, password keys
  and vault files chain operations on them instead of holding key bytes.
  Internal API: `derive!`, `hmac`, `argon2id!`, `promote!`,
  `adopt-temp!`, `destroy-temp!`, `unwrap-internal!`, `unwrap-key!`,
  `internal-handle` replace `hkdf-material`, `temp-hkdf`,
  `internal-hkdf`, `argon2id-material`, `adopt-symmetric!`,
  `adopt-shared!`, `adopt-internal!`; `x25519-dh` returns a temporary
  entry's handle; `snapshot` takes a key handle, `restore!` an unwrap!
  callback. Wire formats unchanged (full suite, Noise vectors, parity).
- `vault/with-material` is `^:no-doc` (white-box tests only) and throws
  `:signet.vault/not-lending` for a provider without `Lending`. The internal
  `with-temp-material` and `with-internal` are replaced by operations
  (`hkdf-material`, `temp-hkdf`, `internal-hkdf`, `internal-wrap`);
  `snapshot` takes wrap parameters instead of a wrapping function.

### Dependencies

- clojure 1.12.6 → 1.12.7, BouncyCastle (bcprov-jdk18on) 1.86 → 1.87;
  build: tools.build 0.10.6 → 0.10.14, deps-deploy 0.2.2 → 0.2.5.

## 0.10.0 (2026-09-28)

### Added

- **`signet.password`: password-derived keys as vault handles** (docs/10,
  slice 1). `password-key!` runs Argon2id (presets `:interactive`,
  `:moderate` (default), `:sensitive`, or `{:opslimit :memlimit}`) on a
  password given as bytes, which is wiped; the key stays in the vault
  (under `:sodium`, in guarded memory, the password too). `seal` / `open`
  as in `signet.shared` (per-message HKDF key, key commitment, cedn header
  as AAD, optional `:aad`); the sealed value carries the salt and cost, so
  `open` also takes the password itself. `open` never throws
  (`:wrong-password`, `:wrong-key`, `:authentication-failed`,
  `:aad-mismatch`, …). The libsodium backend only: on JCA it throws
  `:signet.impl/unsupported` (after wiping the password).
- **`signet.vault.file`: vault files and password unlocking** (docs/10,
  slice 2). `create!` gives a vault a file protected by a password and
  saves it; `open!` registers a vault from its file, locked; `unlock!`
  loads it, `lock!` destroys every secret in it (refusing to drop unsaved
  changes unless `{:discard-changes? true}`), `save!` writes it
  (atomically, mode 0600), or `{:auto-save true}` saves after every
  change. `change-password!` rewraps the master key. The recovery key is
  optional and off by default: `add-recovery-key!` returns it once as
  `SIGNET-RK1-…` bytes (Crockford base32 with a checksum that catches
  typos), `unlock-with-recovery-key!`, then `reset-password!`;
  `remove-recovery-key!` revokes it. `status` reports the file's state.
  Only ciphertext is on disk, including which keys the vault holds; under
  `:sodium` every secret on the way stays in guarded memory (nacljc
  `wrap-secret` / `unwrap-secret`). Saved: identity keys, the public side,
  the default signing key. Not saved: shared and password keys, sessions.
- **Auto-lock for vault files** (docs/11, part 1): `:idle-timeout` (ms
  without a key use; session messages and writes count as use) and
  `:max-unlocked` (ms after unlocking) on `create!` and `open!`. Every
  key use checks first, and a daemon timer thread locks a vault nobody
  uses, so its keys do not stay in memory. `:on-dirty` decides what
  happens to unsaved changes: `:save` (default), `:discard`,
  `:stay-unlocked`; `:on-lock` is called with the reason. `status`
  reports `:locks-in`.
- **Passwords as nacljc secrets** (docs/11, part 2): every function that
  takes a password (`password-key!`, `open`, `create!`, `unlock!`,
  `change-password!`, `reset-password!`, `unlock-with-recovery-key!`) also
  takes a nacljc secret, such as `nacljc.tty/read-password` returns, so
  a typed password never touches the heap. Passwords are consumed: an
  array is wiped, a secret destroyed, also when refused. The `:memory`
  provider exports a secret it is given (it keeps keys on the heap by
  design) and destroys it.
- **Password handles** (docs/11, part 2): `vault/import-password!`
  moves a password (bytes or a nacljc secret, consumed) into the vault
  and returns a handle that every password-taking function accepts, so
  code passes the password on without holding it (ask once, unlock
  several vaults). One use by default (destroyed after it); `{:uses n}`
  or `{:keep true}` are explicit choices, since a kept password can
  unlock again without the user. Uses are claimed atomically; `lock!`
  destroys password handles with everything else.
- `signet.vault`: a locked vault file throws `:signet.vault/vault-locked`
  for using its keys and for generating, importing or registering keys.
  The `Provider` protocol gains `-generate-secret!` (breaking for custom
  providers).
- `signet.impl`: `argon2id`, `argon2id-limits`, `wrap-material`,
  `unwrap-material` (22 functions).

### Changed

- nacljc 0.6.0 for the `:sodium` backend (Argon2id, key wrapping; `nacljc.tty` for terminal password input).

### Fixed

- **Destroying a key while another thread used it** (docs/11, part 1).
  Under `:sodium`, `destroy!`, `unregister-vault!`, session cleanup or a
  vault lock racing an operation on the same key could free the key under
  the operation (which then failed), or, when nacljc refused to free a
  secret in use, forget it without freeing it: a live key left in guarded
  memory until the process ended. Each vault now has a gate (a
  read/write lock): operations run in parallel, and a destroy waits for
  the ones in flight. A destroy from inside an operation on the same
  vault throws `:signet.vault/destroy-inside-operation` instead of
  deadlocking. The `:sodium` provider also frees a secret before
  forgetting it. Tests: `test/signet/concurrency_test.clj`, failing
  before the fix, each guard injection-checked.

### Changed (breaking)

- **`chain/verify`'s `:error` is a keyword** (review finding 11), with
  details beside it: `:invalid-block` (`:block`, `:cause` from
  `verify-edn`), `:signer-mismatch` (`:block`, `:expected`, `:got`),
  `:prev-sig-mismatch` (`:block`), `:external-signature-invalid`
  (`:block`), `:invalid-proof`, `:unexpected-root`, `:malformed`; plus a
  readable `:message`. Before, `:error` was an English string. Code that
  read the string must switch to the keyword.
- **`chain/verify`'s `:blocks` has one shape:** the messages of the blocks
  verified, on success (as before) and on failure (before, full
  `verify-edn` results).
- **A malformed token** (not a `:signet/chain` map with a non-empty vector
  of blocks) is `:malformed` up front.
- **`verify-edn` checks `:type`** (review finding 12): anything but
  `:signet/signed` is `{:valid? false :error :not-signed}`. `sign-edn` has
  always set it. The tag is outside the signed bytes: checked, not
  authenticated.

### Documentation

- Noise KK: handshake message 1 can be replayed and has weaker forward
  secrecy (docs/05, the `write-message!` docstring, README).
- README: "Deployment hardening", pointing to nacljc's opt-in
  `nacljc.process`, and a note on `NACLJC_LIBSODIUM`.

## 0.9.4 (2026-09-26)

Fixes from a review of signet (`docs/review-devin-20260926.md`), at the
seams between the vault, shared keys, key records and the two backends.
Each fix has a regression test (`test/signet/seams_test.clj`) shown to
fail before it.

### Fixed

- **`unbox` rejected valid boxes when the vault held a shared key.**
  `vault/handles` lists shared keys, and unbox tried them as recipients: in
  about half of all runs (depending on hash-set order) a correct box came
  back `{:valid? false :error :malformed}`. Box and unbox now consider
  identity keys only (Ed25519, X25519). `vault/x25519-dh` and
  `vault/public-key` throw `:signet.vault/wrong-algorithm` for a shared
  key, and so does `box` with a shared-key handle as sender. New
  `vault/identity-key?`. Since 0.8.0.
- **`(chain/close sealed-token content)`** threw a raw
  `ArrayStoreException`; it now throws `::sealed`, like `(close token)`.
- **Closing an exported token left its key alive.** `export-token` copies
  the proof's seed out; `close` of that sendable token destroyed nothing,
  so the vault's copy could still extend the "sealed" chain. `close` now
  destroys the vault's copy of that key (in every vault) and wipes the
  seed array.
- **The backends disagreed on invalid Ed25519 public keys.** The JCA
  backend now validates points as libsodium does (on the curve, not small
  order, in the prime-order subgroup); before, it threw
  `ArithmeticException` for y = 1 and accepted other invalid points. Both
  throw `:signet.impl/invalid-public-key`, and low-order X25519 is
  `:signet.impl/low-order-point` on both. A parity check covers 455
  inputs.
- **`key/kid->public-key`** accepted malformed kids (a 5-byte key, say)
  that `lookup` refused; one parser now, throwing `::malformed-kid`.
- **`sign/verify`** accepts a vault handle.
- **Typed errors** for wrong key types at public entry points:
  `session/initiator`/`responder` (`::bad-key-type`, e.g. a secp256k1
  peer), `shared/shared-key!` and `vault/register-public-key!`.
- **`key/register!`** of a secp256k1 private-only key silently stored
  nothing; it throws `::no-kid`.
- **JCA `hkdf-sha-256`** refuses lengths beyond 8160 bytes (RFC 5869);
  `:signet.impl/bad-length`.
- **Sessions** pass the vault's own errors (`::destroyed-key`,
  `::unknown-vault`) through, instead of reporting them as
  `::authentication-failed`.
- A session entry is recorded only after the provider accepted it.
- The verify CLI (`signet.cli.verify`): a flag without a value is a usage
  error.

### Changed

- `unbox`'s `:from` accepts key records and handles, not only kids.
- `bb release-check` requires a dated `## X.Y.Z (YYYY-MM-DD)` heading.
- uuidv7 0.7.3 (CLI fixes only; the library is unchanged).
- Docstrings: `chain/close` (the sendable form), `extend-chain` (the old
  proof stays usable), `create-third-party-block` (impure with a handle).

### Deferred to 0.10.0

- `chain/verify` errors as keywords and a uniform `:blocks` shape
  (a breaking change for consumers that read the strings).
- `verify-edn` rejecting a wrong `:type` early.

## 0.9.3 (2026-09-26)

### Changed

- **nacljc 0.3.2** (fixes from a review of nacljc):
  - X-Wing operations wipe 64 KiB of stack instead of 16 KiB, and
    X-Wing encapsulation now wipes at all.
  - `with-secret` keeps the body's exception when destroying the secret
    also fails.
- **Every function states its purity and errors**, public and private, in
  the fixed wording of the naming convention: `Pure.`, `Impure: <what it
  reads or writes>`, and `Throws ex-info {:type ::x} when …`. Functions
  that take a key record or a handle say which one reads the vault.
  Docstrings only, except as follows.
- `encoding/hex->bytes`: the odd-length error now carries
  `{:type :signet.encoding/bad-hex}`.
- Private helpers renamed to the convention (`!` only for writes):
  `ssh/bad-key!` is `throw-bad-key`, `shared/meta!` is `checked-meta`.

## 0.9.2 (2026-09-26)

### Changed

- **cedn 1.6.1** (fixes from a review of canonical-edn):
  - `#inst` values, and so signed envelopes' timestamps, no longer depend
    on the JVM's default locale. Before, under a locale with non-Latin
    digits (for example `ar-EG`), cedn wrote `#inst` digits in that script,
    so signatures made on such a machine verified nowhere else.
  - `java.sql.Date`/`Time` in a payload now fail with cedn's
    `:cedn/unsupported-type` instead of a raw exception.
  - Canonical bytes are otherwise unchanged for signet (JVM and bb): the
    other byte fix in 1.6.1 is ClojureScript-only.

## 0.9.1 (2026-09-25)

### Changed

- **nacljc 0.3.1:** after every operation that reads a secret (all vault
  operations under the `:sodium` provider), the stack the C code used is
  wiped with `sodium_stackzero`, as libsodium's memory docs recommend.
  About 0.2 µs per operation. No API change.

## 0.9.0 (2026-09-25)

Sessions on vault handles (`docs/08-sessions-on-handles-plan.md`).

### Changed

- **`signet.session` keeps its secrets in the vault.** The chaining key,
  handshake key, transport keys and ephemerals are vault session entries,
  in the vault of the local static key; a state holds only handles and
  public values, so printing it shows nothing secret. Under the `:sodium`
  provider they stay in libsodium's guarded memory.
- **`initiator` / `responder` take a vault handle** as the local static
  key, and the peer as a public key or a kid (`::unknown-peer` if it cannot
  be resolved). Key records still work, deprecated; their session secrets
  go to the `:vault` option's vault (default `:default`).
- Each successful `write-message!` / `read-message!` destroys the secrets
  only the consumed state needed; a failed or racing call destroys what it
  created, so a forged message leaves nothing behind.
- State keys renamed: `:local-static`, `:local-ephemeral`.
- `initiator` / `responder` draw a random session id (documented as
  impure: a read of the random generator).
- nacljc 0.3.0 (`secret-split`, secret HKDF salt).

### Added

- **`session/close!`:** destroys every secret of a session from any of its
  states (even the first); any later use throws `::session-closed`.
- **`session/with-conclave`:** closes the session when the block exits,
  also on an exception. A clj-kondo `lint-as` export ships with the jar.
- **`vault/session-entry-count`:** how many session secrets a vault holds,
  to monitor sessions that were never closed.
- Internal: vault session entries (never on the public side, never in
  `handles`, not exportable: `::not-exportable`), `impl/split-material`.
- The `:sodium` provider moves byte material it adopts into guarded
  memory, so it only ever holds secrets.
- **`ssh/import-keypair!`:** imports an OpenSSH Ed25519 private key file
  into a vault and returns a handle; the seed must give the file's public
  key (`:public-key-mismatch` otherwise).

### Deprecated (decision 17)

Secret-carrying key records are deprecated in favour of vault handles.
Nothing is removed; the functions below carry `^{:deprecated "0.9.0"}`
(clj-kondo warns) and a docstring pointer to the replacement:

- `key/signing-keypair`, `key/signing-keypair!` → `vault/generate-signing-key!`
  / `vault/import-signing-key!` (secp256k1 has no vault equivalent yet)
- `key/encryption-keypair`, `key/encryption-keypair!` →
  `vault/generate-encryption-key!` / `vault/import-encryption-key!`
- `key/signing-private-key`, `key/encryption-private-key`,
  `key/private-key` → a vault handle
- `key/raw-shared-secret` → `signet.shared/shared-key!`
- `ssh/read-private-key`, `ssh/load-keypair`, `ssh/load-keypair!` →
  `ssh/import-keypair!`

Key-record inputs to sign, box, chain and session keep working.
Public-key records and functions are not deprecated.

### Fixed

- **`signet.session` is now wire-compatible with Noise.** The handshake
  mixed the prologue into the transcript hash after the static public
  keys; the Noise spec (§5.3) mixes it first. Handshake messages
  therefore matched no other `Noise_KK_25519_ChaChaPoly_SHA256`
  implementation. **Breaking:** a 0.9.0 peer cannot complete a handshake
  with a 0.8.0 or earlier peer (the first message fails authentication).
  Transport messages were not affected.

### Added

- Known-answer tests against the published Noise_KK vectors of cacophony
  and snow (`test/signet/noise_vectors_test.clj`), on every backend.

## 0.8.0 (2026-09-24)

Secrets by reference: code holds vault handles, never secret bytes
(`docs/07-secret-handles-design.md`, decisions 7–16).

### Added

- **`signet.vault`:**
  - `KeyHandle` records naming a key and its vault; a vault registry with
    `:default`.
  - Two sides indexed by one kid: `lookup` and `register-public-key!`,
    `handle` and `handles`.
  - Keys born in the vault: `generate-signing-key!`,
    `generate-encryption-key!`.
  - `import-signing-key!` and `import-encryption-key!` (they wipe the
    caller's array); `export-secret` (requires
    `{:i-understand :exposes-secret}`); `destroy!`.
  - `sign`, `public-key`, `algorithm`.
  - The default identity: `default-signing-key`,
    `set-default-signing-key!`, `ensure-default-signing-key!` (race-safe).
- **Providers:** `:memory` (heap, inside the vault, lent copies wiped) and
  `:sodium` (`signet.vault.sodium`, on nacljc 0.2.0 secrets in libsodium
  guarded memory; derived secrets stay there). `default-provider` picks
  `:sodium` on the libsodium backend.
- **Handles everywhere:** `sign/sign` and `sign-edn` take handles. `box`
  takes a handle sender; `unbox` takes a handle, a set of handles, or a
  vault id. `chain/extend` takes a handle root.
- **Chains:** an open token's `:proof` is a vault handle;
  `chain/export-token` (sendable form, needs the acknowledgement),
  `chain/import-token!` (refuses a mismatched proof), `chain/discard!`;
  `close` destroys the proof.
- **`signet.shared`:**
  - `shared-key!`: both parties derive the same key and kid with no
    exchange.
  - `seal` and `open`: directional, key-committing, with a per-message salt.
  - `mac` and `verify-mac?`: directional.

### Changed (breaking)

- The default identity is the vault's. Removed:
  `key/set-default-signing-keypair!`, `key/set-default-encryption-keypair!`,
  `key/default-signing-keypair`, `key/default-encryption-keypair`,
  `key/clear-defaults!`, `key/ensure-default-signing-keypair!`.
  `sign/sign-edn!` and key-less `chain/extend` use
  `vault/ensure-default-signing-key!` / `vault/default-signing-key`.
- An open chain token's `:proof` is a handle, not the seed. Use
  `export-token` to send one.
- nacljc 0.2.0.

### Tooling

- `bb check-not-released`, run by `test:jar`, refuses to install a version
  already on Clojars. It prevents a local build shadowing a published jar
  in ~/.m2.

## 0.7.1 (2026-09-23)

Dependency update only; no API or behaviour change.

- cedn 1.6.0 (was 1.5.2). It only renames functions (`cedn/check`,
  `cedn.error/throw-*`, with the old names deprecated), so the canonical
  bytes, and therefore signatures, are unchanged. signet uses none of the
  renamed functions.
- uuidv7 0.7.2 (was 0.7.1). Its generator step is now a pure function; the
  UUID format and distribution are unchanged.

These two should have been released before signet 0.7.0; 0.7.1 catches
up.

## 0.7.0 (2026-09-23)

The first release on Clojars (`com.github.franks42/signet`). Earlier
versions were git tags only. There are breaking changes from 0.6.0; see
"Changed" below and the README's "Compatibility".

### Added

- **libsodium backend** (`signet.impl.sodium`, through
  [nacljc](https://github.com/franks42/nacljc) 0.1.0), selected with
  `-Dsignet.backend=sodium` or `SIGNET_BACKEND=sodium`. It is
  byte-identical to the JCA backend (a parity check runs in CI), and the
  full suite also passes on babashka.
- **box v2** (`signet.encryption`): self-describing EDN boxes with
  directional keys (a box cannot be reflected), a per-message HKDF salt
  (safe random nonces at any volume), optional kid slots and an
  authenticated `:aad` slot. `unbox` never throws on malformed input.
  Design: `docs/06-box-v2-design.md`.
- **Registering twins:** `key/signing-keypair!`, `key/encryption-keypair!`,
  `ssh/load-keypair!`. Also `key/ensure-default-signing-keypair!` and
  `sign/sign-edn!`.
- **Redacted printing:** key records print their kid and
  `:d "<redacted>"`, never secret bytes.
- **CI** on JDK 21 and 25 (JCA), plus the libsodium backend on macOS and
  Linux, all through bb tasks.

### Changed (breaking)

- **Pure by default.** Constructors and conversions (`signing-keypair`,
  `encryption-keypair`, `signing-public-key`, `signing-private-key`,
  `encryption-public-key`, `encryption-private-key`, `public-key`,
  `private-key`, `hex->kid`, `raw-shared-secret`, `ssh/load-keypair`) no
  longer register keys. Only functions ending in `!` write the key store or
  the defaults.
- **Registering never sets a default.** The first-one-wins rule is gone.
  Defaults are set with `set-default-signing-keypair!` or
  `ensure-default-signing-keypair!`.
- `sign/sign-edn` always takes a key. The key-less arity is now
  `sign/sign-edn!`.
- `session/write-message` and `session/read-message` are now
  `write-message!` and `read-message!`, since they consume their state.
- **Session states are single-use.** Reusing one throws
  `::stale-session-state`, so a nonce is never reused and a replayed
  message is refused.
- **Trust vocabulary.** `verify-edn` and `chain/verify` never throw, count
  expiry against `:valid?`, and take `:signer` or `:root` for
  `:verified?`, and `:now` for deterministic expiry. The raw signature
  check is now `:signature-valid?`.
- `key/lookup` and `key/kid` no longer register anything.
- `dh` is for static keys and `edh` for ephemeral ones; mixing them up
  throws.
- Removed `key/as-public-key`, `as-encryption-public-key` and
  `as-encryption-private-key` (added in 0.7.0 snapshots; use the now-pure
  `public-key`, `encryption-public-key`, `encryption-private-key`).
- Dependencies: cedn 1.5.2 (canonical bytes changed for some inputs; see
  the README), uuidv7 0.7.1 (secure randomness on ClojureScript).

### Fixed

- **SSH import is strict.**
  - `read-public-key` and `read-private-key` refuse anything but an
    unencrypted Ed25519 key, with `::bad-ssh-key` and a `:reason`.
  - Before, an `ssh-rsa` line or a passphrase-protected key was parsed
    into a wrong key without error.
  - The OpenSSH check-ints and the public-key copies are now verified.
  - `assert`, which can be compiled out, is replaced by ex-info.
- **Typed errors.**
  - Every error is ex-info with a namespaced `:type`: for example
    `::no-private-key`, `::sealed`, `::no-default-signing-keypair`,
    `::authentication-failed`, `::wrong-message-phase`.
  - A session's decryption failure is the same `::authentication-failed`
    on every backend.
  - A local static key without its private part is refused when the
    session is created.
- **Error data carries no key bytes.** Before, a seed passed by mistake
  could end up in ex-data.
- Ephemeral keys are never registered, and are wiped after use, along
  with every DH output.

### Naming convention

`!` means the call writes state that outlives it. Impure reads are
documented, not banged, and `!` never means "may throw". Docstrings state
`Impure: …`, `Throws …` and `Never throws …`. See CLAUDE.md.
