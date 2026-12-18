# byaku

A local-first password vault written entirely in Rust. Your credentials live in a
single encrypted file on your own disk — there is no account, no sync, no
telemetry, and no network code in the binary at all.

```
cargo run            # debug build
cargo build --release && target\release\byaku.exe
```

On first launch the app walks you through a setup wizard (passcode + security
question). On every launch after that, a lock screen demands your passcode — or
your security-question answer if you forgot it — before anything is decrypted.

---

## Features

- **Passcode gate** — the app shows nothing until the passcode verifies
- **Security-question recovery** — forgot the passcode? The answer unwraps the
  same master key through a separate encrypted blob
- **Rate-limited unlocks** — failed attempts trigger exponential backoff
  (2s → 4s → 8s → … capped at 5 minutes)
- **Append-only "blockchain" storage** — every change is a new hash-chained,
  encrypted block; history is preserved and tampering is detected on open
- **Password generator** — cryptographically random passwords, adjustable length
- **Clipboard hygiene** — copied secrets auto-clear after 30 seconds
- **Auto-lock** — vault re-locks after 5 minutes of inactivity
- **Search & categories** — filter entries by name, username, URL, or tag
- **Change passcode / security question** from the settings dialog

---

## Architecture

```
src/
├── main.rs     eframe bootstrap: embedded Newsreader serif font, rounded visuals
├── app.rs      egui UI — lock screen, setup wizard, entry manager, settings
├── crypto.rs   Argon2id KDF, AES-256-GCM, SHA-256, zeroization, RNG
├── model.rs    Entry record + Op (block transaction) types
└── vault.rs    vault file format, hash-chain blocks, verify/replay, rate limits
```

### The vault file

Everything is stored in one file:

```
%APPDATA%\byaku\vault.byaku        (override with the BYAKU_DIR env var)
```

```
┌─────────────────────────────────────────────────────────────┐
│ u32 LE header_len │ JSON header │ block 0 │ block 1 │ ...   │
└─────────────────────────────────────────────────────────────┘
```

**Header** (JSON, plaintext but secret-free):

| Field | Purpose |
|---|---|
| `magic` / `version` | `"BYAKU1"` / format version |
| `salt_passcode`, `salt_answer` | 16-byte random KDF salts |
| `master_verifier` | `SHA-256("byaku-m" ‖ 0x01 ‖ master_key)` — verifies an unwrapped key |
| `question` | security question, shown on the lock screen |
| `pass_blob` | `AES-256-GCM(master_key)` keyed by `Argon2id(passcode)` |
| `answer_blob` | `AES-256-GCM(master_key)` keyed by `Argon2id(answer)` |
| `attempts`, `last_attempt` | unlock rate-limit state |

**Blocks** (append-only binary records):

```
index u64 │ prev_hash[32] │ timestamp i64 │ nonce[12] │ ct_len u32 │ ciphertext
```

- `ciphertext` = `AES-256-GCM` encryption of a serialized `Op`
  (`Init` / `Add(Entry)` / `Update(Entry)` / `Delete{id}`), with
  `AAD = index ‖ prev_hash` binding each ciphertext to its chain position
- `block_hash = SHA-256(canonical serialization)`; each block commits to its
  predecessor, so rewriting history breaks every subsequent link
- Vault state = genesis block + replay of all ops in order. Deletes are ops —
  the full history is always recoverable from the chain itself

### Key hierarchy (envelope encryption)

```
                    ┌──────────────────────────┐
 passcode ──Argon2id┤► pass_key ──AES-GCM─────┐│
                    │                        ├┼─► master_key (256-bit random,
 answer   ──Argon2id┤► answer_key ──AES-GCM───┘│    never stored in the clear)
                    └──────────────────────────┘
```

- The **master key** is random 256 bits generated at setup — it is *not*
  derived from your passcode, so changing your passcode never re-encrypts your
  data; it just re-wraps the key blob
- Argon2id parameters: 64 MiB memory, 3 iterations, 4 lanes — deliberately
  slow so offline brute-force of a stolen vault file is painful
- Keys live in `Zeroizing` buffers and are wiped when the vault locks

### Unlock flow

1. Read header (no secrets decrypted yet)
2. Check rate-limit counter — reject early if backing off
3. `Argon2id(passcode)` → unwrap `pass_blob` → verify against `master_verifier`
   - or `Argon2id(normalized answer)` → unwrap `answer_blob` (same check)
4. Walk every block: verify index, `prev_hash` linkage, recompute hash,
   decrypt op (GCM auth tag), replay into state
5. Any mismatch → `Corrupt` error; the vault refuses to open rather than show
   tampered data

The security answer is normalized (trim, lowercase, collapse whitespace)
before key derivation, so `"Fluffy  Cat"` and `"fluffy cat"` are the same
answer.

---

## Building & testing

```bash
cargo build --release     # produces target\release\byaku.exe
cargo test                # crypto round-trips, chain integrity, full lifecycle
```

Tests cover: Argon2id determinism, AES-GCM round-trip + wrong-key/AAD
rejection, block serialization stability, backoff schedule, and an end-to-end
lifecycle (create → add → reopen → update → delete → answer-recovery →
wrong-credential rejection → rate limiting → tamper detection). The lifecycle
test uses `BYAKU_DIR` to redirect the vault into a temp directory.

---

## Security model — read this

**What this protects against:**

- Someone copying your `vault.byaku` file — it's AES-256-GCM ciphertext;
  without the passcode or answer, it's unreadable
- Offline brute-force — Argon2id's memory-hard parameters make each guess
  expensive; rate limiting slows online guessing further
- Tampering — any edit to the file breaks the hash chain or the GCM auth tag,
  and the vault refuses to open
- Accidental exposure — clipboard auto-clears, keys are zeroized on lock,
  nothing is written outside the vault file

**What it does NOT protect against:**

- **A weak passcode.** The passcode is the entire security boundary. A stolen
  vault file can be attacked offline at the attacker's leisure — use a long,
  unique passphrase (20+ characters). This is the single most important thing
  you can do.
- **The security question is weaker.** Answers are low-entropy by nature.
  It's a recovery convenience, not an equal-strength credential — don't reuse
  your passcode as the answer.
- **An unlocked, running app.** While the vault is open the master key exists
  in RAM. Malware, a keylogger, or a memory dump on a compromised machine can
  defeat any local password manager — that's true of 1Password and Bitwarden
  too. Auto-lock shrinks the window; keeping the machine clean is on you.
- **Loss.** There is no sync and no recovery beyond the security question.
  If you forget both, the vault is gone forever. Consider backing up
  `vault.byaku` somewhere safe — it's still encrypted, so a backup is safe to
  store anywhere.

---

## Dependencies

| Crate | Role |
|---|---|
| `eframe` / `egui` | desktop GUI |
| `argon2` | Argon2id key derivation |
| `aes-gcm` | AES-256-GCM authenticated encryption |
| `sha2` | SHA-256 block hashing / verifier |
| `rand` | CSPRNG (salts, nonces, passwords, master key) |
| `serde` / `serde_json` | entry/op + header serialization |
| `zeroize` | secure key erasure |
| `uuid`, `time` | entry IDs, timestamps |
| `arboard` | clipboard copy |
| `dirs` | platform data directory |
| `thiserror` | error types |

*Newsreader font (SIL OFL) is bundled in `assets/fonts/` — it is the closest
open-license serif to the commercial Tiempos serif used in Anthropic's brand.*
