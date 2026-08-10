# Capability split: browser / com / vault in one app

Three features, one window, but not one blast radius. This maps every
command to the capability it actually needs, and draws the boundaries so a
compromise in one feature can't reach the others.

## The core observation

Every network command routes through a single function, `ctl()`, which speaks
to the ΦNET daemon's control socket. Every vault command routes through
`VaultState`, which holds the decryption key. Nothing needs both.

That includes sharing — the case that looks like a counterexample and isn't.
`vault_share_body` takes content the UI already holds, wraps it in a tagged
string, and returns it. It opens no socket. The com layer sends it. So a
share is: **vault decrypts → coordinator routes → com sends**, with the
plaintext crossing a boundary you can audit rather than both capabilities
living in one process where any bug reaches everything.

## Command inventory

### Network only — needs `ctl()`, never the vault key

| Command | Purpose |
|---|---|
| `whoami` | local node identity |
| `peers` | connected peers |
| `circuit_info` | circuit state |
| `new_identity` | rotate node identity |
| `daemon_status` | is the daemon up |
| `browser_fetch` | fetch a ΦNET hidden service page |
| `open_web` | hand a URL to the system browser |
| `com_threads`, `com_thread` | list/read conversations |
| `com_send`, `com_delete` | send/delete messages |
| `com_groups`, `com_create_group`, `com_invite`, `com_send_group` | group messaging |
| `com_my_address`, `com_add_contact` | contact management |

### Vault only — needs the key, never the network

| Command | Purpose |
|---|---|
| `vault_exists`, `vault_status` | is there a vault, is it unlocked |
| `vault_create`, `vault_unlock`, `vault_lock` | key lifecycle |
| `vault_list` | item index |
| `vault_add`, `vault_add_file_b64`, `vault_import` | ingest |
| `vault_delete` | remove |
| `vault_read` | decrypt small items |
| `vault_reveal` | decrypt to a temp file for an external app |
| `vault_play` | native player (decrypts via `read_range`) |

### The bridge — the only command that spans both

| Command | Why it's special |
|---|---|
| `vault_share_body` | Takes plaintext, returns a wire-format string. **Touches neither the key nor the socket** — the UI supplies the content and com sends the result. It is a pure function, which is exactly why the split holds. |

## Implemented: two windows (option D)

The split follows the threat, not the feature list. The browser is the only
surface that renders content someone else wrote, so it gets its own OS window
and its own domain. Com and Vault share the main window: both render only the
user's own data, and a boundary between them would cost a window without
buying much — the attacker doesn't arrive through your own message list.

| Window label | Domain | May call |
|---|---|---|
| `main` | `Trusted` | everything |
| `browser` | `Browser` | network reads only |
| `web` (external URLs) | `Browser` | network reads only |

Enforcement is in `guard.rs`, checked against the calling window's label —
the only trustworthy source of caller identity, since arguments are
attacker-controlled. Unknown labels fail closed.

**Tauri capability files do not cover custom commands.** They gate plugin
permissions (`fs`, `shell`, `dialog`) only. Any window can invoke any
registered `#[tauri::command]` unless something checks, which is why the
guard exists rather than the config alone.

## Original three-domain sketch (superseded)

Three windows, three capability sets. The user sees tabs; the process model
sees isolation.

### `browser` window — renders hostile content, gets nothing else

This is the only surface that renders remote, attacker-controlled content, so
it gets the smallest capability set that still works:

- `browser_fetch`, `open_web`, `circuit_info`, `whoami`, `peers`
- **No vault commands at all.** A WebKit compromise while browsing a hostile
  ΦNET site cannot list, read, or decrypt a single vault item, because those
  commands are not callable from this window.
- No `com_*` either: reading someone's messages shouldn't be reachable from a
  page they linked to.

### `com` window — messaging, no key

- All `com_*`, plus `whoami`, `peers`, `daemon_status`
- `vault_share_body` (pure; safe to expose)
- **No vault read/decrypt commands.** Com can send what it's handed; it can't
  go looking.

### `vault` window — the key, no socket

- All `vault_*` and `vault_play`
- **No `ctl()` commands whatsoever.** This is the property worth protecting:
  an attacker who compromises the vault window has the key but *no way to
  exfiltrate*. They can decrypt; they cannot send.

## What this buys, concretely

| Compromise | Reaches | Cannot reach |
|---|---|---|
| Browser renderer | ΦNET fetches, circuit info | Vault key, vault items, messages |
| Com window | Messages, network send | Vault key, arbitrary vault items |
| Vault window | Vault key, all items | The network — no way to exfiltrate |

The vault-window row is the one that matters most and is easiest to lose by
accident. Adding a single convenience command that both decrypts and sends
would collapse it.

## File sharing without collapsing the split

Small items already work: `vault_share_body` is pure.

Large files need care, because the naive version — "vault reads the whole
file, com sends it" — materialises plaintext and tempts you to give one
process both capabilities. The shape that preserves the boundary:

1. Vault opens a chunked reader (the same `read_range` path the player uses).
2. The coordinator moves chunks to com.
3. Com sends each chunk and discards it.

Com never holds the key. The vault never holds a socket. Neither ever has the
whole file. This is the `appsrc` pattern already proven in `player.rs`.

## The residual trust

The coordinator — the Rust side owning the windows — sees plaintext in
transit between vault and com. There is no way around that in a single app;
something has to route. What makes it acceptable is that it does exactly one
thing: move bytes between two capability domains. No rendering, no parsing,
no untrusted input. Keeping it small and boring is the security property.

## Implementation order

1. **Split the capability files.** Config only, no code change, immediate win:
   a compromised browser tab can no longer call `vault_read`.
2. **Split the windows.** Three `WebviewWindow`s instead of one; the UI
   becomes a tab bar that shows/hides them.
3. **Move the vault behind a process boundary.** The largest change, and the
   one that turns "can't call the command" into "can't read the key out of
   memory."

Step 1 is worth doing on its own even if 2 and 3 never happen.
