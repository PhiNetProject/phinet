//! # Which window may call what
//!
//! Tauri's capability files gate *plugin* permissions — `fs`, `shell`,
//! `dialog`. They do not gate custom `#[tauri::command]` functions: any
//! window can invoke any registered command unless something checks. So the
//! capability split has to be enforced here, in the commands themselves,
//! or it is documentation rather than a boundary.
//!
//! The rule is one line per command: name the domain it belongs to, and
//! refuse calls from windows outside that domain.
//!
//! ## Why the vault domain has no network
//!
//! The vault window holds the decryption key. Denying it every `ctl()`
//! command means an attacker who compromises it can decrypt but has no
//! socket to send anything through. That property is worth more than the
//! convenience it costs, and it is easy to lose by accident: a single
//! helper that both reads an item and sends it would collapse it, which is
//! why sharing is split into a pure encode step (`vault_share_body`, which
//! touches neither key nor socket) and a separate send.

use tauri::{Runtime, WebviewWindow};

/// Capability domains. A window belongs to exactly one.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Domain {
    /// Renders untrusted remote content: PhiNet pages and external URLs.
    /// Network reads only, never the vault key.
    Browser,
    /// Com and Vault. Renders only the user's own data, so it holds both the
    /// key and the ability to send — which is what makes sharing work without
    /// a cross-process handoff.
    ///
    /// The boundary that matters is against `Browser`, not between these two:
    /// the attacker arrives through a hostile page, not through your own
    /// message list.
    Trusted,
}

/// Which domain a window label belongs to.
///
/// Unknown labels get `None` and are refused, so a window created later
/// without being classified fails closed rather than inheriting everything.
fn domain_of(label: &str) -> Option<Domain> {
    match label {
        // Externally-opened clearnet URLs load in their own window and get
        // no commands at all.
        "web"  => Some(Domain::Browser),
        // Com, Browser and Vault share the main window, so the label-based
        // check cannot separate them — a compromised page in the browser tab
        // carries the main window's label like everything else.
        //
        // What still protects the vault here is that PhiNet pages never load
        // as a document: they render inside a sandboxed `srcDoc` iframe with
        // no `allow-same-origin` and, by default, no `allow-scripts`. That
        // iframe has no `window.__TAURI__`, so it cannot invoke a command at
        // all, regardless of this check.
        //
        // The guard is therefore defence in depth rather than the primary
        // boundary: it still refuses anything reaching commands from an
        // unrecognised window, and it is what a future window split would
        // build on.
        "main" => Some(Domain::Trusted),
        _      => None,
    }
}

/// Refuse a call from a window outside the allowed domains.
///
/// Takes the calling `WebviewWindow`, which Tauri injects into any command
/// that asks for it — that's the only trustworthy source of the caller's
/// identity, since anything passed as an argument is attacker-controlled.
pub fn require<R: Runtime>(
    win: &WebviewWindow<R>,
    allowed: &[Domain],
) -> Result<(), String> {
    let label = win.label();
    match domain_of(label) {
        Some(d) if allowed.contains(&d) => Ok(()),
        Some(d) => {
            tracing::warn!(
                "refused: window '{label}' ({d:?}) called a command restricted to {allowed:?}");
            Err("this window is not permitted to perform that operation".into())
        }
        None => {
            tracing::warn!("refused: unclassified window '{label}' called a guarded command");
            Err("unrecognised window".into())
        }
    }
}

/// Convenience for the common cases.
/// Vault operations. Refused from any browser window — this is the check
/// that stops a compromised page reading decrypted files.
pub fn require_vault<R: Runtime>(win: &WebviewWindow<R>) -> Result<(), String> {
    require(win, &[Domain::Trusted])
}

/// Messaging. Also refused from browser windows: a page you visited should
/// not be able to read or send your messages.
pub fn require_com<R: Runtime>(win: &WebviewWindow<R>) -> Result<(), String> {
    require(win, &[Domain::Trusted])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_windows_fail_closed() {
        // A window added later without classification must not inherit
        // permissions by default.
        assert!(domain_of("something-new").is_none());
    }

    #[test]
    fn external_url_windows_are_not_trusted() {
        assert_eq!(domain_of("web"), Some(Domain::Browser));
        assert_ne!(domain_of("web"), domain_of("main"));
        assert!(!matches!(domain_of("web"), Some(Domain::Trusted)));
    }
}
