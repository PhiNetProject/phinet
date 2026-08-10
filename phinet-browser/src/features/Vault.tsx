import { useState, useEffect } from "react";
import { invoke, convertFileSrc } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { open as openPath } from "@tauri-apps/plugin-shell";

type Item = {
  id: string; kind: string; title: string; content: string;
  file_name: string; mime: string; size: number;
};

const icon = (k: string) => (k === "link" ? "🔗" : k === "note" ? "📝" : k === "file" ? "📎" : "🔑");

export default function Vault({ active }: { active: boolean }) {
  const [status, setStatus] = useState<{ exists: boolean; unlocked: boolean }>({ exists: false, unlocked: false });
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState(false);
  const [importing, setImporting] = useState(false);
  // null = working, but the length is unknown (no probe-able duration), so
  // show an indeterminate spinner rather than inventing a number.
  const [importPct, setImportPct] = useState<number | null>(null);
  const [err, setErr] = useState("");
  const [items, setItems] = useState<Item[]>([]);
  const [showAdd, setShowAdd] = useState(false);
  const [toast, setToast] = useState("");
  const [viewing, setViewing] = useState<Item | null>(null);
  const [sharing, setSharing] = useState<Item | null>(null);

  const refresh = async () => {
    const s: any = await invoke("vault_status");
    setStatus({ exists: !!s.exists, unlocked: !!s.unlocked });
    if (s.unlocked) { const r: any = await invoke("vault_list"); if (r?.ok) setItems(r.items); }
  };
  // Re-check on every switch back to this tab, not just on mount.
  //
  // Opening the browser locks the vault (see App.tsx), so a view rendered
  // once at startup would keep showing an unlocked vault that no longer is —
  // and the first action the user tried would fail with a confusing error
  // instead of an obvious "locked" screen.
  useEffect(() => { if (active) refresh(); }, [active]);
  useEffect(() => { if (toast) { const t = setTimeout(() => setToast(""), 2200); return () => clearTimeout(t); } }, [toast]);

  const unlock = async () => {
    if (pass.length < 6) { setErr("Use at least 6 characters"); return; }
    setBusy(true); setErr("");
    const cmd = status.exists ? "vault_unlock" : "vault_create";
    const r: any = await invoke(cmd, { passphrase: pass });
    setBusy(false);
    if (r?.ok) { setPass(""); await refresh(); }
    else setErr(r?.error ?? "failed");
  };

  const importFile = async () => {
    const sel = await openDialog({ multiple: false });
    if (!sel || Array.isArray(sel)) return;

    // Video is re-encoded on import so the viewer can decode it, and that
    // takes minutes on a long file. Without feedback the window just freezes
    // and looks crashed.
    setImporting(true);
    setImportPct(null);
    const un = await listen<number | null>("vault-import-progress", (e) => {
      setImportPct(typeof e.payload === "number" ? e.payload : null);
    });
    try {
      const r: any = await invoke("vault_import", { path: sel });
      if (r?.ok) setItems(r.items); else setToast(r?.error ?? "import failed");
    } finally {
      un();
      setImporting(false);
      setImportPct(null);
    }
  };

  const reveal = async (it: Item) => {
    const r: any = await invoke("vault_reveal", { id: it.id });
    if (r?.ok) { try { await openPath(r.path); } catch { setToast("Saved to: " + r.path); } }
    else setToast(r?.error ?? "couldn't open");
  };

  const del = async (id: string) => {
    const r: any = await invoke("vault_delete", { id });
    if (r?.ok) setItems(r.items);
  };

  if (!status.unlocked) {
    return (
      <div className="vault-gate">
        <div className="vg-lock">🔒</div>
        <h2>{status.exists ? "Unlock your vault" : "Create your vault"}</h2>
        <p className="foot">Encrypted with XChaCha20-Poly1305; the key is derived from your passphrase (Argon2id) and never leaves this device.</p>
        <input type="password" value={pass} placeholder="Passphrase"
          onChange={(e) => setPass(e.target.value)} onKeyDown={(e) => e.key === "Enter" && unlock()} />
        {err && <div className="berr">{err}</div>}
        <button className="newbtn wide" disabled={busy} onClick={unlock}>
          {busy ? "Working…" : status.exists ? "Unlock" : "Create vault"}
        </button>
      </div>
    );
  }

  return (
    <div className="vault">
      <div className="vault-top">
        <div className="vname">Vault</div>
        {importing && (
          <div className="vprogress" title="Re-encoding so the viewer can decode it">
            <div className="vprogress-bar"
                 style={importPct === null
                   ? { width: "100%", opacity: 0.35 }          /* indeterminate */
                   : { width: `${importPct}%` }} />
          </div>
        )}
        <div className="vactions">
          <button className="newbtn" style={{ margin: 0 }} disabled={importing} onClick={importFile}>
            {importing
              ? (importPct === null ? "Converting…" : `Converting ${importPct}%`)
              : "⬆ Import file"}
          </button>
          <button className="newbtn" style={{ margin: 0 }} onClick={() => setShowAdd(true)}>+ Add</button>
          <button className="iconbtn" title="Lock" onClick={async () => { await invoke("vault_lock"); refresh(); }}>🔒</button>
        </div>
      </div>
      {items.length === 0 ? (
        <div className="empty">Your vault is empty. Add links, notes, secrets, or import a file.</div>
      ) : (
        <div className="vlist">
          {items.map((it) => (
            <div key={it.id} className="vcard">
              <div className="vic">{icon(it.kind)}</div>
              <div className="vmeta" onClick={() => setViewing(it)} style={{ cursor: "pointer" }}>
                <div className="vtitle">{it.title || "(untitled)"}</div>
                <div className="vsub">{it.kind === "secret" ? "••••••••" : it.kind === "file" ? `${it.mime} · ${(it.size / 1024).toFixed(0)} KB` : it.content}</div>
              </div>
              <button className="iconbtn" title="Share over ΦNET" onClick={() => setSharing(it)}>⇪</button>
              <button className="iconbtn" title="Delete" onClick={() => del(it.id)}>🗑</button>
            </div>
          ))}
        </div>
      )}
      {viewing && <ViewSheet item={viewing} onClose={() => setViewing(null)}
                    onExternal={() => reveal(viewing)} />}
      {sharing && <ShareSheet item={sharing} onClose={() => setSharing(null)} onToast={setToast} />}
      {showAdd && <AddSheet onClose={() => setShowAdd(false)} onAdded={(list) => { setItems(list); setShowAdd(false); }} />}
      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}

function AddSheet({ onClose, onAdded }: { onClose: () => void; onAdded: (l: Item[]) => void }) {
  const [kind, setKind] = useState("link");
  const [title, setTitle] = useState("");
  const [content, setContent] = useState("");
  const save = async () => {
    if (!content.trim()) return;
    const r: any = await invoke("vault_add", { kind, title, content });
    if (r?.ok) onAdded(r.items);
  };
  return (
    <div className="modal" onClick={(e) => e.target === e.currentTarget && onClose()}>
      <div className="card">
        <h3>Add to vault</h3>
        <div className="seg">
          {["link", "note", "secret"].map((k) => (
            <button key={k} className={kind === k ? "on" : ""} onClick={() => setKind(k)}>
              {k[0].toUpperCase() + k.slice(1)}
            </button>
          ))}
        </div>
        <input placeholder="Title" value={title} onChange={(e) => setTitle(e.target.value)} />
        <input placeholder={kind === "link" ? "URL" : kind === "note" ? "Note" : "Secret"}
          value={content} onChange={(e) => setContent(e.target.value)} onKeyDown={(e) => e.key === "Enter" && save()} />
        <button className="newbtn wide" onClick={save}>Save</button>
      </div>
    </div>
  );
}

// ── viewer ────────────────────────────────────────────────────────────
// Renders vault contents inside the app: images, video, audio, PDF, text and
// notes. Bytes arrive over the `vault://` protocol, which decrypts on demand
// and answers range requests — so media seeks properly, a large file costs no
// more memory than a small one, and nothing is written to disk. Opening
// externally is still offered, but it's an explicit choice with a warning,
// because that path does leave a decrypted copy behind.
function ViewSheet({ item, onClose, onExternal }:
  { item: Item; onClose: () => void; onExternal: () => void }) {
  const [text, setText] = useState<string | null>(null);
  const [err, setErr] = useState("");
  const [show, setShow] = useState(false);
  // Set when the webview refuses the media. Distinct from `err`: the bytes
  // are fine, the decoder isn't.
  const [mediaErr, setMediaErr] = useState(false);

  // Custom schemes aren't spelled the same everywhere: Linux/macOS get
  // vault://…, Windows and Android get http://vault.localhost/…. Let Tauri
  // decide rather than hardcoding one and breaking the others.
  const src = convertFileSrc(item.id, "vault");
  const mime = item.mime || "";
  const is = (p: string) => mime.startsWith(p);

  const isImage = is("image/");
  const isVideo = is("video/");
  const isAudio = is("audio/");
  const isPdf   = mime === "application/pdf";
  const isText  = is("text/") || /json|xml|javascript|x-sh/.test(mime);

  useEffect(() => {
    if (item.kind !== "file" || !isText) return;
    let dead = false;
    (async () => {
      try {
        // 2 MB is plenty for a text file and keeps a mislabelled binary from
        // locking the UI while we stringify it.
        const r = await fetch(src, { headers: { Range: "bytes=0-2097151" } });
        // A non-2xx here is a real failure, not empty content. Without this
        // check a rejected request renders as a blank pane, which reads as
        // "the file is empty" rather than "the request never worked" — that
        // ambiguity is what made the vault:// scheme problem hard to see.
        if (!r.ok && r.status !== 206) {
          throw new Error(`vault returned ${r.status} for ${item.file_name}`);
        }
        const t = await r.text();
        if (!dead) setText(t);
      } catch (e: any) {
        if (!dead) setErr(String(e?.message ?? e));
      }
    })();
    return () => { dead = true; };
  }, [item.id, mime]);

  const sizeMb = (item.size / 1024 / 1024).toFixed(1);

  return (
    <div className="modal" onClick={(e) => e.target === e.currentTarget && onClose()}>
      <div className="card wide">
        <h3>{item.title || item.file_name || "(untitled)"}</h3>
        <div className="vview">
          {item.kind === "secret" ? (
            <>
              <div className="vsecret">{show ? item.content : "••••••••••••"}</div>
              <button className="newbtn" style={{ margin: 0 }} onClick={() => setShow(!show)}>
                {show ? "Hide" : "Reveal"}
              </button>
            </>
          ) : item.kind === "link" ? (
            <>
              <div className="vlink">{item.content}</div>
              <button className="newbtn" style={{ margin: 0 }}
                onClick={() => invoke("open_web", { url: item.content })}>
                Open in web window
              </button>
              <div className="foot" style={{ padding: "8px 0 0" }}>
                Opens on the clearnet — a direct connection, not through ΦNET.
              </div>
            </>
          ) : item.kind === "note" ? (
            <pre className="vtext">{item.content}</pre>
          ) : err ? (
            <div className="berr">{err}</div>
          ) : isImage ? (
            <img className="vimg" src={src} alt={item.file_name} />
          ) : isVideo || isAudio ? (
            <NativePlayerPanel item={item} sizeMb={sizeMb} />
          ) : isPdf ? (
            <>
              {/* WebView2 and WKWebView render PDFs natively; WebKitGTK
                  (Linux) does not, so this can come up blank there — hence the
                  fallback line rather than a bare grey box. */}
              <object className="vpdf" data={src} type="application/pdf">
                <div className="foot" style={{ padding: 0 }}>
                  This webview can't display PDFs inline. Open it externally instead.
                </div>
              </object>
            </>
          ) : isText ? (
            text === null ? <div className="spinner" /> : <pre className="vtext">{text}</pre>
          ) : (
            <div className="foot" style={{ padding: 0 }}>
              {mime || "unknown type"} · {sizeMb} MB — no in-app preview for this
              format. Office documents and archives need an external app.
            </div>
          )}
        </div>
        {item.kind === "file" && (
          <button className="newbtn wide" onClick={onExternal}>
            Open externally (writes a decrypted copy to disk)
          </button>
        )}
      </div>
    </div>
  );
}

/// Shown when a media element fails to play a file the vault decrypted fine.
///
/// The obvious explanation is a missing codec, and this note used to say so —
/// telling the user to install GStreamer plugins. That advice was wrong often
/// enough to be worth documenting: on a Debian box with `vp9dec`,
/// `matroskademux` and `avdec_h264` all installed at primary rank, video
/// still failed, and `GST_DEBUG=3` printed nothing at all while it did.
///
/// Nothing printing is the tell. It means GStreamer was never invoked — the
/// bytes never reached the decoder. WebKitGTK only gives `<video>` a media
/// source for schemes it treats as network-backed, so a custom scheme like
/// `vault://` works for `<img>` and `<object>` (images and PDFs were always
/// fine) while media elements never issue a request at all. Serving the same
/// handler over `http://vault.localhost` fixes it.
///
/// So this note now names both possibilities and gives the user a way to tell
/// them apart, rather than confidently asserting the wrong one.
/// Media playback, handed to a native GStreamer window rather than a DOM
/// element.
///
/// Two reasons, and the second is the one that matters. First, WebKitGTK
/// refuses a custom scheme as a media source at all: a <video> pointed at
/// vault:// fails with MEDIA_ERR_SRC_NOT_SUPPORTED before reading a byte,
/// which is why fully-working decoders looked like missing codecs. Second,
/// the workaround for that — fetching the file and handing over a blob: URL —
/// puts the entire decrypted file in the renderer's heap, and the renderer is
/// the largest attack surface here. Playing natively keeps plaintext out of
/// the webview entirely and streams from the vault's chunked reader instead
/// of materialising the whole file.
function NativePlayerPanel({ item, sizeMb }: { item: Item; sizeMb: string }) {
  const [state, setState] = useState<"idle" | "opening" | "playing" | "error">("idle");
  const [msg, setMsg] = useState("");

  const play = async () => {
    setState("opening");
    const r: any = await invoke("vault_play", { id: item.id, title: item.file_name });
    if (r?.ok) { setState("playing"); }
    else { setState("error"); setMsg(r?.error ?? "could not start playback"); }
  };

  return (
    <div className="foot" style={{ padding: 0, lineHeight: 1.6 }}>
      <strong>{item.file_name}</strong> · {sizeMb} MB
      <br /><br />
      {state === "error" ? (
        <>
          Playback didn't start: {msg}
          <br /><br />
          <em>Open externally</em> below still works — it writes a decrypted
          copy to disk and hands it to your usual player.
        </>
      ) : (
        <>
          Plays in a separate window, decoded outside the browser engine so the
          decrypted file never enters it.
          <br /><br />
          <button className="newbtn" style={{ margin: 0 }}
                  disabled={state === "opening"} onClick={play}>
            {state === "opening" ? "Opening…" : state === "playing" ? "▶ Play again" : "▶ Play"}
          </button>
        </>
      )}
    </div>
  );
}

function CodecNote({ name, mime }: { name: string; mime: string }) {
  return (
    <div className="foot" style={{ padding: 0, lineHeight: 1.5 }}>
      <strong>{name}</strong> decrypted fine, but this window didn't play it
      ({mime || "unknown format"}).
      <br /><br />
      Usually this is the webview refusing to stream from the vault's internal
      URL rather than a missing codec. To tell which, run:
      <br />
      <code style={{ userSelect: "text" }}>gst-inspect-1.0 vp9dec avdec_h264</code>
      <br />
      If those print details, the decoders are present and the problem isn't
      codecs — please report it. If they're missing, install them:
      <br />
      <code style={{ userSelect: "text" }}>
        sudo apt install gstreamer1.0-libav gstreamer1.0-plugins-good
      </code>
      <br /><br />
      Either way, <em>Open externally</em> below writes a decrypted copy to
      disk and hands it to your normal player.
    </div>
  );
}

// ── share ─────────────────────────────────────────────────────────────
// Mirrors the Android contract: a vault item is sent to a com contact as a
// tagged envelope so the other end renders it as a card, not raw text.
const VAULT_SHARE_PREFIX = "\u0001phinet-vault\u0001";
const FILE_SHARE_PREFIX  = "\u0001phinet-file\u0001";

function ShareSheet({ item, onClose, onToast }:
  { item: Item; onClose: () => void; onToast: (s: string) => void }) {
  const [targets, setTargets] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    (async () => {
      const r: any = await invoke("com_threads");
      setTargets(r?.ok ? (r.threads ?? r.peers ?? []).map((t: any) => t.peer ?? t) : []);
      setLoading(false);
    })();
  }, []);

  const send = async (peer: string) => {
    if (item.kind === "file") {
      // com messages are size-capped, so a file goes as 12 KiB base64 chunks
      // with a small header — the same wire format the Android app uses, so a
      // file sent from either side arrives on the other.
      const r: any = await invoke("vault_read", { id: item.id });
      if (r?.too_large) {
        // Every chunk is a separate sealed com message; a 500 MB video is
        // ~40,000 of them. Refuse rather than wedge the thread for an hour.
        onToast(`${(item.size / 1024 / 1024).toFixed(0)} MB is too big to send over com — it'd be thousands of messages.`);
        onClose(); return;
      }
      if (!r?.ok) { onToast(`Couldn't read file: ${r?.error ?? "unknown"}`); onClose(); return; }
      const hex: string = r.hex;
      const bytes = new Uint8Array(hex.length / 2);
      for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);

      const CHUNK = 12 * 1024;
      const total = Math.max(1, Math.ceil(bytes.length / CHUNK));
      const fileId = crypto.randomUUID();
      for (let i = 0; i < total; i++) {
        const slice = bytes.slice(i * CHUNK, (i + 1) * CHUNK);
        let bin = "";
        for (let j = 0; j < slice.length; j++) bin += String.fromCharCode(slice[j]);
        const head = btoa(JSON.stringify({
          fileId, name: r.name || item.title, mime: r.mime || "application/octet-stream",
          total, index: i,
        }));
        const body = FILE_SHARE_PREFIX + head + "|" + btoa(bin);
        const res: any = await invoke("com_send", { peer, text: body });
        if (!res?.ok) { onToast(`Send failed at chunk ${i + 1}/${total}`); onClose(); return; }
        onToast(`Sending… ${i + 1}/${total}`);
      }
      onToast("File sent over ΦNET");
      onClose();
      return;
    }
    const payload = VAULT_SHARE_PREFIX + JSON.stringify({
      kind: item.kind, title: item.title, content: item.content,
    });
    const r: any = await invoke("com_send", { peer, text: payload });
    onToast(r?.ok ? "Shared over ΦNET" : `Share failed: ${r?.error ?? "unknown"}`);
    onClose();
  };

  return (
    <div className="modal" onClick={(e) => e.target === e.currentTarget && onClose()}>
      <div className="card">
        <h3>Share “{item.title || item.kind}”</h3>
        <p className="foot">Sent over ΦNET, sealed to the contact you pick.</p>
        {loading ? <div className="spinner" /> : targets.length === 0 ? (
          <p className="foot">
            No contacts yet. Open Com and add someone by their address first.
          </p>
        ) : (
          <div className="plist">
            {targets.map((t) => (
              <div key={t} className="pitem" onClick={() => send(t)}>
                <span className="pid">{t}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
