import { useState, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";
import Com from "./features/Com";
import Browser from "./features/Browser";
import Vault from "./features/Vault";

type Tab = "com" | "browser" | "vault";

// Original order kept deliberately: Com, Browser, Vault. Moving Vault to the
// middle shifted every icon under the user's muscle memory.
const TABS: { id: Tab; label: string; icon: string }[] = [
  { id: "com", label: "Com", icon: "💬" },
  { id: "browser", label: "Browser", icon: "🌐" },
  { id: "vault", label: "Vault", icon: "🔒" },
];

export default function App() {
  const [tab, setTab] = useState<Tab>("com");

  // Lock the vault whenever the browser tab is shown.
  //
  // Browsing is the only time this application renders content someone else
  // wrote, and therefore the only time a renderer exploit is plausible. The
  // sandboxed iframe should stop that on its own — no same-origin, no scripts
  // by default, no `window.__TAURI__` reachable from page content — but those
  // are all defences inside the engine that would be executing the exploit.
  //
  // Dropping the key removes the thing worth stealing instead of relying on
  // the barrier holding. An engine compromise while browsing then finds a
  // locked vault: the master key has been overwritten in memory (see `wipe`
  // in vault.rs), so there is nothing to read even with arbitrary code
  // execution in the process.
  //
  // The cost is real — switching to the browser and back means entering the
  // passphrase again — and it is the right trade for a vault. It is also the
  // only defence here that still works if the sandbox is bypassed entirely.
  useEffect(() => {
    if (tab !== "browser") return;
    invoke("vault_lock").catch(() => { /* already locked, or no vault yet */ });
  }, [tab]);

  return (
    <div className="shell">
      <nav className="rail">
        <div className="rail-brand"><span className="phi">Φ</span></div>
        {TABS.map((t) => (
          <button key={t.id} className={"rail-btn" + (tab === t.id ? " active" : "")}
            title={t.label} onClick={() => setTab(t.id)}>
            <span className="rail-ic">{t.icon}</span>
            <span className="rail-lbl">{t.label}</span>
          </button>
        ))}
      </nav>
      {/* All three stay mounted: unmounting on switch threw away their state,
          so a loaded .phinet page (or an in-progress fetch that took 20s to
          build a circuit) vanished the moment you glanced at Com. Hidden
          rather than removed. */}
      <div className="feature">
        <div style={{ display: tab === "com" ? "contents" : "none" }}><Com /></div>
        <div style={{ display: tab === "browser" ? "contents" : "none" }}><Browser /></div>
        <div style={{ display: tab === "vault" ? "contents" : "none" }}><Vault active={tab === "vault"} /></div>
      </div>
    </div>
  );
}
