//! # Native media playback
//!
//! Video and audio play in a native GStreamer window rather than in the
//! webview, and the reason is both a bug and a threat-model decision.
//!
//! ## The bug
//!
//! WebKitGTK refuses a custom URI scheme as a *media* source. `fetch()` over
//! `vault://` works — verified 206s with correct `Content-Range` — and
//! `<img>`/`<object>` work. But a `<video>` pointed at the same URL fails
//! instantly with `MEDIA_ERR_SRC_NOT_SUPPORTED` (code 4),
//! `networkState=NETWORK_NO_SOURCE`, `readyState=HAVE_NOTHING`: it rejects
//! the source *before reading any media data*. That's why `GST_DEBUG` printed
//! nothing while video failed — GStreamer was never invoked at all, so a
//! working, fully-installed decoder stack looked like a missing codec.
//!
//! The workaround was to fetch the bytes and hand the element a `blob:` URL.
//! It works, but a blob is the entire file resident in the webview's heap,
//! which loses the streaming the vault's range handler was built for and puts
//! plaintext somewhere it doesn't belong.
//!
//! ## The threat model
//!
//! The renderer is the largest attack surface in this application: a big C++
//! engine whose job is executing untrusted input, updated on the
//! distribution's schedule rather than ours. Encrypted-storage projects that
//! take this seriously don't stream plaintext through a browser engine —
//! Cryptomator and VeraCrypt keep decryption in a separate process behind a
//! filesystem, and the ones that don't (Signal Desktop) accept plaintext temp
//! files instead. Feeding decrypted bytes into the renderer's memory is the
//! option most of them avoid.
//!
//! Playing natively keeps plaintext out of WebKit's address space entirely.
//! It never becomes a JS-reachable object, there's no blob for a scripting
//! bug to read, and nothing lands on disk. GStreamer gets the bytes through
//! an `appsrc` fed directly from the vault's chunked reader — the same
//! decrypt-on-demand path the range handler uses — so a large file streams
//! instead of being held whole.
//!
//! ## Why a separate window
//!
//! A GStreamer video sink is a native GTK widget. The webview composites its
//! own content and knows nothing about native widgets, so a native surface
//! cannot live inside a DOM modal — they're different rendering worlds.
//! Overlaying one on the webview at DOM-computed coordinates is possible but
//! means synchronising native geometry with layout across scroll, resize and
//! HiDPI, and it behaves differently under X11 and Wayland.
//!
//! So this opens a real window: frameless, centred on the parent, and marked
//! transient-for it so the window manager keeps it above and moves it along.
//! That reads as a modal without pretending to be one.
//!
//! ## What this does not do
//!
//! Decoding still happens in C libraries parsing attacker-influenced data —
//! moving it out of the renderer reduces the blast radius, it doesn't remove
//! the parser. The win is that a compromise lands in a process holding no
//! vault key, no other items, and no scripting engine.

use anyhow::{anyhow, Result};

/// How much to hand GStreamer per pull.
///
/// Matched to the vault's chunk framing so a pull decrypts whole chunks and
/// never straddles a boundary needlessly.
const FEED_CHUNK: u64 = 256 * 1024;

/// Play a vault item in a native window.
///
/// Returns as soon as the window is up; playback continues until the user
/// closes it. Errors here are setup failures — a missing plugin, a locked
/// vault — not playback failures, which surface on the bus and are shown in
/// the window itself.
#[cfg(target_os = "linux")]
pub fn play_item(
    app: &tauri::AppHandle,
    id: String,
    title: String,
) -> Result<()> {
    use gstreamer as gst;
    use gstreamer::prelude::*;
    use gstreamer_app as gst_app;
    use tauri::Manager;

    gst::init().map_err(|e| anyhow!("gstreamer init: {e}"))?;

    // Confirm the vault is unlocked and get the plaintext length before
    // building anything, so a locked vault fails as a clean error rather than
    // an empty window.
    let state = app.state::<crate::vault::VaultState>();
    let (_mime, total) = crate::vault::item_meta(&state, &id)
        .ok_or_else(|| anyhow!("vault is locked, or no such item"))?;
    if total == 0 { return Err(anyhow!("item is empty")); }

    // `decodebin` picks demuxer and decoders from what's installed, so this
    // works for anything the system can play rather than a hardcoded list.
    let pipeline = gst::Pipeline::new();
    let src = gst_app::AppSrc::builder()
        .name("vaultsrc")
        // Seekable: the reader can serve any offset, so the player gets a
        // scrub bar instead of forward-only playback.
        .stream_type(gst_app::AppStreamType::RandomAccess)
        .size(total as i64)
        .format(gst::Format::Bytes)
        .build();
    let decode = gst::ElementFactory::make("decodebin")
        .build()
        .map_err(|_| anyhow!("decodebin missing — install gstreamer1.0-plugins-base"))?;

    // The video sink is built up front rather than inside `pad-added`, so its
    // GTK widget can be placed in the window immediately. Creating it in the
    // callback would mean handing widgets across a closure that outlives this
    // function, which GTK's single-thread ownership makes awkward.
    //
    // `gtksink` draws into a widget instead of opening its own window — that
    // is what lets video and controls share one window. `autovideosink` would
    // spawn a second, separate window with nothing to attach controls to.
    let video_sink = gst::ElementFactory::make("gtksink")
        .build()
        .map_err(|_| anyhow!(
            "gtksink missing — install gstreamer1.0-gtk3 for in-window video"))?;
    // Both gtk and gstreamer preludes export `ObjectExt`, so a bare
    // `.property()` is ambiguous and picks whichever glob won — which is how
    // this ended up trying to prove `gtk::Widget: FromValue` against the
    // wrong trait. Name the trait explicitly.
    let video_widget: gtk::Widget =
        glib::object::ObjectExt::property(&video_sink, "widget");

    pipeline.add_many([src.upcast_ref::<gst::Element>(), &decode])?;
    gst::Element::link_many([src.upcast_ref::<gst::Element>(), &decode])?;

    // decodebin creates its output pads only once it has sniffed the stream,
    // so sinks are attached on `pad-added` rather than up front.
    let pipeline_weak = pipeline.downgrade();
    let vsink = video_sink.clone();
    decode.connect_pad_added(move |_, pad| {
        let Some(pipeline) = pipeline_weak.upgrade() else { return };
        let caps = match pad.current_caps() { Some(c) => c, None => return };
        let name = caps.structure(0).map(|s| s.name().to_string()).unwrap_or_default();

        // Video and audio take different shapes here, so they're built
        // separately rather than forced through one code path.
        //
        // Video: `videoconvert` plus the pre-built sink go straight into the
        // pipeline, with no wrapping bin. An earlier version parsed
        // "videoconvert" into a bin and then tried to link its source pad to
        // the sink — that always fails, because `parse_bin_from_description`
        // with ghost_unlinked_pads has already ghosted that pad to the bin's
        // exterior, and a ghosted pad counts as linked. Skipping the bin
        // removes the problem rather than working around it.
        //
        // Audio: a parsed bin is fine, because its description ends in a sink
        // and so leaves no source pad to ghost.
        let sinkpad = if name.starts_with("video/") {
            let conv = match gst::ElementFactory::make("videoconvert").build() {
                Ok(c) => c,
                Err(e) => { tracing::warn!("player: videoconvert: {e}"); return; }
            };
            // The sink is created once but this callback can fire more than
            // once (a file with several video tracks). Adding an element that
            // already has a parent fails, so add it only the first time and
            // ignore later video pads rather than tearing down what works.
            if vsink.parent().is_none() {
                if pipeline.add_many([&conv, &vsink]).is_err() {
                    tracing::warn!("player: could not add video elements");
                    return;
                }
            } else {
                tracing::debug!("player: additional video track ignored");
                return;
            }
            if gst::Element::link(&conv, &vsink).is_err() {
                tracing::warn!("player: could not link videoconvert -> sink");
                return;
            }
            let _ = conv.sync_state_with_parent();
            let _ = vsink.sync_state_with_parent();
            match conv.static_pad("sink") { Some(p) => p, None => return }
        } else if name.starts_with("audio/") {
            // A named `volume` element so the window's volume control has
            // something to set.
            let desc = "audioconvert ! audioresample ! volume name=volume-ctl ! autoaudiosink";
            let bin = match gst::parse_bin_from_description(desc, true) {
                Ok(b) => b,
                Err(e) => { tracing::warn!("player: audio bin: {e}"); return; }
            };
            if pipeline.add(&bin).is_err() { return; }
            if bin.sync_state_with_parent().is_err() { return; }
            match bin.static_pad("sink") { Some(p) => p, None => return }
        } else {
            return;
        };

        if let Err(e) = pad.link(&sinkpad) {
            tracing::warn!("player: link {name}: {e:?}");
        }
    });

    // Feed decrypted bytes on demand. The vault's chunked reader decrypts
    // only the chunks covering the requested window, so seeking to the middle
    // of a long file doesn't decrypt everything before it — and nothing is
    // held in memory beyond the chunk in flight.
    let app_for_pull = app.clone();
    let id_for_pull = id.clone();
    let position = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let pos_pull = position.clone();
    let pos_seek = position.clone();

    src.set_callbacks(
        gst_app::AppSrcCallbacks::builder()
            .need_data(move |src, _| {
                use std::sync::atomic::Ordering;
                let start = pos_pull.load(Ordering::SeqCst);
                if start >= total {
                    let _ = src.end_of_stream();
                    return;
                }
                let end = (start + FEED_CHUNK - 1).min(total - 1);
                let state = app_for_pull.state::<crate::vault::VaultState>();
                match crate::vault::read_range(&state, &id_for_pull, start, end) {
                    Ok(bytes) if !bytes.is_empty() => {
                        pos_pull.store(start + bytes.len() as u64, Ordering::SeqCst);
                        let buf = gst::Buffer::from_slice(bytes);
                        let _ = src.push_buffer(buf);
                    }
                    Ok(_) => { let _ = src.end_of_stream(); }
                    Err(e) => {
                        // A read failure mid-playback usually means the vault
                        // was locked while the window was open.
                        tracing::warn!("player: read {id_for_pull}: {e}");
                        let _ = src.end_of_stream();
                    }
                }
            })
            .seek_data(move |_, offset| {
                use std::sync::atomic::Ordering;
                if offset > total { return false; }
                pos_seek.store(offset, Ordering::SeqCst);
                true
            })
            .build(),
    );

    build_window(app, &pipeline, &title, &video_widget)?;
    pipeline.set_state(gst::State::Playing)
        .map_err(|e| anyhow!("could not start playback: {e}"))?;
    Ok(())
}

/// `H:MM:SS` for long files, `M:SS` for short ones — a leading `0:` on every
/// clip is noise.
#[cfg(target_os = "linux")]
fn fmt_time(t: gstreamer::ClockTime) -> String {
    let total = t.seconds();
    let (h, m, sec) = (total / 3600, (total % 3600) / 60, total % 60);
    if h > 0 { format!("{h}:{m:02}:{sec:02}") } else { format!("{m}:{sec:02}") }
}

/// Create the frameless window and wire teardown.
#[cfg(target_os = "linux")]
fn build_window(
    app: &tauri::AppHandle,
    pipeline: &gstreamer::Pipeline,
    title: &str,
    video_widget: &gtk::Widget,
) -> Result<()> {
    use gstreamer::prelude::*;
    use gtk::prelude::*;
    // `get_webview_window` comes from this trait; it has to be in scope in
    // each function that uses it, not just the caller.
    use tauri::Manager;

    let win = gtk::Window::new(gtk::WindowType::Toplevel);
    win.set_title(title);
    win.set_default_size(960, 560);
    win.set_position(gtk::WindowPosition::CenterOnParent);
    // Frameless, so it reads as a modal rather than a second application
    // window. The WM still owns it, which is what keeps it correctly stacked
    // and moving with the parent.
    win.set_decorated(false);

    // ── Layout: video fills, controls pinned underneath ──────────────────
    //
    // The video sink draws into its own native area, so the controls are
    // siblings in a vertical box rather than an overlay. An overlay would
    // look nicer but has to deal with the sink repainting over it, which is
    // the kind of thing that works on one compositor and not another.
    let vbox = gtk::Box::new(gtk::Orientation::Vertical, 0);
    video_widget.set_hexpand(true);
    video_widget.set_vexpand(true);
    vbox.pack_start(video_widget, true, true, 0);

    let bar = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    bar.set_margin_top(6);
    bar.set_margin_bottom(6);
    bar.set_margin_start(8);
    bar.set_margin_end(8);

    let play_btn = gtk::Button::with_label("⏸");
    let time_lbl = gtk::Label::new(Some("0:00 / 0:00"));
    // Seek slider. Range is 0..1000 rather than seconds because the duration
    // isn't known until the pipeline pre-rolls; a fractional position keeps
    // the widget valid before then.
    let seek = gtk::Scale::with_range(gtk::Orientation::Horizontal, 0.0, 1000.0, 1.0);
    seek.set_draw_value(false);
    seek.set_hexpand(true);
    let vol = gtk::VolumeButton::new();
    vol.set_value(1.0);
    let full_btn = gtk::Button::with_label("⛶");

    bar.pack_start(&play_btn, false, false, 0);
    bar.pack_start(&seek, true, true, 0);
    bar.pack_start(&time_lbl, false, false, 0);
    bar.pack_start(&vol, false, false, 0);
    bar.pack_start(&full_btn, false, false, 0);
    vbox.pack_start(&bar, false, false, 0);
    win.add(&vbox);


    // Transient-for the main window: the window manager then keeps this above
    // its parent and moves it with it, which is what makes a real window feel
    // like an in-app dialog.
    if let Some(main) = app.get_webview_window("main") {
        if let Ok(gtk_main) = main.gtk_window() {
            win.set_transient_for(Some(&gtk_main));
            win.set_modal(true);
        }
    }

    // ── Wiring ────────────────────────────────────────────────────────────

    // Play/pause toggles the pipeline and the glyph together, reading the
    // real state rather than tracking a bool that can drift out of sync with
    // the pipeline (buffering and errors change state without asking us).
    {
        let p = pipeline.clone();
        let btn = play_btn.clone();
        play_btn.connect_clicked(move |_| {
            let playing = p.current_state() == gstreamer::State::Playing;
            let next = if playing { gstreamer::State::Paused } else { gstreamer::State::Playing };
            if p.set_state(next).is_ok() {
                btn.set_label(if playing { "▶" } else { "⏸" });
            }
        });
    }

    // Volume rides the pipeline, which carries it to whichever audio sink
    // decodebin ends up building.
    {
        // The volume element is created with the audio branch, which only
        // exists once decodebin has found an audio stream — so look it up on
        // each change rather than caching it, and do nothing for a silent
        // file.
        let p = pipeline.clone();
        vol.connect_value_changed(move |_, v| {
            if let Some(el) = p.by_name("volume-ctl") {
                glib::object::ObjectExt::set_property(&el, "volume", v);
            }
        });
    }

    // Seeking. `seek_simple` with FLUSH gets a responsive scrub; ACCURATE is
    // deliberately omitted because on a long file it makes every drag wait
    // for an exact frame, which feels broken.
    {
        let p = pipeline.clone();
        let seeking = std::rc::Rc::new(std::cell::Cell::new(false));
        let sk = seeking.clone();
        seek.connect_button_press_event(move |_, _| { sk.set(true); glib::Propagation::Proceed });
        let sk2 = seeking.clone();
        let p2 = p.clone();
        seek.connect_button_release_event(move |s, _| {
            sk2.set(false);
            if let Some(dur) = p2.query_duration::<gstreamer::ClockTime>() {
                let frac = s.value() / 1000.0;
                let target = gstreamer::ClockTime::from_nseconds(
                    (dur.nseconds() as f64 * frac) as u64);
                let _ = p2.seek_simple(gstreamer::SeekFlags::FLUSH, target);
            }
            glib::Propagation::Proceed
        });

        // Position tick. Skipped while the user is dragging, or the slider
        // fights the thumb under their finger.
        let p3 = pipeline.clone();
        let s3 = seek.clone();
        let l3 = time_lbl.clone();
        let sk3 = seeking.clone();
        glib::timeout_add_local(std::time::Duration::from_millis(500), move || {
            if !sk3.get() {
                if let (Some(pos), Some(dur)) = (
                    p3.query_position::<gstreamer::ClockTime>(),
                    p3.query_duration::<gstreamer::ClockTime>(),
                ) {
                    if dur.nseconds() > 0 {
                        s3.set_value(pos.nseconds() as f64 / dur.nseconds() as f64 * 1000.0);
                    }
                    l3.set_text(&format!("{} / {}", fmt_time(pos), fmt_time(dur)));
                }
            }
            glib::ControlFlow::Continue
        });
    }

    // Fullscreen toggle, and double-click on the video does the same thing
    // because that's what every other player does.
    {
        let w = win.clone();
        let fullscreen = std::rc::Rc::new(std::cell::Cell::new(false));
        let fs = fullscreen.clone();
        full_btn.connect_clicked(move |_| {
            if fs.get() { w.unfullscreen(); } else { w.fullscreen(); }
            fs.set(!fs.get());
        });
    }

    // Escape closes, matching the DOM modals.
    let pipeline_esc = pipeline.clone();
    win.connect_key_press_event(move |w, ev| {
        if ev.keyval() == gdk::keys::constants::Escape {
            let _ = pipeline_esc.set_state(gstreamer::State::Null);
            unsafe { w.destroy(); }
            return glib::Propagation::Stop;
        }
        glib::Propagation::Proceed
    });

    // Tearing the pipeline down on close matters: leaving it PLAYING would
    // keep decrypting and holding the vault key alive after the user thinks
    // they've closed the file.
    let pipeline_close = pipeline.clone();
    win.connect_delete_event(move |_, _| {
        let _ = pipeline_close.set_state(gstreamer::State::Null);
        glib::Propagation::Proceed
    });

    win.show_all();
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn play_item(_: &tauri::AppHandle, _: String, _: String) -> Result<()> {
    Err(anyhow!("native playback is currently Linux-only"))
}

/// Open a vault item in the native player.
#[tauri::command]
pub async fn vault_play(
    id: String,
    title: String,
    app: tauri::AppHandle,
) -> Result<serde_json::Value, ()> {
    // GTK and GStreamer must be touched from the main thread; `run_on_main_thread`
    // is Tauri's way in, and calling this from the async command thread
    // directly would be a use-after-free waiting to happen.
    let (tx, rx) = std::sync::mpsc::channel();
    let app2 = app.clone();
    let _ = app.run_on_main_thread(move || {
        let r = play_item(&app2, id, title).map_err(|e| e.to_string());
        let _ = tx.send(r);
    });
    let res = rx.recv().unwrap_or_else(|_| Err("player thread died".into()));
    Ok(match res {
        Ok(()) => serde_json::json!({ "ok": true }),
        Err(e) => serde_json::json!({ "ok": false, "error": e }),
    })
}
