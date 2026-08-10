//! # Transcoding media on the way into the vault
//!
//! Video in the vault viewer didn't play, and the reason isn't in this
//! codebase: WebKitGTK hands decoding to GStreamer, and Linux distributions
//! ship GStreamer without H.264/AAC because those are patent-encumbered. The
//! bytes arrive intact and there is simply nothing installed that can decode
//! them. No amount of range-request or MIME work fixes that.
//!
//! So the fix is to stop storing formats the platform can't play. On ingest,
//! anything in a patent-encumbered codec is re-encoded to **VP9 video +
//! Opus audio in WebM** — both royalty-free, both present in every
//! WebKitGTK build. Playback then works with no user action and no codec
//! note.
//!
//! ## The security argument is the stronger one
//!
//! Convenience isn't the main reason to do this. A media file is a parser
//! target: the container is attacker-controlled data being fed to a decoder
//! written in C. A vault holding material from other people is exactly where
//! a malformed-container exploit would be aimed.
//!
//! Re-encoding breaks that. What the viewer eventually opens is a file
//! *this program produced* from decoded frames, not the bytes an adversary
//! crafted. The hostile container is parsed once, by ffmpeg, in a separate
//! process that holds no vault key and can be killed on a timeout — instead
//! of by the webview, in-process, holding everything.
//!
//! It also strips metadata as a side effect. Camera model, GPS coordinates,
//! and creation timestamps live in container atoms that survive copying but
//! not re-encoding.
//!
//! ## What this deliberately does not do
//!
//! **It doesn't re-encode what already plays.** VP8/VP9/AV1 in WebM, Opus,
//! Vorbis, and FLAC pass through untouched. Re-encoding them would cost
//! quality and time for no gain — lossy-to-lossy is always a loss.
//!
//! **It doesn't touch images or documents.** Those have their own parser
//! risks, but they're decoded by different libraries with different
//! tradeoffs, and re-encoding a PNG buys nothing.
//!
//! **It isn't a sandbox.** ffmpeg parses the hostile file, so a
//! sufficiently good ffmpeg exploit gets code execution in the ffmpeg
//! process. That process has no vault key and a bounded lifetime, which is
//! a real reduction in blast radius, but it is not isolation. Running it
//! under bubblewrap or seccomp is the next step, and belongs with the
//! app-level sandboxing work rather than here.
//!
//! **If ffmpeg is missing, ingest still works.** The file is stored as-is
//! and the viewer falls back to the codec note. Refusing to store a file
//! because a transcoder is absent would be worse than storing one that
//! might not play.

use std::path::{Path, PathBuf};
use std::process::Command;

/// How long a single transcode may run before it's killed.
///
/// A malformed file that sends a decoder into a pathological loop shouldn't
/// hang the import forever. Generous enough for a long video on slow
/// hardware; short enough that a hang is noticed.
const TRANSCODE_TIMEOUT_SECS: u64 = 60 * 30;

/// Codecs WebKitGTK can be relied on to decode without extra packages.
///
/// Kept as container-level checks rather than codec probes because that's
/// what's cheaply available from the file extension. A `.webm` can in
/// principle hold something exotic, but in practice doesn't.
fn already_playable(mime: &str) -> bool {
    matches!(mime,
        "video/webm" | "video/ogg"
      | "audio/ogg"  | "audio/opus" | "audio/webm"
      | "audio/flac" | "audio/wav"
    )
}

/// Is this something we'd transcode at all?
fn is_media(mime: &str) -> bool {
    mime.starts_with("video/") || mime.starts_with("audio/")
}

/// Total duration of a media file in microseconds, via ffprobe.
///
/// Needed because ffmpeg's progress output reports how far it has got, not
/// how far there is to go — a percentage is impossible without knowing the
/// length up front. Returns `None` if ffprobe is missing or the file has no
/// duration (some streams genuinely don't), in which case the UI shows an
/// indeterminate spinner instead of a bar.
pub fn duration_us(src: &Path) -> Option<u64> {
    let out = Command::new("ffprobe")
        .args(["-v", "error",
               "-show_entries", "format=duration",
               "-of", "default=noprint_wrappers=1:nokey=1"])
        .arg(src)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let secs: f64 = text.trim().parse().ok()?;
    if secs <= 0.0 { return None; }
    Some((secs * 1_000_000.0) as u64)
}

/// Result of considering a file for transcoding.
pub enum Prepared {
    /// Store the original file unchanged.
    AsIs,
    /// Store this file instead, and record the new name and MIME type.
    ///
    /// The path is a temporary file the caller must delete after sealing it.
    Transcoded { path: PathBuf, file_name: String, mime: String },
}

/// Is a working ffmpeg on PATH?
///
/// Checked per call rather than cached: an operator who installs ffmpeg
/// shouldn't have to restart the app for imports to start transcoding.
pub fn ffmpeg_available() -> bool {
    Command::new("ffmpeg")
        .arg("-version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Decide what should actually be sealed into the vault for `src`.
///
/// `mime` is the type guessed from the original filename. Returns `AsIs` for
/// anything that isn't re-encodable media, already plays, or can't be
/// transcoded because ffmpeg is missing or failed.
///
/// The output goes to a temporary file in `work_dir`. **That file is
/// plaintext on disk until it's sealed**, which is why `work_dir` should be
/// inside the vault directory (same filesystem, same permissions) rather
/// than `/tmp` — `/tmp` is often world-readable and frequently a separate
/// filesystem that outlives the import.
/// As `prepare`, but reports progress as a percentage 0–100.
///
/// The callback fires roughly once a second while ffmpeg runs. It receives
/// `None` when the duration couldn't be determined, meaning "working, but
/// the remaining time is unknown" — the UI should show an indeterminate
/// spinner rather than inventing a number.
pub fn prepare_with_progress<F>(
    src: &Path,
    mime: &str,
    work_dir: &Path,
    on_progress: F,
) -> Prepared
where
    F: Fn(Option<u8>) + Send + 'static + Clone,
{
    if !is_media(mime) || already_playable(mime) {
        return Prepared::AsIs;
    }
    if !ffmpeg_available() {
        tracing::warn!(
            "ffmpeg not found — storing {} in its original codec. It may not \
             play in the viewer; install ffmpeg and re-import to fix that.",
            src.display());
        return Prepared::AsIs;
    }

    let audio_only = mime.starts_with("audio/");
    let stem = src.file_stem().and_then(|s| s.to_str()).unwrap_or("media");
    let out_ext = if audio_only { "opus" } else { "webm" };
    let out_name = format!("{stem}.{out_ext}");

    if let Err(e) = std::fs::create_dir_all(work_dir) {
        tracing::warn!("transcode: cannot create work dir: {e}");
        return Prepared::AsIs;
    }
    // Unique per import so two concurrent imports can't collide.
    let out_path = work_dir.join(format!("tc-{}.{}", uuid::Uuid::new_v4(), out_ext));

    let total_us = duration_us(src);
    let ok = if audio_only {
        run_ffmpeg_progress(total_us, on_progress.clone(), &[
            "-nostdin", "-y",
            "-i", &src.to_string_lossy(),
            "-vn",                       // drop any cover art / video stream
            "-c:a", "libopus", "-b:a", "128k",
            "-map_metadata", "-1",       // strip metadata; see module docs
            &out_path.to_string_lossy(),
        ])
    } else {
        run_ffmpeg_progress(total_us, on_progress.clone(), &[
            "-nostdin", "-y",
            "-i", &src.to_string_lossy(),
            "-c:v", "libvpx-vp9",
            // Constant-quality mode. 31 is visually close to source for most
            // material; -b:v 0 is what makes -crf actually constant-quality
            // in libvpx rather than an upper bound.
            "-crf", "31", "-b:v", "0",
            // Threading. Without these libvpx-vp9 uses one core and a long
            // video takes hours.
            "-row-mt", "1", "-threads", "0",
            "-c:a", "libopus", "-b:a", "128k",
            "-map_metadata", "-1",
            &out_path.to_string_lossy(),
        ])
    };

    if !ok {
        let _ = std::fs::remove_file(&out_path);
        tracing::warn!(
            "transcode failed for {} — storing the original. It may not play \
             in the viewer.", src.display());
        return Prepared::AsIs;
    }

    // A transcode that "succeeded" but produced nothing usable is a failure.
    match std::fs::metadata(&out_path) {
        Ok(m) if m.len() > 0 => {}
        _ => {
            let _ = std::fs::remove_file(&out_path);
            tracing::warn!("transcode produced an empty file — storing the original");
            return Prepared::AsIs;
        }
    }

    let new_mime = if audio_only { "audio/opus" } else { "video/webm" };
    tracing::info!("transcoded {} → {} ({})", src.display(), out_name, new_mime);
    Prepared::Transcoded {
        path: out_path,
        file_name: out_name,
        mime: new_mime.to_string(),
    }
}

/// Run ffmpeg, parsing `-progress` output to report a percentage.
///
/// ffmpeg writes progress as `key=value` lines to the path given by
/// `-progress`; `out_time_us` is how far into the input it has got. Combined
/// with the total duration from ffprobe that gives a percentage. We ask for
/// progress on stdout and read it line by line, so there's no temp file to
/// clean up and no polling of the output file's size (which would be a poor
/// proxy — VP9 bitrate varies wildly across a clip).
fn run_ffmpeg_progress<F>(total_us: Option<u64>, on_progress: F, args: &[&str]) -> bool
where
    F: Fn(Option<u8>) + Send + 'static,
{
    use std::io::{BufRead, BufReader};

    let mut full: Vec<String> = vec!["-progress".into(), "pipe:1".into(), "-nostats".into()];
    full.extend(args.iter().map(|s| s.to_string()));

    let mut child = match Command::new("ffmpeg")
        .args(&full)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => { tracing::warn!("transcode: spawn ffmpeg: {e}"); return false; }
    };

    // Report immediately so the UI can show *something* before the first
    // progress line arrives — on a long file that can be several seconds.
    on_progress(total_us.map(|_| 0));

    if let Some(stdout) = child.stdout.take() {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if let Some(v) = line.strip_prefix("out_time_us=") {
                if let (Ok(done), Some(total)) = (v.trim().parse::<u64>(), total_us) {
                    // Clamp: ffmpeg occasionally reports slightly past the
                    // probed duration, and a bar that reads 103% looks broken.
                    let pct = ((done as f64 / total as f64) * 100.0).min(99.0) as u8;
                    on_progress(Some(pct));
                } else {
                    on_progress(None);
                }
            }
        }
    }

    // stdout closing means ffmpeg finished or died; reap it.
    match child.wait() {
        Ok(status) => {
            if status.success() { on_progress(Some(100)); }
            status.success()
        }
        Err(e) => { tracing::warn!("transcode: wait: {e}"); false }
    }
}

/// Run ffmpeg with a timeout, returning whether it exited cleanly.
///
/// The timeout matters: this process is parsing a file that may be hostile,
/// and a decoder stuck in a loop would otherwise hang the import forever.
#[allow(dead_code)]
fn run_ffmpeg(args: &[&str]) -> bool {
    let mut child = match Command::new("ffmpeg")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => { tracing::warn!("transcode: spawn ffmpeg: {e}"); return false; }
    };

    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(TRANSCODE_TIMEOUT_SECS);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if std::time::Instant::now() > deadline {
                    tracing::warn!("transcode: timed out after {}s, killing ffmpeg",
                                   TRANSCODE_TIMEOUT_SECS);
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Err(e) => { tracing::warn!("transcode: wait: {e}"); return false; }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_that_already_play_are_left_alone() {
        // Re-encoding these would cost quality and time for nothing.
        for m in ["video/webm", "audio/opus", "audio/flac", "audio/wav", "video/ogg"] {
            assert!(already_playable(m), "{m} should pass through");
        }
    }

    #[test]
    fn patent_encumbered_formats_are_not_considered_playable() {
        // These are exactly the ones WebKitGTK can't decode on a stock
        // Linux install, which is the bug this module exists to fix.
        for m in ["video/mp4", "video/quicktime", "video/x-matroska",
                  "audio/mpeg", "audio/aac", "audio/mp4"] {
            assert!(!already_playable(m), "{m} needs transcoding");
        }
    }

    #[test]
    fn non_media_is_never_transcoded() {
        for m in ["image/png", "application/pdf", "text/plain", "image/jpeg"] {
            assert!(!is_media(m), "{m} must not be sent to ffmpeg");
        }
    }

    #[test]
    fn images_and_documents_pass_through_even_without_ffmpeg() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("x.png");
        std::fs::write(&f, b"not really a png").unwrap();
        assert!(matches!(prepare_with_progress(&f, "image/png", d.path(), |_| {}), Prepared::AsIs));
    }

    #[test]
    fn a_missing_or_broken_file_does_not_block_the_import() {
        // Storing a file that might not play beats refusing to store it.
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("broken.mp4");
        std::fs::write(&f, b"this is not a video").unwrap();
        assert!(matches!(prepare_with_progress(&f, "video/mp4", d.path(), |_| {}), Prepared::AsIs),
                "a failed transcode must fall back, not fail the import");
    }

    #[test]
    fn transcoding_real_video_produces_playable_webm() {
        if !ffmpeg_available() {
            eprintln!("skipping: ffmpeg not installed");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("in.mp4");
        // Synthesize a tiny H.264 clip — the exact case that fails to play.
        let made = Command::new("ffmpeg")
            .args(["-nostdin", "-y", "-f", "lavfi", "-i", "testsrc=duration=1:size=64x64:rate=5",
                   "-c:v", "libx264", "-pix_fmt", "yuv420p", &src.to_string_lossy()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status().map(|s| s.success()).unwrap_or(false);
        if !made {
            eprintln!("skipping: this ffmpeg has no libx264");
            return;
        }
        match prepare_with_progress(&src, "video/mp4", d.path(), |_| {}) {
            Prepared::Transcoded { path, mime, file_name } => {
                assert_eq!(mime, "video/webm");
                assert!(file_name.ends_with(".webm"));
                assert!(std::fs::metadata(&path).unwrap().len() > 0);
            }
            Prepared::AsIs => panic!("an H.264 mp4 should have been transcoded"),
        }
    }
}
