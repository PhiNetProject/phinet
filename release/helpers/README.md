
## Hardening helpers

- `phinet-daemon.service` — hardened systemd unit. Install to
  `/etc/systemd/system/`, then `systemd-analyze security phinet-daemon` to
  see the exposure score.
- `phinet-browser-sandboxed` — bubblewrap launcher for the desktop app.
  Needs `bubblewrap`. Prefer Wayland: under X11 the sandbox is materially
  weaker, because any X client can read other windows' input.

### Transcoding

Video that isn't VP8/VP9/AV1 is re-encoded to VP9/Opus WebM on import, so
WebKitGTK can decode it without patent-encumbered GStreamer plugins. This
needs `ffmpeg` on PATH; without it, files are stored as-is and may not play.

    sudo apt install ffmpeg
