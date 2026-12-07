# Venice Tag offline DJ voice insertion.
# Include this file in the existing playout script, then wrap the music source:
#   %include "dj_voice.liq"
#   radio = venice_dj_voice_program(radio)
#
# Do not put a second output here: the existing combined program must continue
# to feed both Icecast and ALSA.

# Local Unix socket is permission-controlled by the filesystem (unlike telnet).
settings.server.socket := true
settings.server.socket.path := "/run/venice-radio/liquidsoap.sock"
settings.server.socket.permissions := 0o660

# Keep the command-addressable request queue separate from its generic playback
# wrapper. source.dynamic exposes a plain source('a), avoiding concrete queue
# methods leaking into fallback's source-list type inference on Liquidsoap 2.2.
dj_voice_queue_raw = request.queue(id="dj_voice_queue")
dj_voice_queue = source.dynamic(fun () -> dj_voice_queue_raw)

def venice_dj_voice_track_event(m) =
  artist = m["artist"]
  title = m["title"]
  payload = "#{artist}|#{title}\n"
  # Datagram is best-effort. A missing worker must never block playout.
  ignore(process.run("printf '%s' #{process.quote(payload)} | socat - UNIX-SENDTO:/run/venice-radio/dj-request.sock"))
end

def venice_dj_voice_program(music) =
  # Use the explicit source.on_track operator (source, handler) rather than
  # method dispatch on the playlist. This is supported by Liquidsoap 2.2.x.
  music_with_events = source.on_track(music, venice_dj_voice_track_event)
  # Re-evaluate only at track boundaries. Queued speech cannot preempt music.
  # request.queue is fallible when empty. mksafe gives fallback an
  # infallible source by emitting silence while no announcement is queued.
  dj_voice_queue_safe = mksafe(dj_voice_queue)
  fallback(track_sensitive=true, [dj_voice_queue_safe, music_with_events])
end

# CI note: exercise this source normalization with the pinned Ubuntu Liquidsoap package.
