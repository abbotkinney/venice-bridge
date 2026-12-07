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

# Keep the request queue fallible: it must be skipped while empty so fallback
# can select music. The music source is the safe final fallback.
dj_voice_queue = request.queue(id="dj_voice_queue")

def venice_dj_voice_track_event(m) =
  artist = m["artist"]
  title = m["title"]
  payload = "#{artist}|#{title}\\n"
  print("Venice DJ track event: #{artist} / #{title}")
  # Datagram is best-effort. A missing worker must never block playout.
  ignore(process.run("printf '%s' #{process.quote(payload)} | socat - UNIX-SENDTO:/run/venice-radio/dj-request.sock"))
end

def venice_dj_voice_program(music) =
  # Liquidsoap 2.2's source.on_track takes (source, metadata callback).
  music_with_events = source.on_track(music, venice_dj_voice_track_event)
  # Make MUSIC safe, not the request queue. Making an empty request queue safe
  # would make it permanently selectable and starve the music source.
  music_safe = mksafe(music_with_events)
  fallback(track_sensitive=true, [dj_voice_queue, music_safe])
end
