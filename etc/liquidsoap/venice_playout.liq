#!/usr/bin/liquidsoap

# Canonical Venice Tag radio playout.
# DJ speech is an optional queued source; music remains the fallback.
# Start from the repository root or adjust this include to the deployed checkout.

settings.log.file.set(true)
settings.log.file.path.set("/var/log/liquidsoap/venice.log")

%include "etc/liquidsoap/dj_voice.liq"

catalog = playlist(
  mode="randomize",
  reload_mode="watch",
  "/srv/venice-tag/media/"
)
music = normalize(target=-14.0, catalog)
music = mksafe(music)

# Preserve the existing metadata feed for the radio gateway.
def on_track_change(m) =
  filename = m["filename"]
  artist = m["artist"]
  title = m["title"]
  payload = "#{filename}|#{artist}|#{title}\\n"
  ignore(process.run("printf '%s' #{process.quote(payload)} | socat - UNIX-CONNECT:/run/venice-radio/playout.sock"))
end

music.on_metadata(on_track_change)

# The same composed source feeds Icecast and ALSA. DJ clips are selected
# only at track boundaries; an empty/unavailable DJ queue leaves music playing.
radio = venice_dj_voice_program(music)

icecast_source_password = environment.get(default="", "VENICE_ICECAST_SOURCE_PASSWORD")

output.icecast(
  %mp3(bitrate=128, samplerate=44100, stereo=true),
  host="127.0.0.1",
  port=8000,
  password=icecast_source_password,
  mount="/live.mp3",
  name="Venice Tag Radio",
  description="Local Offline Broadcast - 90291",
  url="http://venice.local",
  radio
)

output.alsa(
  device="plughw:1,0",
  fallible=true,
  radio
)
