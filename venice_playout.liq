#!/usr/bin/liquidsoap

settings.log.file.set(true)
settings.log.file.path.set("/var/log/liquidsoap/venice.log")

catalog = playlist(
  mode="randomize",
  reload_mode="watch",
  "/srv/venice-tag/media/"
)
radio = normalize(target=-14.0, catalog)
radio = mksafe(radio)

def on_track_change(m) =
  filename = m["filename"]
  artist = m["artist"]
  title = m["title"]
  payload = "#{filename}|#{artist}|#{title}\n"
  ignore(process.run("printf '%s' #{process.quote(payload)} | socat - UNIX-CONNECT:/run/venice-radio/playout.sock"))
end

radio.on_metadata(on_track_change)

output.icecast(
  %mp3(bitrate=128, samplerate=44100, stereo=true),
  host="127.0.0.1",
  port=8000,
  password="venice-src-secret",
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
