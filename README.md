# lweb-mailbox (transport branch)

Orphan branch used only by the L-Web mailbox transport (`node/lweb_mailbox.py` in abbotkinney/hark-lweb,
branch `mnp-overlay-v3`). It holds sealed, signed envelopes under `v1/<recipient-fingerprint>/`.
Each entry is deleted by its recipient after reading; senders prune their own old entries.
Nothing here is code; nothing on other branches of this repo is read or changed by the transport.
Do not merge this branch.
