import json
import os
import subprocess

CONFIG_PATH = "/etc/venice-radio/fm_profile.json"
LOCK_ACK_PATH = "/etc/venice-radio/OPERATOR_AUTHORIZED"

ALLOWED_PART15_FREQS = {91.9, 107.9}


def verify_and_arm_fm() -> bool:
    if not os.path.exists(CONFIG_PATH) or not os.path.exists(LOCK_ACK_PATH):
        print("[FM-GATE] FAIL-CLOSED: Missing configuration or operator authorization.")
        return False

    with open(CONFIG_PATH, "r") as f:
        cfg = json.load(f)

    freq = float(cfg.get("frequency_mhz", 0.0))
    mode = cfg.get("authorization_mode", "none")
    max_field_uv_m = float(cfg.get("calibrated_field_strength_uv_m_at_3m", 9999))

    if mode != "part15":
        print(f"[FM-GATE] FAIL-CLOSED: Unsupported authorization mode '{mode}'.")
        return False

    if freq not in ALLOWED_PART15_FREQS:
        print(f"[FM-GATE] FAIL-CLOSED: {freq} MHz not in verified 90291 frequency list.")
        return False

    if max_field_uv_m > 250.0:
        print("[FM-GATE] FAIL-CLOSED: Exceeds Part 15.239 field strength limit (250 uV/m @ 3m).")
        return False

    print(f"[FM-GATE] ARMED: {freq} MHz (Part 15 compliant, <= 250 uV/m @ 3m).")
    return True


if __name__ == "__main__":
    if verify_and_arm_fm():
        subprocess.run(["amixer", "-c", "1", "sset", "PCM", "unmute"], check=False)
    else:
        subprocess.run(["amixer", "-c", "1", "sset", "PCM", "mute"], check=False)
