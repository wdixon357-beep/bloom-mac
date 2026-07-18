"""User preferences, persisted to ~/Bloom/settings.json.

Small, dependency-free key/value store with sane defaults. Anything the UI or
menu-bar app needs to remember lives here.
"""
from __future__ import annotations

import json
import os
import threading

from .util import HOME

_PATH = HOME / "Bloom" / "settings.json"
_lock = threading.Lock()

DEFAULTS = {
    "alerts_enabled": True,
    "disk_alert_percent": 90,      # warn when disk usage >= this
    "memory_alert_pressure": True,  # warn on macOS "critical" memory pressure
    "malware_alerts": True,         # warn if a scan finds threats
    "signature_auto_update": True,  # keep ClamAV signatures fresh
    "remote_access": False,         # let phone/tablet reach the dashboard over Wi-Fi
}


def load():
    data = dict(DEFAULTS)
    try:
        with open(_PATH) as fh:
            saved = json.load(fh)
        if isinstance(saved, dict):
            data.update({k: saved[k] for k in saved if k in DEFAULTS})
    except (OSError, ValueError):
        pass
    return data


def save(updates):
    with _lock:
        data = load()
        for k, v in (updates or {}).items():
            if k in DEFAULTS:
                data[k] = v
        try:
            os.makedirs(os.path.dirname(str(_PATH)), exist_ok=True)
            with open(_PATH, "w") as fh:
                json.dump(data, fh, indent=2)
        except OSError as e:
            return {"ok": False, "error": str(e), "settings": data}
    return {"ok": True, "settings": data}


def get(key):
    return load().get(key, DEFAULTS.get(key))
