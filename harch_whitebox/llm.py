
"""Gateway client (mirrors harch-pentest conventions)."""
from __future__ import annotations

import json
import os
import urllib.request


def call_model(system: str, user: str) -> str:
    url = os.environ.get("HARCH_API_URL")
    key = os.environ.get("HARCH_API_KEY")
    if not url or not key:
        return ""            # offline: invalid JSON -> audit falls back to heuristics
    body = json.dumps({
        "model": "harch-whitebox-v0.1",
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user}],
        "max_tokens": 2048, "temperature": 0.1,
    }).encode()
    req = urllib.request.Request(
        url.rstrip("/") + "/v1/chat/completions", data=body,
        headers={"Authorization": f"Bearer {key}",
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())["choices"][0]["message"]["content"]
