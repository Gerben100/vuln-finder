"""
Webhook alerting (stdlib only, no pip dependencies).

Events:
  new_finding_high  — new MAJOR/HIGH/CRITICAL finding confirmed
  all_sessions_fail — all recent sessions for a project failed
  research_done     — project exhausted RESEARCH_HOURS budget
  container_fail    — container failed to start or crashed
"""
import json
import logging
import os
import urllib.request

log = logging.getLogger("alerts")

WEBHOOK_URL = os.environ.get("ALERT_WEBHOOK_URL", "")
ALERT_EVENTS = {
    e.strip()
    for e in os.environ.get("ALERT_EVENTS", "new_finding_high,all_sessions_fail,container_fail").split(",")
    if e.strip()
}


def send(event: str, project: str, detail: str = "") -> bool:
    if not WEBHOOK_URL or event not in ALERT_EVENTS:
        return False
    payload = json.dumps({
        "event": event,
        "project": project,
        "detail": detail,
    }).encode()
    req = urllib.request.Request(
        WEBHOOK_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status < 400
    except Exception:
        log.warning("Alert delivery failed for %s/%s", event, project, exc_info=True)
        return False
