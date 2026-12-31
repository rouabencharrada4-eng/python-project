#!/usr/bin/env bash
# Shows, live, the Wazuh alerts of the phishing detector and of Suricata. Stop with Ctrl+C.
#   sudo bash configs/wazuh/show_alerts.sh
# Keep it open during a demo: Windows stops Ubuntu, and Wazuh with it, when nothing uses it.
ALERTS="${1:-/var/ossec/logs/alerts/alerts.json}"
[ -r "$ALERTS" ] || { echo "Cannot read $ALERTS: run it with sudo, after installing Wazuh."; exit 1; }
echo "Wazuh alerts of today, then live (Ctrl+C to stop)"
tail -n +1 -F "$ALERTS" 2>/dev/null | python3 -u -c '
import json, sys
for line in sys.stdin:
    try:
        a = json.loads(line)
        r = a["rule"]
        if {"xdr_phishing", "suricata"} & set(r["groups"]):
            text = "{}  level {:>2}  rule {}  {}".format(a["timestamp"][:19], r["level"], r["id"], r["description"])
            print("".join(c if c.isprintable() else "?" for c in text))
    except (ValueError, KeyError, TypeError):
        pass
'
