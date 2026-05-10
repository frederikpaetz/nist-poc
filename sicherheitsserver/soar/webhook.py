import json
import logging
import subprocess
from datetime import datetime, timezone
from flask import Flask, request, jsonify
from config import (WEBHOOK_HOST, WEBHOOK_PORT, INCIDENT_LOG,
                    WEBHOOK_LOG, RULE_BRUTE_FORCE, RULE_ROOTCHECK,
                    MIN_ALERT_LEVEL)
import brute_force_ssh
import wazuh_rootcheck

app = Flask(__name__)
logging.basicConfig(
    filename=WEBHOOK_LOG,
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)

def log_incident(alert: dict, action: str) -> None:
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rule_id":   alert.get("rule", {}).get("id"),
        "level":     alert.get("rule", {}).get("level"),
        "src_ip":    alert.get("data", {}).get("srcip", "unknown"),
        "agent":     alert.get("agent", {}).get("name", "unknown"),
        "action":    action
    }
    with open(INCIDENT_LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "nist-soar-webhook"}), 200

@app.route("/webhook", methods=["POST"])
def webhook():
    alert = request.get_json(silent=True)
    if not alert:
        return jsonify({"error": "kein gueltiges JSON"}), 400

    level   = int(alert.get("rule", {}).get("level", 0))
    rule_id = int(alert.get("rule", {}).get("id", 0))
    logging.info(f"Alert empfangen: level={level} rule_id={rule_id}")

    if level < MIN_ALERT_LEVEL:
        return jsonify({"status": "ignored", "reason": "level zu niedrig"}), 200

    if rule_id in RULE_BRUTE_FORCE:
        action = brute_force_ssh.respond(alert)
    elif rule_id in RULE_ROOTCHECK:
        action = wazuh_rootcheck.respond(alert)
    else:
        action = "keine passende Regel"

    log_incident(alert, action)
    logging.info(f"Aktion ausgefuehrt: {action}")
    return jsonify({"status": "processed", "action": action}), 200

if __name__ == "__main__":
    app.run(host=WEBHOOK_HOST, port=WEBHOOK_PORT)
