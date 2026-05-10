import subprocess
import logging
from config import REMEDIATION_PLAYBOOK, ANSIBLE_INVENTORY, CRITICAL_LEVEL

def respond(alert: dict) -> str:
    level   = int(alert.get("rule", {}).get("level", 0))
    agent   = alert.get("agent", {}).get("name", "unknown")
    rule_id = alert.get("rule", {}).get("id", "unknown")

    logging.info(f"Rootcheck-Alert: agent={agent} rule_id={rule_id} level={level}")

    if level < CRITICAL_LEVEL:
        logging.info(f"Level {level} unter Schwellenwert {CRITICAL_LEVEL}, keine Remediation")
        return f"rootcheck level {level} unter Schwellenwert, keine Aktion"

    try:
        result = subprocess.run(
            ["ansible-playbook", "-i", ANSIBLE_INVENTORY, REMEDIATION_PLAYBOOK],
            capture_output=True, text=True, timeout=300
        )
        if result.returncode == 0:
            logging.info(f"Remediation erfolgreich: agent={agent}")
            return f"Remediation-Playbook erfolgreich ausgefuehrt fuer {agent}"
        else:
            logging.error(f"Remediation fehlgeschlagen: {result.stderr[:200]}")
            return f"Remediation-Playbook fehlgeschlagen: {result.stderr[:200]}"
    except subprocess.TimeoutExpired:
        logging.error("Remediation-Playbook Timeout nach 300s")
        return "Remediation-Playbook Timeout"
    except Exception as e:
        logging.error(f"Unerwarteter Fehler bei Remediation: {e}")
        return f"Remediation-Fehler: {e}"
