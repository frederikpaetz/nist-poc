import subprocess
import logging
from config import IPTABLES_CHAIN, CRITICAL_LEVEL

def _ensure_chain() -> None:
    result = subprocess.run(
        ["iptables", "-L", IPTABLES_CHAIN], capture_output=True
    )
    if result.returncode != 0:
        subprocess.run(["iptables", "-N", IPTABLES_CHAIN], check=True)
        subprocess.run(
            ["iptables", "-I", "INPUT", "1", "-j", IPTABLES_CHAIN], check=True
        )

def respond(alert: dict) -> str:
    src_ip = alert.get("data", {}).get("srcip")
    level  = int(alert.get("rule", {}).get("level", 0))

    if not src_ip or src_ip in ("unknown", "127.0.0.1"):
        return f"keine gueltige Quell-IP: {src_ip}"

    if level < CRITICAL_LEVEL:
        logging.info(f"Level {level} < {CRITICAL_LEVEL}, keine Sperrung fuer {src_ip}")
        return f"level {level} unter Schwellenwert, keine Aktion"

    try:
        _ensure_chain()
        check = subprocess.run(
            ["iptables", "-C", IPTABLES_CHAIN, "-s", src_ip, "-j", "DROP"],
            capture_output=True
        )
        if check.returncode == 0:
            return f"{src_ip} bereits gesperrt"
        subprocess.run(
            ["iptables", "-A", IPTABLES_CHAIN, "-s", src_ip, "-j", "DROP"],
            check=True
        )
        logging.info(f"IP gesperrt: {src_ip}")
        return f"IP {src_ip} in {IPTABLES_CHAIN} gesperrt"
    except subprocess.CalledProcessError as e:
        logging.error(f"iptables-Fehler: {e}")
        return f"Fehler bei IP-Sperrung: {e}"
