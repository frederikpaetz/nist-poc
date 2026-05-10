WEBHOOK_HOST = "0.0.0.0"
WEBHOOK_PORT = 5000

MIN_ALERT_LEVEL  = 10
CRITICAL_LEVEL   = 13

INCIDENT_LOG = "/opt/nist-poc/reports/incidents-final.jsonl"
ALERT_DIR    = "/opt/nist-poc/reports"
WEBHOOK_LOG  = "/opt/nist-poc/reports/soar-webhook.log"

IPTABLES_CHAIN       = "NIST_SOAR_BLOCK"
REMEDIATION_PLAYBOOK = "/opt/nist-poc/remediation.yml"
ANSIBLE_INVENTORY    = "/opt/nist-poc/inventory.yml"

RULE_BRUTE_FORCE = [5763, 5710, 5712]
RULE_ROOTCHECK   = [510, 511, 519, 520]

PROD_SERVER_IP     = "178.104.33.2"
SECURITY_SERVER_IP = "204.168.197.57"

WAZUH_API_URL  = "https://localhost:55000"
WAZUH_USER     = "admin_wazuh"
WAZUH_PASSWORD = "wazuh123"

SHUFFLE_WEBHOOK_URL = "http://localhost:3001/api/v1/hooks/webhook_nist_poc"
WAZUH_MANAGER_INSTALL_SCRIPT = "https://packages.wazuh.com/4.7/wazuh-install.sh"
