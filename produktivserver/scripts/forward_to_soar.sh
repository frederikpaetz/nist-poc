#!/bin/bash
SOAR_URL="http://204.168.197.57:5000/webhook"
ALERT_LEVEL="${ALERT_LEVEL:-0}"
RULE_ID="${RULE_ID:-}"
SRC_IP="${SRC_IP:-unknown}"
AGENT="${AGENT_NAME:-unknown}"

if [ "${ALERT_LEVEL}" -lt 10 ]; then
  exit 0
fi

PAYLOAD=$(cat <<JSON
{
  "alert_level": ${ALERT_LEVEL},
  "rule_id":     "${RULE_ID}",
  "src_ip":      "${SRC_IP}",
  "agent":       "${AGENT}",
  "timestamp":   "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
JSON
)

curl -s -X POST "${SOAR_URL}" \
  -H "Content-Type: application/json" \
  -d "${PAYLOAD}" \
  --max-time 5 \
  --retry 2 \
  >> /var/log/forward_to_soar.log 2>&1

exit 0
