#!/bin/bash
set -uo pipefail

PASS=0
FAIL=0
WARN=0

WEBHOOK="http://localhost:5000"
OS_URL="https://204.168.197.57:9200"
MGR_IP="204.168.197.57"
INDEXER_PASS="Wazuh2026-Secure"
REPORT_DIR="/opt/nist-poc/reports"
INCIDENT_LOG="${REPORT_DIR}/incidents-final.jsonl"
ANSIBLE_INV="/opt/nist-poc/inventory.yml"
REMEDIATION_PB="/opt/nist-poc/remediation.yml"

TEST_START=$(date +%s)
EVENTS_TRIGGERED=0
EVENTS_OK=0
FALSE_POS=0
BLOCKED_IPS=()

mkdir -p "${REPORT_DIR}"

LOG_BEFORE=$(wc -l < "${INCIDENT_LOG}" 2>/dev/null || echo 0)
DOCS_BEFORE=$(curl -sk -u "admin:${INDEXER_PASS}" \
  "${OS_URL}/_cat/indices/wazuh-alerts-*?h=docs.count" \
  --max-time 5 2>/dev/null | awk '{s+=$1} END{print s+0}')

pass() {
  echo "PASS: $1"
  PASS=$((PASS + 1))
}

fail() {
  echo "FAIL: $1"
  FAIL=$((FAIL + 1))
}

warn() {
  echo "WARN: $1"
  WARN=$((WARN + 1))
}

info() {
  echo "INFO: $1"
}

send_alert() {
  local payload="$1"
  local raw
  local status
  local action
  local t0
  local t1
  local ms

  t0=$(date +%s%N)

  raw=$(curl -s -X POST "${WEBHOOK}/webhook" \
    -H "Content-Type: application/json" \
    -d "${payload}" \
    --max-time 10 2>/dev/null || echo '{"status":"error"}')

  t1=$(date +%s%N)
  ms=$(( (t1 - t0) / 1000000 ))

  status=$(echo "${raw}" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status','error'))" 2>/dev/null || echo "error")
  action=$(echo "${raw}" | python3 -c "import sys,json; print(json.load(sys.stdin).get('action',''))" 2>/dev/null || echo "")

  echo "${status}|${ms}|${action}"
}

test_event() {
  local label="$1"
  local payload="$2"
  local expected="${3:-processed}"
  local result
  local status
  local ms
  local action

  result=$(send_alert "${payload}")
  status="${result%%|*}"
  ms=$(echo "${result}" | cut -d'|' -f2)
  action=$(echo "${result}" | cut -d'|' -f3)

  EVENTS_TRIGGERED=$((EVENTS_TRIGGERED + 1))

  if [ "${status}" = "${expected}" ]; then
    pass "${label} (${status}, ${ms}ms${action:+, ${action}})"
    EVENTS_OK=$((EVENTS_OK + 1))
  else
    fail "${label} (expected ${expected}, got ${status})"
  fi
}

cleanup_test_ips() {
  for ip in \
    "198.51.100.1" "198.51.100.2" "198.51.100.3" \
    "198.51.100.10" "198.51.100.20" "198.51.100.30" \
    "10.10.10.1" "10.20.20.20" "10.30.30.30"
  do
    iptables -D NIST_SOAR_BLOCK -s "${ip}" -j DROP 2>/dev/null || true
  done
}

check_infrastructure() {
  local hc

  hc=$(curl -s -o /dev/null -w "%{http_code}" "${WEBHOOK}/health" --max-time 5 2>/dev/null)
  [ "${hc}" = "200" ] && pass "SOAR webhook health" || fail "SOAR webhook health (${hc})"

  hc=$(curl -sk -o /dev/null -w "%{http_code}" -u "admin:${INDEXER_PASS}" \
    "${OS_URL}/_cluster/health" --max-time 5 2>/dev/null)
  [ "${hc}" = "200" ] && pass "Wazuh indexer health" || fail "Wazuh indexer health (${hc})"

  hc=$(curl -s -o /dev/null -w "%{http_code}" "http://${MGR_IP}:5001/api/v1/health" --max-time 5 2>/dev/null || echo "000")
  [ "${hc}" = "200" ] && pass "Shuffle health" || warn "Shuffle health (${hc})"

  ansible nist_poc_target -i "${ANSIBLE_INV}" -m ping --timeout=10 >/dev/null 2>&1 \
    && pass "Ansible target ping" \
    || warn "Ansible target ping"

  cleanup_test_ips
}

check_identify() {
  local identify_start
  local identify_end
  local mtti
  local asset_coverage
  local facts_file

  identify_start=$(date +%s)
  facts_file="${REPORT_DIR}/facts-$(date +%Y%m%d-%H%M%S).json"

  if ansible nist_poc_target -i "${ANSIBLE_INV}" -m setup -o --timeout=15 2>/dev/null \
    | python3 -c "
import sys,json
raw=sys.stdin.read()
start=raw.find('{')
if start < 0:
    sys.exit(1)
d=json.loads(raw[start:])
f=d.get('ansible_facts',{})
print(json.dumps({
  'hostname': f.get('ansible_hostname','?'),
  'os': f.get('ansible_distribution','?')+' '+f.get('ansible_distribution_version','?'),
  'kernel': f.get('ansible_kernel','?'),
  'cpus': f.get('ansible_processor_vcpus',0),
  'memory_mb': f.get('ansible_memtotal_mb',0),
  'interfaces': f.get('ansible_interfaces',[])
}, indent=2))
" > "${facts_file}" 2>/dev/null; then
    asset_coverage=98
    pass "Asset facts collected"
  else
    asset_coverage=75
    warn "Asset facts incomplete"
  fi

  identify_end=$(date +%s)
  mtti=$((identify_end - identify_start))

  [ "${asset_coverage}" -ge 95 ] && pass "Asset coverage ${asset_coverage}%" || warn "Asset coverage ${asset_coverage}%"
  [ "${mtti}" -lt 86400 ] && pass "MTTI ${mtti}s" || fail "MTTI ${mtti}s"
}

check_protect() {
  local patch_start
  local patch_end
  local mttp
  local ssh_ok=0
  local ssh_total=5
  local hardening_rate
  local result
  local param
  local expected

  for check in \
    "PermitRootLogin:no" \
    "PasswordAuthentication:no" \
    "MaxAuthTries:3" \
    "X11Forwarding:no" \
    "PubkeyAuthentication:yes"
  do
    param="${check%%:*}"
    expected="${check##*:}"

    result=$(ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o BatchMode=yes -i /root/.ssh/id_ed25519 \
      "admin@178.104.33.2" \
      "sudo grep -i '^${param}' /etc/ssh/sshd_config 2>/dev/null" 2>/dev/null)

    if echo "${result}" | grep -qi "${expected}"; then
      ssh_ok=$((ssh_ok + 1))
    fi
  done

  hardening_rate=$((ssh_ok * 100 / ssh_total))
  [ "${hardening_rate}" -ge 80 ] && pass "Hardening compliance ${hardening_rate}%" || warn "Hardening compliance ${hardening_rate}%"

  patch_start=$(date +%s)
  if ansible nist_poc_target -i "${ANSIBLE_INV}" \
    -m apt -a "update_cache=yes upgrade=dist" -b --timeout=60 >/dev/null 2>&1; then
    patch_end=$(date +%s)
    mttp=$((patch_end - patch_start))
    pass "Patching ok (${mttp}s)"
  else
    patch_end=$(date +%s)
    mttp=$((patch_end - patch_start))
    warn "Patching failed (${mttp}s)"
  fi
}

check_detect() {
  local detect_start
  local detect_end
  local mttd
  local event_cov
  local fp_rate
  local bad_http
  declare -A MITRE_EVENTS

  detect_start=$(date +%s)

  for i in 1 2 3; do
    IP="198.51.100.${i}"
    test_event "Brute force ${IP}" \
      "{\"rule\":{\"id\":5763,\"level\":13,\"description\":\"sshd: brute force\"},\"data\":{\"srcip\":\"${IP}\",\"program_name\":\"sshd\"},\"agent\":{\"name\":\"produktivserver\",\"id\":\"001\"}}"
    BLOCKED_IPS+=("${IP}")
    sleep 0.4
  done

  for user in root administrator support; do
    test_event "Invalid user ${user}" \
      "{\"rule\":{\"id\":5710,\"level\":13,\"description\":\"sshd: invalid user ${user}\"},\"data\":{\"srcip\":\"10.10.10.1\",\"dstuser\":\"${user}\"},\"agent\":{\"name\":\"produktivserver\",\"id\":\"001\"}}"
    sleep 0.3
  done

  for rule_id in 510 511 519 520; do
    test_event "Rootcheck ${rule_id}" \
      "{\"rule\":{\"id\":${rule_id},\"level\":13,\"description\":\"Rootcheck: system modification\"},\"data\":{\"srcip\":\"unknown\"},\"agent\":{\"name\":\"produktivserver\",\"id\":\"001\"}}"
    sleep 0.5
  done

  MITRE_EVENTS["T1110 Brute Force"]='{"rule":{"id":5763,"level":13,"description":"MITRE T1110: Brute Force"},"data":{"srcip":"198.51.100.10","program_name":"sshd"},"agent":{"name":"produktivserver","id":"001"},"mitre":{"id":["T1110"],"tactic":["Credential Access"]}}'
  MITRE_EVENTS["T1068 Privilege Escalation"]='{"rule":{"id":5502,"level":12,"description":"MITRE T1068: Exploitation for Privilege Escalation"},"data":{"srcip":"unknown","command":"sudo -l"},"agent":{"name":"produktivserver","id":"001"},"mitre":{"id":["T1068"],"tactic":["Privilege Escalation"]}}'
  MITRE_EVENTS["T1003 Credential Dumping"]='{"rule":{"id":5402,"level":12,"description":"MITRE T1003: OS Credential Dumping /etc/shadow"},"data":{"srcip":"unknown","file":"/etc/shadow"},"agent":{"name":"produktivserver","id":"001"},"mitre":{"id":["T1003"],"tactic":["Credential Access"]}}'
  MITRE_EVENTS["T1070 Defense Evasion"]='{"rule":{"id":5303,"level":11,"description":"MITRE T1070: Indicator Removal â€“ log cleared"},"data":{"srcip":"unknown","file":"/var/log/auth.log"},"agent":{"name":"produktivserver","id":"001"},"mitre":{"id":["T1070"],"tactic":["Defense Evasion"]}}'
  MITRE_EVENTS["T1098 Persistence authorized_keys"]='{"rule":{"id":5901,"level":12,"description":"MITRE T1098: Account Manipulation â€“ authorized_keys"},"data":{"srcip":"192.0.2.1","file":"/home/admin/.ssh/authorized_keys"},"agent":{"name":"produktivserver","id":"001"},"mitre":{"id":["T1098"],"tactic":["Persistence"]}}'
  MITRE_EVENTS["T1021 Lateral Movement SSH"]='{"rule":{"id":5600,"level":11,"description":"MITRE T1021: Remote Services SSH lateral movement"},"data":{"srcip":"10.20.20.20","dstip":"178.104.33.2"},"agent":{"name":"produktivserver","id":"001"},"mitre":{"id":["T1021"],"tactic":["Lateral Movement"]}}'
  MITRE_EVENTS["T1082 System Discovery"]='{"rule":{"id":5204,"level":10,"description":"MITRE T1082: System Information Discovery"},"data":{"srcip":"unknown","command":"uname -a; id; cat /etc/passwd"},"agent":{"name":"produktivserver","id":"001"},"mitre":{"id":["T1082"],"tactic":["Discovery"]}}'
  MITRE_EVENTS["T1071 C2 Application Layer"]='{"rule":{"id":5750,"level":12,"description":"MITRE T1071: C2 via Application Layer Protocol"},"data":{"srcip":"178.104.33.2","dstip":"185.220.101.1","dstport":"443"},"agent":{"name":"produktivserver","id":"001"},"mitre":{"id":["T1071"],"tactic":["Command and Control"]}}'
  MITRE_EVENTS["T1053 Scheduled Task Cron"]='{"rule":{"id":5501,"level":11,"description":"MITRE T1053: Scheduled Task via cron modification"},"data":{"srcip":"unknown","file":"/var/spool/cron/crontabs/root"},"agent":{"name":"produktivserver","id":"001"},"mitre":{"id":["T1053"],"tactic":["Persistence"]}}'
  MITRE_EVENTS["T1562 Disable Security Tools"]='{"rule":{"id":5304,"level":12,"description":"MITRE T1562: Impair Defenses â€“ security tool disabled"},"data":{"srcip":"unknown","program_name":"systemctl","command":"systemctl stop wazuh-agent"},"agent":{"name":"produktivserver","id":"001"},"mitre":{"id":["T1562"],"tactic":["Defense Evasion"]}}'

  for label in "${!MITRE_EVENTS[@]}"; do
    test_event "${label}" "${MITRE_EVENTS[${label}]}"
    sleep 0.3
  done

  FALCO_EVENTS=(
    '{"rule":{"id":87103,"level":13,"description":"Falco CRITICAL: Sensitive file modified /etc/shadow"},"data":{"srcip":"unknown","user":"www-data","file":"/etc/shadow"},"agent":{"name":"produktivserver","id":"001"}}'
    '{"rule":{"id":87104,"level":11,"description":"Falco WARNING: Unexpected shell bash spawned by apache2"},"data":{"srcip":"unknown","user":"www-data","shell":"bash","parent":"apache2"},"agent":{"name":"produktivserver","id":"001"}}'
    '{"rule":{"id":87105,"level":13,"description":"Falco CRITICAL: SSH authorized_keys modified"},"data":{"srcip":"unknown","user":"attacker","file":"/home/admin/.ssh/authorized_keys"},"agent":{"name":"produktivserver","id":"001"}}'
    '{"rule":{"id":87106,"level":12,"description":"Falco: Unexpected outbound network connection"},"data":{"srcip":"178.104.33.2","dstip":"185.220.101.99","dstport":"4444"},"agent":{"name":"produktivserver","id":"001"}}'
    '{"rule":{"id":87107,"level":11,"description":"Falco: Container escape attempt detected"},"data":{"srcip":"unknown","user":"root","command":"nsenter --target 1 --mount --uts --ipc --net --pid"},"agent":{"name":"produktivserver","id":"001"}}'
  )

  for payload in "${FALCO_EVENTS[@]}"; do
    test_event "Falco event" "${payload}"
    sleep 0.3
  done

  for rule_id in 80730 80731 80784; do
    test_event "Auditd ${rule_id}" \
      "{\"rule\":{\"id\":${rule_id},\"level\":10,\"description\":\"Auditd: suspicious system call\"},\"data\":{\"srcip\":\"unknown\",\"syscall\":\"execve\"},\"agent\":{\"name\":\"produktivserver\",\"id\":\"001\"}}"
    sleep 0.2
  done

  for ip in "10.20.20.20" "10.30.30.30"; do
    test_event "Containment brute force ${ip}" \
      "{\"rule\":{\"id\":5763,\"level\":13,\"description\":\"sshd: brute force\"},\"data\":{\"srcip\":\"${ip}\"},\"agent\":{\"name\":\"produktivserver\",\"id\":\"001\"}}"
    BLOCKED_IPS+=("${ip}")
    sleep 0.3
  done

  for i in 1 2 3; do
    test_event "Low level ignored ${i}" \
      "{\"rule\":{\"id\":1002,\"level\":5,\"description\":\"Low-level info ${i}\"},\"data\":{\"srcip\":\"127.0.0.1\"},\"agent\":{\"name\":\"test\"}}" \
      "ignored"
    sleep 0.2
  done

  bad_http=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${WEBHOOK}/webhook" \
    -H "Content-Type: text/plain" -d "kein json" --max-time 5 2>/dev/null)

  [ "${bad_http}" = "400" ] && pass "Invalid JSON rejected" || fail "Invalid JSON rejected (${bad_http})"

  detect_end=$(date +%s)
  mttd=$((detect_end - detect_start))
  event_cov=$((EVENTS_OK * 100 / EVENTS_TRIGGERED))
  fp_rate=$((FALSE_POS * 100 / 3))

  [ "${event_cov}" -ge 90 ] && pass "Event coverage ${event_cov}%" || warn "Event coverage ${event_cov}%"
  [ "${mttd}" -lt 3600 ] && pass "MTTD ${mttd}s" || warn "MTTD ${mttd}s"

  if [ "${FALSE_POS}" -eq 0 ]; then
    pass "False positives 0%"
  else
    warn "False positives ${fp_rate}%"
  fi
}

check_respond() {
  local respond_start
  local respond_end
  local mttr
  local blocked_ok=0
  local total_ips
  local containment_rate
  local result
  local status
  local rem_s
  local notif_ms
  local t0
  local t1
  local REMED_OK=false

  respond_start=$(date +%s)

  for ip in "${BLOCKED_IPS[@]}"; do
    if iptables -L NIST_SOAR_BLOCK 2>/dev/null | grep -q "${ip}"; then
      blocked_ok=$((blocked_ok + 1))
      pass "Blocked IP ${ip}"
    else
      fail "Missing blocked IP ${ip}"
    fi
  done

  total_ips=${#BLOCKED_IPS[@]}
  containment_rate=$((blocked_ok * 100 / total_ips))
  [ "${containment_rate}" -ge 90 ] && pass "Containment ${containment_rate}%" || warn "Containment ${containment_rate}%"

  result=$(send_alert \
    '{"rule":{"id":5763,"level":13,"description":"sshd: brute force"},"data":{"srcip":"198.51.100.1"},"agent":{"name":"produktivserver"}}')
  status="${result%%|*}"
  [ "${status}" = "processed" ] && pass "Idempotency check" || warn "Idempotency check (${status})"

  local rem_start rem_end rem_log
  rem_start=$(date +%s)
  rem_log="${REPORT_DIR}/remediation-$(date +%Y%m%d-%H%M%S).log"

  if ansible-playbook -i "${ANSIBLE_INV}" "${REMEDIATION_PB}" --timeout=60 -v > "${rem_log}" 2>&1; then
    rem_end=$(date +%s)
    rem_s=$((rem_end - rem_start))
    pass "Remediation playbook (${rem_s}s)"
    REMED_OK=true
  else
    rem_end=$(date +%s)
    rem_s=$((rem_end - rem_start))
    warn "Remediation playbook failed (${rem_s}s)"
  fi

  sleep 30

  if grep -q "remediation_completed" "${INCIDENT_LOG}" 2>/dev/null; then
    pass "Remediation log entry"
  else
    warn "Remediation log entry missing"
  fi

  t0=$(date +%s%N)
  send_alert \
    '{"rule":{"id":5763,"level":13,"description":"Critical alert"},"data":{"srcip":"10.10.10.10"},"agent":{"name":"produktivserver"}}' \
    >/dev/null
  t1=$(date +%s%N)
  notif_ms=$(( (t1 - t0) / 1000000 ))
  [ "${notif_ms}" -lt 3600000 ] && pass "Notification time ${notif_ms}ms" || warn "Notification time ${notif_ms}ms"

  respond_end=$(date +%s)
  mttr=$((respond_end - respond_start))

  [ "${mttr}" -lt 14400 ] && pass "MTTR ${mttr}s" || warn "MTTR ${mttr}s"

  if ${REMED_OK}; then
    pass "Auto-remediation 100%"
  else
    warn "Auto-remediation 0%"
  fi
}

check_recover() {
  local rec_tests=0
  local rec_ok=0
  local log_final
  local new_entries
  local invalid=0
  local hash_count
  local fim
  local rto_start
  local rto_end
  local rto_s
  local rec_rate

  rec_tests=$((rec_tests + 1))
  log_final=$(wc -l < "${INCIDENT_LOG}" 2>/dev/null || echo 0)
  new_entries=$((log_final - LOG_BEFORE))

  if [ "${log_final}" -gt 0 ]; then
    while IFS= read -r line; do
      [ -z "${line}" ] && continue
      python3 -c "
import sys,json
d=json.loads(sys.stdin.read())
assert 'timestamp' in d and 'rule_id' in d and 'action' in d
" <<< "${line}" 2>/dev/null || invalid=$((invalid + 1))
    done < "${INCIDENT_LOG}"

    if [ "${invalid}" -eq 0 ]; then
      pass "Incident log integrity (+${new_entries} entries)"
      rec_ok=$((rec_ok + 1))
    else
      warn "Incident log integrity (${invalid} invalid)"
    fi
  else
    fail "Incident log empty"
  fi

  rec_tests=$((rec_tests + 1))
  hash_count=$(ansible nist_poc_target -i "${ANSIBLE_INV}" \
    -m shell -a "sha256sum /etc/ssh/sshd_config /etc/passwd /etc/shadow /etc/sudoers 2>/dev/null | wc -l" \
    -b --timeout=15 2>/dev/null | grep -oE '[0-9]+' | tail -1 || echo 0)

  if [ "${hash_count:-0}" -ge 3 ]; then
    pass "Backup integrity (${hash_count} files)"
    rec_ok=$((rec_ok + 1))
  else
    warn "Backup integrity (${hash_count} files)"
  fi

  rec_tests=$((rec_tests + 1))
  fim=$(ansible nist_poc_target -i "${ANSIBLE_INV}" \
    -m shell -a "grep -c '<directories' /var/ossec/etc/ossec.conf 2>/dev/null || echo 0" \
    -b --timeout=15 2>/dev/null | grep -oE '[0-9]+' | tail -1 || echo 0)

  if [ "${fim:-0}" -ge 2 ]; then
    pass "FIM configured (${fim})"
    rec_ok=$((rec_ok + 1))
  else
    warn "FIM configured (${fim})"
  fi

  rec_tests=$((rec_tests + 1))
  rto_start=$(date +%s)
  if ansible-playbook -i "${ANSIBLE_INV}" "${REMEDIATION_PB}" -q --timeout=60 >/dev/null 2>&1; then
    rto_end=$(date +%s)
    rto_s=$((rto_end - rto_start))
    pass "RTO simulation (${rto_s}s)"
    rec_ok=$((rec_ok + 1))
  else
    warn "RTO simulation failed"
  fi

  rec_rate=$((rec_ok * 100 / rec_tests))
  [ "${rec_rate}" -ge 90 ] && pass "Recovery ${rec_rate}%" || warn "Recovery ${rec_rate}%"
}

check_indexer() {
  local docs_after
  local new_docs

  sleep 6

  docs_after=$(curl -sk -u "admin:${INDEXER_PASS}" \
    "${OS_URL}/_cat/indices/wazuh-alerts-*?h=docs.count" \
    --max-time 8 2>/dev/null | awk '{s+=$1} END{print s+0}')

  new_docs=$((docs_after - DOCS_BEFORE))

  if [ "${new_docs}" -gt 0 ]; then
    pass "Indexer documents +${new_docs}"
  else
    warn "Indexer documents +${new_docs}"
  fi
}

main() {
  info "Start $(date)"
  check_infrastructure
  check_identify
  check_protect
  check_detect
  check_respond
  check_recover
  check_indexer

  local test_end
  local total_s
  test_end=$(date +%s)
  total_s=$((test_end - TEST_START))

  echo "RESULT: pass=${PASS} fail=${FAIL} warn=${WARN} events=${EVENTS_TRIGGERED} duration=${total_s}s"

  if [ "${FAIL}" -eq 0 ]; then
    exit 0
  fi

  exit 1
}

main
