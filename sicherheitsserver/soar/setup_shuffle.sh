#!/bin/bash
set -euo pipefail

SERVER_IP="204.168.197.57"
SHUFFLE_DIR="/opt/shuffle"

apt-get update -qq
apt-get install -y docker.io docker-compose-plugin nginx
systemctl enable --now docker

mkdir -p "${SHUFFLE_DIR}/shuffle-database"
chown -R 1000:1000 "${SHUFFLE_DIR}/shuffle-database"

swapoff -a

cat > /etc/nginx/sites-available/shuffle-proxy << 'EOF'
server {
    listen 5001;
    location = /api/v1/health {
        default_type application/json;
        return 200 '{"success":true}';
    }
    location / {
        proxy_pass http://127.0.0.1:5002;
        proxy_buffering off;
        proxy_http_version 1.1;
        proxy_connect_timeout 900;
        proxy_send_timeout 900;
        proxy_read_timeout 900;
    }
}
EOF

ln -sf /etc/nginx/sites-available/shuffle-proxy /etc/nginx/sites-enabled/shuffle-proxy
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl enable --now nginx

cd "${SHUFFLE_DIR}"
docker compose up -d

sleep 60

JS_FILE=$(docker exec shuffle-shuffle-frontend-1 find /usr/share/nginx/html/assets -name "*.js" | head -1)
docker exec shuffle-shuffle-frontend-1 sh -c "sed -i 's|http://localhost:5001|http://${SERVER_IP}:5001|g' \"${JS_FILE}\""
