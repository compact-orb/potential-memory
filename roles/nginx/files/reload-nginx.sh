#!/usr/bin/env bash
# Reload NGINX after Certbot renews or issues a certificate.

set -euo pipefail

if systemctl is-active --quiet nginx.service; then
    nginx -t
    systemctl reload nginx.service
fi
