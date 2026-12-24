#!/usr/bin/env bash
# Reload NGINX after Certbot renews or issues a certificate.

set -euo pipefail

usage() {
    cat << 'EOF'
Usage: reload-nginx.sh [options]

Validate NGINX configuration and reload nginx.service if it is active.

Options:
  --help, -h  Show this help message and exit

Exit codes:
  0  NGINX validated and reloaded (or service inactive)
  1  NGINX configuration test or reload failed
  2  Invalid command-line arguments
EOF
}

if (( $# > 0 )); then
    case "${1}" in
        -h|--help)
            if (( $# > 1 )); then
                printf 'ERROR: Unexpected argument: %s\n' "${2}" >&2
                usage >&2
                exit 2
            fi
            usage
            exit 0
            ;;
        *)
            printf 'ERROR: Unknown argument: %s\n' "${1}" >&2
            usage >&2
            exit 2
            ;;
    esac
fi

if systemctl is-active --quiet nginx.service; then
    nginx -t
    systemctl reload nginx.service
fi
