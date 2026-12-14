#!/bin/sh
# OpenPassword container entrypoint.
set -e

# Derive PUBLIC_URL (used for links in emails and SSO redirects) from DOMAIN/HTTPS_PORT
# when it isn't set explicitly, e.g. DOMAIN=vault.example.com → https://vault.example.com.
if [ -z "$PUBLIC_URL" ] && [ -n "$DOMAIN" ]; then
  case "${HTTPS_PORT:-443}" in
    443) PUBLIC_URL="https://$DOMAIN" ;;
    *) PUBLIC_URL="https://$DOMAIN:$HTTPS_PORT" ;;
  esac
  export PUBLIC_URL
fi

exec "$@"
