#!/bin/sh
# Gera o arquivo de login do Nginx a partir das variaveis de ambiente.
# Sem senha ou sem token o container NAO sobe (fail-closed), para nunca expor o terminal root sem login.
set -eu

if [ -z "${NETSENTRY_UI_PASSWORD:-}" ]; then
  echo "[NetSentry] ERRO: defina NETSENTRY_UI_PASSWORD (senha do painel) no .env." >&2
  exit 1
fi
if [ -z "${NETSENTRY_API_TOKEN:-}" ]; then
  echo "[NetSentry] ERRO: defina NETSENTRY_API_TOKEN (token interno do daemon) no .env." >&2
  exit 1
fi

USER_NAME="${NETSENTRY_UI_USER:-admin}"
HASH="$(printf '%s' "$NETSENTRY_UI_PASSWORD" | openssl passwd -apr1 -stdin)"
umask 077
printf '%s:%s\n' "$USER_NAME" "$HASH" > /etc/nginx/netsentry.htpasswd
chown nginx:nginx /etc/nginx/netsentry.htpasswd 2>/dev/null || true
echo "[NetSentry] Login do painel configurado para o usuario '$USER_NAME'."
