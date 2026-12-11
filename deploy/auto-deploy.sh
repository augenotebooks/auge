#!/bin/bash
# AUGE Loja - auto-deploy: roda no servidor (Cron do aaPanel, como root, a cada 5 min).
# Baixa o GitHub, e se houver commit novo, copia os arquivos para o conteiner
# auge-loja, refaz o build e reinicia o conteiner. Nao mexe em estoque/produtos.
set -u
REPO_DIR="/root/auge-deploy"
LAST_FILE="/root/auge-deploy-last-sha"
LOG="/var/log/auge-deploy.log"
echo "$(date '+%F %T') verificando GitHub..." >> "$LOG"
if [ ! -d "$REPO_DIR/.git" ]; then
  git clone --depth 1 https://github.com/augenotebooks/auge.git "$REPO_DIR" >> "$LOG" 2>&1 || exit 1
fi
cd "$REPO_DIR" || exit 1
git fetch origin main >> "$LOG" 2>&1
NEW_SHA=$(git rev-parse origin/main)
OLD_SHA=$(cat "$LAST_FILE" 2>/dev/null || echo "")
if [ "$NEW_SHA" = "$OLD_SHA" ]; then
  echo "$(date '+%F %T') sem mudanca ($NEW_SHA)" >> "$LOG"
  exit 0
fi
echo "$(date '+%F %T') novo commit $NEW_SHA, atualizando..." >> "$LOG"
git reset --hard origin/main >> "$LOG" 2>&1 || exit 1
# Copia para o conteiner apenas os arquivos que o repo tem e que sao seguros copiar.
# server.ts e package.json NAO sao copiados: o conteiner tem ajustes proprios deles.
docker cp "$REPO_DIR/index.html" auge-loja:/app/index.html >> "$LOG" 2>&1
if [ -d "$REPO_DIR/src" ]; then
  docker cp "$REPO_DIR/src" auge-loja:/app/src >> "$LOG" 2>&1
  docker cp "$REPO_DIR/server" auge-loja:/app/server >> "$LOG" 2>&1 || true
  docker cp "$REPO_DIR/public" auge-loja:/app/public >> "$LOG" 2>&1 || true
fi
docker exec -u root auge-loja npm run build >> "$LOG" 2>&1 || { echo "build falhou" >> "$LOG"; exit 1; }
docker exec -u root auge-loja sh -c 'cp -r /app/src/assets/images /app/dist/src/assets/ 2>/dev/null; chown -R node:node /app/dist 2>/dev/null; true' >> "$LOG" 2>&1
docker restart auge-loja >> "$LOG" 2>&1
echo "$NEW_SHA" > "$LAST_FILE"
echo "$(date '+%F %T') deploy concluido: $NEW_SHA" >> "$LOG"
