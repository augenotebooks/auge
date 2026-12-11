#!/bin/bash
# AUGE Loja - auto-deploy: roda no servidor (Cron do aaPanel, como root, a cada 5 min).
# Repo oficial do site: augenotebooks/auge-notebook (o repo 'auge' antigo esta incompleto).
# Baixa o GitHub, e se houver commit novo, copia os arquivos para o conteiner
# auge-loja, refaz o build e reinicia o conteiner.
# NUNCA copia server/data nem public/uploads: ali ficam estoque e uploads reais.
set -u
REPO="augenotebooks/auge-notebook"
REPO_DIR="/root/auge-deploy"
LAST_FILE="/root/auge-deploy-last-sha"
LOG="/var/log/auge-deploy.log"
echo "$(date '+%F %T') verificando GitHub ($REPO)..." >> "$LOG"
if [ ! -d "$REPO_DIR/.git" ]; then
  rm -rf "$REPO_DIR"
  git clone --depth 1 "https://github.com/$REPO.git" "$REPO_DIR" >> "$LOG" 2>&1 || exit 1
fi
cd "$REPO_DIR" || exit 1
git fetch origin main >> "$LOG" 2>&1
git remote set-url origin "https://github.com/$REPO.git" >> "$LOG" 2>&1
NEW_SHA=$(git rev-parse origin/main)
OLD_SHA=$(cat "$LAST_FILE" 2>/dev/null || echo "")
if [ "$NEW_SHA" = "$OLD_SHA" ]; then
  echo "$(date '+%F %T') sem mudanca ($NEW_SHA)" >> "$LOG"
  exit 0
fi
echo "$(date '+%F %T') novo commit $NEW_SHA, atualizando..." >> "$LOG"
git reset --hard origin/main >> "$LOG" 2>&1 || exit 1
docker cp "$REPO_DIR/index.html" auge-loja:/app/index.html >> "$LOG" 2>&1
if [ -d "$REPO_DIR/src" ]; then
  docker cp "$REPO_DIR/src" auge-loja:/app/src >> "$LOG" 2>&1
fi
# server: so os arquivos .ts da raiz, nunca a pasta data (estoque)
for f in "$REPO_DIR"/server/*.ts; do
  [ -e "$f" ] && docker cp "$f" auge-loja:/app/server/ >> "$LOG" 2>&1
done
if [ -d "$REPO_DIR/public" ]; then
  docker exec -u root auge-loja sh -c 'rm -rf /tmp/public-new && mkdir -p /tmp/public-new' >> "$LOG" 2>&1
  docker cp "$REPO_DIR/public/." auge-loja:/tmp/public-new/ >> "$LOG" 2>&1
  docker exec -u root auge-loja sh -c 'rm -rf /tmp/public-new/uploads; cp -r /tmp/public-new/. /app/public/; rm -rf /tmp/public-new' >> "$LOG" 2>&1
fi
docker exec -u root auge-loja npm run build >> "$LOG" 2>&1 || { echo "build falhou" >> "$LOG"; exit 1; }
docker exec -u root auge-loja sh -c 'cp -r /app/src/assets/images /app/dist/src/assets/ 2>/dev/null; chown -R node:node /app/dist 2>/dev/null; true' >> "$LOG" 2>&1
docker restart auge-loja >> "$LOG" 2>&1
echo "$NEW_SHA" > "$LAST_FILE"
echo "$(date '+%F %T') deploy concluido: $NEW_SHA" >> "$LOG"
