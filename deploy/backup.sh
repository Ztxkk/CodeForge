#!/usr/bin/env bash
# Writes a compressed copy of the database to deploy/backups and deletes copies that are older than 14 days.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
mkdir -p backups
file="backups/codeforge-$(date +%Y%m%d-%H%M%S).sql.gz"
trap 'rm -f "$file.part"' EXIT
docker compose exec -T database pg_dump --username codeforge codeforge | gzip > "$file.part"
mv "$file.part" "$file"
find backups -name 'codeforge-*.sql.gz' -mtime +14 -delete
echo "wrote $file"
