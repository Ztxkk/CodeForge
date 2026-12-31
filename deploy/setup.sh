#!/usr/bin/env bash
# Builds CodeForge, creates the first administrator, starts the server and backs up the database every night.
# Run it again after an update.
#   sudo bash deploy/setup.sh <domain> [port on 127.0.0.1]
set -euo pipefail
cd "$(dirname "$0")"
umask 022
fail() { echo "$1" >&2; exit 1; }

domain=${1:-}
port=${2:-8080}
[ "$(id -u)" -eq 0 ] || fail "Run this with sudo."
docker compose version >/dev/null 2>&1 || fail "Docker with the Compose plugin is needed."

if [ ! -e .env ]; then
  [[ $domain =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$ ]] || fail "usage: sudo bash setup.sh <domain in lower case> [port]"
  [[ $port =~ ^[0-9]+$ ]] || fail "The port has to be a number."
  [ -z "$(ss -ltnH "sport = :$port")" ] || fail "Port $port is in use. Give another one: sudo bash setup.sh $domain 8180"
  # Caddy needs the ports 80 and 443. If something else has them, nginx.sh publishes the server.
  profile=https
  [ -z "$(ss -ltnH 'sport = :80 or sport = :443')" ] || profile=
  password=$(openssl rand -hex 32)
  (
    umask 077
    sed -e "s/^DOMAIN=.*/DOMAIN=$domain/" -e "s/^COMPOSE_PROFILES=.*/COMPOSE_PROFILES=$profile/" \
      -e "s/^CODEFORGE_PORT=.*/CODEFORGE_PORT=$port/" -e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$password/" .env.example > .env
  )
fi
domain=$(sed -n 's/^DOMAIN=//p' .env)
port=$(sed -n 's/^CODEFORGE_PORT=//p' .env)

docker compose build
users=$(docker compose run --rm -T codeforge user list)
if ! grep -qw admin <<< "$users"; then
  echo
  docker compose run --rm -T codeforge user add admin --role admin
  echo "Keep this password. It is not shown again."
  echo
fi
# Every night. The directory should belong to root, because root runs the script.
if [ -d /etc/cron.d ] && [ ! -e /etc/cron.d/codeforge ]; then
  printf '30 3 * * * root bash "%s/backup.sh" >/dev/null\n' "$PWD" > /etc/cron.d/codeforge
fi
docker compose up --detach
for _ in $(seq 30); do
  if curl -fsS -m 5 -o /dev/null "http://127.0.0.1:$port/api/v1/health" 2>/dev/null; then
    echo "CodeForge runs on 127.0.0.1:$port."
    if grep -q '^COMPOSE_PROFILES=https' .env; then
      echo "Caddy publishes it at https://$domain"
    else
      echo "Publish it with: sudo bash $PWD/nginx.sh"
    fi
    exit 0
  fi
  sleep 2
done
docker compose logs --tail 40 codeforge
fail "CodeForge does not answer. The log is above."
