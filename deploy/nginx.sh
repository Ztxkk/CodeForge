#!/usr/bin/env bash
# Publishes CodeForge with https through an nginx that already runs on this machine.
# Other sites are not changed. Without arguments, it uses the domain and the port of deploy/.env.
#   sudo bash deploy/nginx.sh [<domain> <address:port of CodeForge>]
set -euo pipefail
cd "$(dirname "$0")"
fail() { echo "$1" >&2; exit 1; }

domain=${1:-}
address=${2:-}
if [ $# -eq 0 ]; then
  [ -e .env ] || fail "usage: sudo bash nginx.sh <domain> <address:port>"
  domain=$(sed -n 's/^DOMAIN=//p' .env)
  address=127.0.0.1:$(sed -n 's/^CODEFORGE_PORT=//p' .env)
fi
[[ $domain =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$ ]] || fail "\"$domain\" is not a domain name in lower case."
[[ $address =~ ^[0-9.]+:[0-9]+$ ]] || fail "\"$address\" is not an address such as 127.0.0.1:8080."
[ "$(id -u)" -eq 0 ] || fail "Run this with sudo."
command -v nginx >/dev/null && command -v certbot >/dev/null || fail "nginx, certbot and python3-certbot-nginx are needed."
site=/etc/nginx/sites-available/codeforge.conf
link=/etc/nginx/sites-enabled/codeforge.conf
[ ! -e "$site" ] && [ ! -e "$link" ] || fail "$site exists already. Nothing was changed."
getent ahosts "$domain" >/dev/null || fail "$domain has no DNS record yet, or it is not visible yet. Nothing was changed."
curl -fsS -m 5 -o /dev/null "http://$address/api/v1/health" || fail "CodeForge does not answer on $address. Nothing was changed."

# First the certificate, then the site, so that a password can never be sent without encryption.
certbot certonly --nginx -d "$domain" --deploy-hook "systemctl reload nginx"

undo() { rm -f "$link" "$site"; echo "The new site was removed again. Other sites were not changed." >&2; }
trap undo ERR
sed -e "s/@DOMAIN@/$domain/g" -e "s/@ADDRESS@/$address/g" nginx.conf > "$site"
ln -s "$site" "$link"
nginx -t
systemctl reload nginx
trap - ERR
echo "CodeForge is available at https://$domain"
