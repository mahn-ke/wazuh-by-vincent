#!/bin/bash
# Writes internal_users.yml with the bcrypt hashes of the passwords given in the
# environment, then hands over to the image's own entrypoint.
set -euo pipefail

: "${INDEXER_PASSWORD:?INDEXER_PASSWORD is required}"
: "${DASHBOARD_PASSWORD:?DASHBOARD_PASSWORD is required}"

home=/usr/share/wazuh-indexer

hash_password() {
  local hash
  hash="$(JAVA_HOME="$home/jdk" bash "$home/plugins/opensearch-security/tools/hash.sh" -p "$1" | tail -n 1)"
  if [[ ! "$hash" =~ ^\$2[aby]\$ ]]; then
    echo "hash.sh did not return a bcrypt hash" >&2
    exit 1
  fi
  printf '%s' "$hash"
}

admin_hash="$(hash_password "$INDEXER_PASSWORD")"
kibanaserver_hash="$(hash_password "$DASHBOARD_PASSWORD")"

sed -e "s|@ADMIN_HASH@|${admin_hash}|" \
    -e "s|@KIBANASERVER_HASH@|${kibanaserver_hash}|" \
    "$home/internal_users.template.yml" > "$home/config/opensearch-security/internal_users.yml"

exec /entrypoint.sh "$@"
