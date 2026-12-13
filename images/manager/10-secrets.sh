#!/bin/bash
# Runs from /entrypoint-scripts on every start, after the config mount is copied
# into /var/ossec and before the manager starts. Writes secrets from the
# environment into files only root and the wazuh group can read, so they stay
# out of the image and out of ossec.conf.
set -euo pipefail

write_secret() {
    local value="$1" target="$2"
    # printf, not echo: the value must not be interpreted
    (umask 027 && printf '%s\n' "$value" > "$target")
    chown root:wazuh "$target"
    chmod 640 "$target"
}

# Enrollment password for wazuh-authd (<use_password>yes</use_password>)
if [ -n "${WAZUH_ENROLLMENT_PASSWORD:-}" ]; then
    write_secret "$WAZUH_ENROLLMENT_PASSWORD" /var/ossec/etc/authd.pass
else
    # authd would otherwise pick a random password and write it to ossec.log.
    # 2-manager ignores this script's exit code, so stop the container the way it does.
    echo "WAZUH_ENROLLMENT_PASSWORD is not set; stopping the container" >&2
    exec s6-svscanctl -t /var/run/s6/services
fi

# Token for the custom-gotify integration; alerts are only logged without it
if [ -n "${GOTIFY_TOKEN:-}" ]; then
    write_secret "$GOTIFY_TOKEN" /var/ossec/etc/gotify.token
else
    echo "GOTIFY_TOKEN is not set; alerts will not be sent to Gotify" >&2
    rm -f /var/ossec/etc/gotify.token
fi

# Manage link of the Canarytokens AWS key in hetzner2's bait .env, for canarytoken-poll
if [ -n "${CANARYTOKEN_MANAGE_URL:-}" ]; then
    write_secret "$CANARYTOKEN_MANAGE_URL" /var/ossec/etc/canarytoken.url
else
    echo "CANARYTOKEN_MANAGE_URL is not set; the canary .env is not watched" >&2
    rm -f /var/ossec/etc/canarytoken.url
fi

# cp in 0-wazuh-init creates the script owned by root with the image's mode only on first copy
chown root:wazuh /var/ossec/integrations/custom-gotify
chmod 750 /var/ossec/integrations/custom-gotify
chown root:wazuh /var/ossec/integrations/canarytoken-poll
chmod 750 /var/ossec/integrations/canarytoken-poll
