FROM wazuh/wazuh-manager:4.14.11

# The image copies everything below /wazuh-config-mount into /var/ossec on start
COPY ossec.conf /wazuh-config-mount/etc/ossec.conf
COPY agent.conf /wazuh-config-mount/etc/shared/default/agent.conf
COPY local_rules.xml /wazuh-config-mount/etc/rules/local_rules.xml
COPY local_decoder.xml /wazuh-config-mount/etc/decoders/local_decoder.xml
COPY --chmod=750 custom-gotify /wazuh-config-mount/integrations/custom-gotify
COPY --chmod=750 canarytoken-poll /wazuh-config-mount/integrations/canarytoken-poll

# Runs after that copy and before the manager starts: writes the secrets from the environment
COPY --chmod=755 10-secrets.sh /entrypoint-scripts/10-secrets.sh

# Rules for the hetzner2-docker agent's Docker events (etc/rules loads every file in it)
COPY docker_rules.xml /wazuh-config-mount/etc/rules/docker_rules.xml
