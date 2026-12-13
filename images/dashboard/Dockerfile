FROM wazuh/wazuh-dashboard:4.14.11

COPY --chown=wazuh-dashboard:wazuh-dashboard opensearch_dashboards.yml /usr/share/wazuh-dashboard/config/opensearch_dashboards.yml

# The "Alert severity" dashboard and its visualization and saved search; the saved-objects one-shot in
# docker-compose.yml imports them (overwriting) on every deploy
COPY saved-objects.ndjson /usr/share/wazuh-dashboard/saved-objects.ndjson
