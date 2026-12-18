FROM wazuh/wazuh-dashboard:4.14.11@sha256:af5d20412a212fe26cabce3e25325ed374d878c5a394524870709697d437d3b4

COPY --chown=wazuh-dashboard:wazuh-dashboard opensearch_dashboards.yml /usr/share/wazuh-dashboard/config/opensearch_dashboards.yml

# The "Alert severity" dashboard and its visualization and saved search; the saved-objects one-shot in
# docker-compose.yml imports them (overwriting) on every deploy
COPY saved-objects.ndjson /usr/share/wazuh-dashboard/saved-objects.ndjson
