FROM wazuh/wazuh-agent:4.14.11

# The docker-listener wodle runs on the system Python and needs the Docker SDK
RUN yum install -y python3 python3-pip && \
    pip3 install --no-cache-dir docker==7.1.0 && \
    yum clean all

# The image copies everything below /wazuh-config-mount into /var/ossec on start, then fills in
# the CHANGE_* placeholders from WAZUH_MANAGER_SERVER, WAZUH_AGENT_NAME and so on
COPY ossec.conf /wazuh-config-mount/etc/ossec.conf
