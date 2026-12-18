FROM wazuh/wazuh-agent:4.14.11@sha256:24b5a0e2352e993ef2ef928c43964625dae12a3a39521feaefbffee419955554

# The docker-listener wodle runs on the system Python and needs the Docker SDK
RUN yum install -y python3 python3-pip && \
    pip3 install --no-cache-dir docker==7.1.0 && \
    yum clean all

# The image copies everything below /wazuh-config-mount into /var/ossec on start, then fills in
# the CHANGE_* placeholders from WAZUH_MANAGER_SERVER, WAZUH_AGENT_NAME and so on
COPY ossec.conf /wazuh-config-mount/etc/ossec.conf

# The listener reads raw chunks from the event stream and parses each as one JSON document. Through
# docker-socket-proxy several events arrive in one chunk ("Extra data: line 2 column 1"), the
# listener dies and restarts every minute, and no event ever reaches the manager. Let the SDK split
# the stream instead. Fails the build if the upstream lines change.
RUN f=/var/ossec/wodles/docker/DockerListener && \
    grep -q 'for event in self.client.events():' "$f" && \
    grep -q 'self.send_msg(event.decode("utf-8"))' "$f" && \
    sed -i -e 's/for event in self.client.events():/for event in self.client.events(decode=True):/' \
           -e 's/self.send_msg(event.decode("utf-8"))/self.send_msg(json.dumps(event))/' "$f" && \
    grep -q 'events(decode=True)' "$f" && grep -q 'self.send_msg(json.dumps(event))' "$f"
