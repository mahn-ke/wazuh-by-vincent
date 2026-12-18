FROM wazuh/wazuh-indexer:4.14.11@sha256:d7ebaad728e966403060912bc015a2618e152ac0459b66e8cc91db9ef06eeaea

COPY --chown=wazuh-indexer:wazuh-indexer opensearch.yml /usr/share/wazuh-indexer/config/opensearch.yml
COPY --chown=wazuh-indexer:wazuh-indexer internal_users.yml /usr/share/wazuh-indexer/internal_users.template.yml
COPY --chmod=755 hash-passwords.sh /hash-passwords.sh

# The startup script writes the hashed passwords into internal_users.yml
USER root
RUN chown wazuh-indexer:wazuh-indexer /usr/share/wazuh-indexer/config/opensearch-security/internal_users.yml
USER wazuh-indexer

ENTRYPOINT ["/hash-passwords.sh"]
CMD ["opensearchwrapper"]
