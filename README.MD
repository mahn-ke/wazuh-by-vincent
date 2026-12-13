# wazuh.by.vincent.mahn.ke

Hosts the [Wazuh](https://wazuh.com) server serving [wazuh.by.vincent.mahn.ke](https://wazuh.by.vincent.mahn.ke):
manager, indexer and dashboard as a single node, following
[wazuh-docker's single-node setup](https://github.com/wazuh/wazuh-docker/tree/main/single-node).

## Logging in

User `admin`, with the password `WAZUH_INDEXER_PASSWORD` from Bitwarden
(`Services/Webservice/GitHub Builds/mahn-ke/wazuh-by-vincent`).

## Containers

| Service     | Image                                              | Notes |
|-------------|----------------------------------------------------|-------|
| `dashboard` | `ghcr.io/mahn-ke/wazuh-by-vincent/dashboard`       | Plain HTTP on `127.0.0.1:5601`; NGINX on the host terminates TLS |
| `manager`   | `ghcr.io/mahn-ke/wazuh-by-vincent/manager`         | Agent ports `1514` (events) and `1515` (enrollment) on `127.0.0.1` only |
| `indexer`   | `ghcr.io/mahn-ke/wazuh-by-vincent/indexer`         | 1 GB heap; not reachable from the host |
| `certs`     | `wazuh/wazuh-certs-generator`                      | One-shot: creates the internal TLS certificates in the `certs` volume if they are missing |
| `retention` | `ghcr.io/mahn-ke/wazuh-by-vincent/indexer`         | One-shot: ISM policy deleting `wazuh-alerts-*`, `wazuh-archives-*`, `wazuh-monitoring-*` and `wazuh-statistics-*` after 14 days |

`docker-bake.hcl` builds the three `ghcr.io` images from `images/`. They only add
configuration to the upstream images:

- `images/indexer`: `opensearch.yml`, and `internal_users.yml` with only `admin` and
  `kibanaserver`. `hash-passwords.sh` hashes their passwords on start.
- `images/dashboard`: `opensearch_dashboards.yml` with TLS turned off, since NGINX serves HTTPS.
- `images/manager`: `ossec.conf`, pointing the indexer connection at the `certs` volume.

Upgrade Wazuh by bumping the `FROM` lines of all three Dockerfiles together. Renovate
groups them and doesn't automerge. Agents must not run a newer version than the manager.

## Secrets

`set-github-secrets.sh` (in the parent folder of the org checkout) stores
`WAZUH_INDEXER_PASSWORD` (`admin`), `WAZUH_DASHBOARD_PASSWORD` (`kibanaserver`) and
`WAZUH_API_PASSWORD` (`wazuh-wui`) in Bitwarden and sets them as repository secrets.
Every password needs an uppercase letter, a lowercase letter, a digit and a special
character (the API requires one). Use only `._+` as special characters, because
Wazuh's start scripts write the passwords unquoted into YAML and through `sed`.

The indexer reads `internal_users.yml` only on its first start, and the dashboard
writes the API password to its `dashboard-config` volume only once. Rotating
`WAZUH_INDEXER_PASSWORD` or `WAZUH_DASHBOARD_PASSWORD` therefore needs
`securityadmin.sh`, and rotating `WAZUH_API_PASSWORD` needs the `hosts` entry in
`wazuh.yml` removed. Recreating the volumes also works, but it loses all data.

## Agents

The Windows Server host runs the Wazuh agent, which reports to `127.0.0.1`. To
connect agents on other machines, first set an enrollment password
(`<auth><use_password>`) in `images/manager/ossec.conf`. Then publish `1514` and
`1515` on all interfaces and open them in the firewall.
