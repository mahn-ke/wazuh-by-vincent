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
| `docker-agent` | `ghcr.io/mahn-ke/wazuh-by-vincent/docker-agent` | Linux agent `hetzner2-docker`: reports Docker events (create, start, die, exec, ...) of all containers |
| `docker-socket-proxy` | `tecnativa/docker-socket-proxy` | Gives `docker-agent` the Docker API's events, ping and version, nothing else |
| `retention` | `ghcr.io/mahn-ke/wazuh-by-vincent/indexer`         | One-shot: ISM policy deleting `wazuh-alerts-*`, `wazuh-archives-*`, `wazuh-monitoring-*` and `wazuh-statistics-*` after 14 days |

`docker-bake.hcl` builds the three `ghcr.io` images from `images/`. They only add
configuration to the upstream images:

- `images/indexer`: `opensearch.yml`, and `internal_users.yml` with only `admin` and
  `kibanaserver`. `hash-passwords.sh` hashes their passwords on start.
- `images/docker-agent`: the agent image plus Python's Docker SDK for the `docker-listener` wodle, and
  an `ossec.conf` that only listens to Docker (no scans of its own container).
  `images/manager/docker_rules.xml` drops healthcheck execs, which the stock rule 87907 would
  otherwise report about 9,500 times an hour.
- `images/dashboard`: `opensearch_dashboards.yml` with TLS turned off, since NGINX serves HTTPS.
- `images/manager`: `ossec.conf`, pointing the indexer connection at the `certs` volume and
  turning off the manager's scans of its own container (rootcheck, SCA, FIM); `agent.conf`, the
  shared config of the `default` agent group; the `custom-gotify` integration; and
  `10-secrets.sh`, which writes `WAZUH_ENROLLMENT_PASSWORD` to `etc/authd.pass` and
  `GOTIFY_TOKEN` to `etc/gotify.token` on every start.

Upgrade Wazuh by bumping the `FROM` lines of all three Dockerfiles together. Renovate
groups them and doesn't automerge. Agents must not run a newer version than the manager.

## Secrets

`set-github-secrets.sh` (in the parent folder of the org checkout) stores
`WAZUH_INDEXER_PASSWORD` (`admin`), `WAZUH_DASHBOARD_PASSWORD` (`kibanaserver`),
`WAZUH_API_PASSWORD` (`wazuh-wui`) and `WAZUH_ENROLLMENT_PASSWORD` (agent enrollment) in
Bitwarden and sets them as repository secrets. The deploy fails while
`WAZUH_ENROLLMENT_PASSWORD` is missing. `GOTIFY_USERNAME` and `GOTIFY_PASSWORD` (the Gotify
admin, as in the other repos using notifications.by.vincent.mahn.ke) let Terraform log in to
Gotify. `GOTIFY_TOKEN` is not set by hand: `infrastructure/gotify.tf` creates the Gotify app
and the secret, so the first deploy after adding it needs a re-run.
Every password needs an uppercase letter, a lowercase letter, a digit and a special
character (the API requires one). Use only `._+` as special characters, because
Wazuh's start scripts write the passwords unquoted into YAML and through `sed`.

The indexer reads `internal_users.yml` only on its first start, and the dashboard
writes the API password to its `dashboard-config` volume only once. Rotating
`WAZUH_INDEXER_PASSWORD` or `WAZUH_DASHBOARD_PASSWORD` therefore needs
`securityadmin.sh`, and rotating `WAZUH_API_PASSWORD` needs the `hosts` entry in
`wazuh.yml` removed. Recreating the volumes also works, but it loses all data.

## Alerts

Alerts of level 10 and above go to the `wazuh` app on
[notifications.by.vincent.mahn.ke](https://notifications.by.vincent.mahn.ke) through
`images/manager/custom-gotify`. Per rule and agent it sends at most one message every 30
minutes; the next one says how many were held back. It logs failures to
`/var/ossec/logs/integrations.log` in the manager container.

Web scans (stock 31151, many 4xx from one source) are lowered to level 7 by local rule 100140, since
active response blocks them anyway: Gotify only hears about a scanner that comes back (100151, see
below). `local_rules.xml` also drops alerts that need no action: 502/504 from NGINX (uptime monitoring
reports outages), TLS handshakes NGINX rejects, and cmd.exe started by the Wazuh agent itself.

## Active response

`firewall-block` (`hosts/hetzner2/active-response/`) blocks a source IP in hetzner2's Windows
Firewall: for 10 minutes after web scanning (rules 100140, 31152, 31153, 31161), for an hour after
repeated failed SSH connections (100113) or Windows logons (60204). A source blocked for a 400 flood
(100140) a second time within 24 hours is blocked for 24 hours and reported to Gotify (100151), unless
at least half of its requests in NGINX's current access log succeeded: then it is a real client and
only gets the 10 minutes (100152). The script keeps those block times in
`active-response\firewall-block-history.json` in the agent folder, and removes a 24-hour block the
next time it runs after the block expired. It never blocks the address
`der.rechner.von.vincent.mahn.ke` resolves to at that moment (home, DynDNS; for IPv6 its /64), and
blocks nothing while that name doesn't resolve. Loopback, private ranges and the server's own
addresses are skipped too. Blocks are firewall rules in the group "Wazuh active response"; it logs
to `active-responses.log` in the agent folder, which the agent ships to the manager (decoder
`firewall-block`, rules 100150 to 100153). The script is not deployed by the workflow: copy
both files to `C:\Program Files (x86)\ossec-agent\active-response\bin` after changing them.

## Agents

The Windows Server host runs the Wazuh agent, which reports to `127.0.0.1`. Its group
`default` gets `images/manager/agent.conf`: the Sysmon, OpenSSH, Defender and Windows PowerShell
(script blocks, 4104) event logs, NGINX's access and error logs, and file integrity monitoring
with diffs for the NGINX configuration and Docker Desktop's config files (no diffs for files
holding credentials). Set up on the host by hand: Sysmon, and script block logging
(`HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`,
`EnableScriptBlockLogging` = 1). `images/manager/local_decoder.xml` decodes NGINX's custom `main`
log format, and `local_rules.xml` covers Windows OpenSSH, which the stock syslog rules don't.

Agents enroll with `WAZUH_ENROLLMENT_PASSWORD` (`agent-auth -P`, or `WAZUH_REGISTRATION_PASSWORD`
in the installer). To connect agents on other machines, publish `1514` and `1515` on all
interfaces and open them in the firewall.
