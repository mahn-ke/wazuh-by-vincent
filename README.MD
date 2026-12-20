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
active response blocks them anyway: repeat offenders are banned longer (100151, 100154, see below), also without a message.
The same goes for the other attacks active response blocks: repeated SQL injection (31152 → 100145),
repeated common web attacks (31153 → 100143) and 501 floods (31161 → 100146); a block that fails
still notifies (100153). `local_rules.xml` also drops alerts that need no action: 502/504 from NGINX (uptime monitoring
reports outages), TLS handshakes NGINX rejects, cmd.exe started by the Wazuh agent itself or by Task Scheduler for paperless's hourly backup, PowerShell's execution policy probe files in Temp and SystemTemp (also when their random name looks like an archive, 92212), Disk Cleanup's helpers (DLLs and DismHost.exe) in Temp, and the
agent's CIS benchmark scan reading the security policy with SecEdit (as SYSTEM, in the policy's exact
command shape). Edge Update unpacking its installer into Temp is lowered to level 3 (kept, no message),
since that installer runs from a folder the user can write. Planned restarts or shutdowns of hetzner2 (100107) and unexpected ones (100108) do
notify.

## Severity dashboard

"Alert severity" (Dashboards) stacks alerts over time by level band: Info 0–3 (grey), Low 4–6 (green),
Medium 7–9 (yellow), High 10–11 (orange), Critical 12+ (red); level 10 and up go to Gotify. Below it,
the saved search "Alerts that notify (level 10+)". They live in `images/dashboard/saved-objects.ndjson`;
the `saved-objects` one-shot imports them with overwrite on every deploy, so edits made only in the UI
are reset. Change them in the UI, export them (Stack Management → Saved objects, without the
`wazuh-alerts-*` index pattern, which Wazuh manages) and commit the file.

## Active response

`firewall-block` (`hosts/hetzner2/active-response/`) blocks a source IP in hetzner2's Windows
Firewall: for 10 minutes after web scanning (rules 100140, 100145, 100143, 100146), for an hour after
repeated failed SSH connections (100113) or Windows logons (60204). A source blocked for a 400 flood
(100140) a second time within 24 hours is blocked for 24 hours (100151), unless
at least half of its requests in NGINX's current access log succeeded (2xx or 304; redirects don't count,
since scanners get them for free): then it is a real client and
only gets the 10 minutes (100152). The script keeps those block times in
`active-response\firewall-block-history.json` in the agent folder, and removes a 24-hour block the
next time it runs after the block expired. A source that scans again after that 24-hour ban is
banned for good (100154). Both are routine and send no Gotify message. Permanent
bans are firewall rules whose description ends in "permanent"; delete the rule to lift one. It never blocks the address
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
log format, which is also set by hand in the host's `nginx.conf`; it logs `"$host"` right after the
status, so web alerts carry the targeted service in `data.http_host`:

```nginx
log_format   main '$remote_addr - $remote_user [$time_local]  $status '
  '"$host" "$request" $body_bytes_sent "$http_referer" '
  '"$http_user_agent" "$http_x_forwarded_for"';
```

`hosts/hetzner2/nginx/log-host.sh` makes that change over SSH (backup, `nginx -t`, reload).
Lines without the host (the format before) still decode, just without `http_host`. Also, `local_rules.xml` covers Windows OpenSSH, which the stock syslog rules don't.

Agents enroll with `WAZUH_ENROLLMENT_PASSWORD` (`agent-auth -P`, or `WAZUH_REGISTRATION_PASSWORD`
in the installer). To connect agents on other machines, publish `1514` and `1515` on all
interfaces and open them in the firewall.

## Canary .env

NGINX's default HTTPS server (requests by IP or for unknown names, which otherwise get 444) passes
`.env` requests (`/.env`, `/.env.bak`, `/api/.env`, ...) to
[canarytokens-by-vincent](https://github.com/mahn-ke/canarytokens-by-vincent), which answers with a
Laravel-style `.env` holding a decoy SMTP login made for that one fetch. The same service listens on
port 587 (through NGINX's stream proxy) and reports to the manager's syslog listener (514/udp, only from
the Docker networks; containers join `wazuh_default`):

| Rule | Level | Event |
|---|---|---|
| 100163 | 6 | bait handed out (srcip: the fetcher) |
| 100160 | 12 | someone logged in with a decoy: banned for good |
| 100162 | 7 | the IP that fetched that decoy: banned for good |
| 100164 | 7 | mail sent with a decoy login (swallowed, never relayed) |
| 100161 | 5 | an SMTP login that is no decoy |

The NGINX parts are set up by hand (`hosts/hetzner2/nginx/`): `canary.conf` goes to NGINX's `conf`
folder and is included in the default server, whose `return 444` sits in `location /`;
`canary-smtp.conf` goes to `conf\stream`. While the service is down, `.env` requests get 444 as before.

## Health checks

`hosts/hetzner2/health-check/health-check.ps1` replaces Pulseway. The agent runs it every minute as
SYSTEM through a `command` localfile in its own `ossec.conf` (not the shared `agent.conf`, so the manager
can't make the agent run commands):

```xml
<localfile>
  <log_format>command</log_format>
  <command>powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files (x86)\ossec-agent\health-check\health-check.ps1"</command>
  <alias>health-check</alias>
  <frequency>60</frequency>
</localfile>
```

It checks C: (below 15% free), memory (below 10% for a minute), CPU without Folding@home (above 90% for
5 minutes), a pending reboot, RDP listening locally, both GitHub runner services, FAHClient running and
responding, `http://jellyfin.vincent.mahn.ke/` (5 minutes), the Docker VM (containers above 85% of the
`.wslconfig` memory cap, or oauth2-proxy's `/ping` on port 9090 not answering, each for 2 minutes), and notes
changes of the public IP.

The Docker VM froze at its 20 GB cap on 2026-12-17 and nothing showed which container had grown: Prometheus,
this manager and Gotify all run inside it, so a frozen VM also delays these alerts until it is back. The
script therefore also keeps a flight recorder on the Windows disk, `C:\ProgramData\docker-vm-flight\`
(14 days, UTC): `vm-<date>.csv` has a line per minute with the VM's working set (`vmmem`), its cap, the
host's free memory, the containers' total and the ping; `containers-<date>.csv` has each container's memory
and CPU per minute. After a freeze, read the last lines before the gap.
Services on `*.by.vincent.mahn.ke` are Uptime Kuma's job. It prints only changes, so each problem
(100171), recovery (100172) and IP change (100175) is a Gotify message, except for the SMTP canary's
check, a decoy nobody uses (100176, 100177: recorded only); a problem is repeated every 12
hours while it lasts. Gotify folds messages per check, not per rule. Its state is `state.json` next to
the script; delete it to have every current problem reported again. Copy the script to
`C:\Program Files (x86)\ossec-agent\health-check\` after changing it.

