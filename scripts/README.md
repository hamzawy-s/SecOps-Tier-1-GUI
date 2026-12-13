# SOC Lab Address Updater

`update-lab-addresses.py` discovers the Splunk and Shuffle VMs by **MAC address**,
audits genuine LAN endpoint references, and updates only the host portion of those
references. It is **dry-run by default** and never restarts services or changes
Linux networking, DHCP, gateway, DNS, or VM IP assignments.

The tool is intentionally dependency-free (Python 3 standard library only) so it
can run on the Shuffle VM or the Splunk VM.

## Safety model

* **Dry-run is the default.** Nothing is written unless you pass `--apply`.
* Only known endpoint fields and known config keys are considered. IP addresses
  found in payloads, descriptions, comments, or unrelated settings are reported
  as `[IGNORE]`/`[REVIEW]` and never changed.
* Internal Docker/loopback hostnames such as `shuffle-backend:5001`,
  `localhost`, and `127.0.0.1` are always preserved.
* Workflow logic, webhook IDs, tokens, API keys, ports, paths, and decision
  mappings are preserved. Only the host of a URL (or a bare host value) changes.
* Every write is preceded by a timestamped, checksummed backup in a `0700`
  directory with `0600` backup files.
* Files are written atomically and re-read for verification.
* Workflows are re-fetched (`GET`) after `PUT` and compared field-by-field. If
  anything other than the intended host changed, the run fails and rolls back.
* If any write or verification fails, all changes made in that run are rolled
  back automatically.
* Secrets are never printed. URLs are redacted before display.
* `--apply` refuses to run without `--yes` in a non-interactive session, and asks
  you to type `APPLY` when run interactively.

## Requirements

* Python 3.10+ (`python3 --version`)
* `ip` and `ping` on `PATH`
* Network access to the lab subnet
* A Shuffle API key for the workflow audit (see below)
* For Splunk validation: reachable management (`8089`) and HEC (`8088`) ports.
  If they are closed, the tool reports `FAIL` and skips the Splunk-side audit;
  it does not change anything on Splunk.

## Quick start

```bash
cd ~/SecOps-Tier-1-GUI

# 1. Dry-run. Shows every detected reference and the exact proposed change.
python3 scripts/update-lab-addresses.py

# 2. If the Shuffle API key is not available yet, audit config files only:
python3 scripts/update-lab-addresses.py --skip-workflows

# 3. Review the report. Then apply:
python3 scripts/update-lab-addresses.py --apply
#    Interactive prompt: type APPLY

# 4. Non-interactive apply (for scripts you control):
python3 scripts/update-lab-addresses.py --apply --yes
```

Exit codes: `0` success/no-op, `1` error or failed verification, `130`
interrupted.

## Shuffle API key

The workflow audit uses `GET`/`PUT http://127.0.0.1:5001/api/v1/workflows/...`.
The key is read from the first available source:

1. `--shuffle-api-key-file /path/to/key`
2. the `SHUFFLE_API_KEY` environment variable
3. `~/.config/soc-lab-updater/shuffle_api_key`
4. an interactive prompt (unless `--non-interactive`)

Recommended one-time setup:

```bash
install -d -m 700 ~/.config/soc-lab-updater
read -rsp 'Shuffle API key: ' KEY; echo
printf '%s' "$KEY" > ~/.config/soc-lab-updater/shuffle_api_key
unset KEY
chmod 600 ~/.config/soc-lab-updater/shuffle_api_key
```

Never commit the key, paste it into a ticket, or put it in the JSON config file.

## Splunk credentials

Splunk validation and the read-only saved-search audit use credentials already
present in the portal config (for example
`~/soc-analyst-portal/data/config.json`) or these environment variables:

* `SPLUNK_USERNAME`
* `SPLUNK_PASSWORD`
* `SPLUNK_TOKEN`
* `SPLUNK_HEC_TOKEN`

Credential values are never printed. If the Splunk management port is closed,
the audit is skipped with a clear message.

## What is changed

The updater only changes the host in:

* Shuffle workflow `parameters[*].value` entries whose parameter name is a known
  endpoint field (`url`, `endpoint`, `webhook_url`, `host`, `hostname`, etc.)
* Selected keys in `~/Shuffle/.env`
* Selected keys in the portal JSON configs listed in the config file
* Optional Splunk `savedsearches.conf`/`alert_actions.conf` patterns. These are
  marked `"read_only": true` in the bundled config: the tool reports a proposed
  value but never writes to Splunk files in this version.

JSON config targets are rewritten as pretty-printed JSON with a trailing newline.
Only the listed target keys change; every other value is preserved and verified
after the write.

It does **not**:

* replace internal Docker references (`shuffle-backend:5001`)
* change webhook/workflow/node IDs, tokens, API keys, ports, paths, or query data
* change IPs inside workflow payloads, descriptions, comments, or notes
* restart Shuffle, Docker, or Splunk
* write to Splunk in this version (it reports stale Splunk-side webhook URLs)

A `--apply` run that changes `~/Shuffle/.env` requires a Shuffle restart to take
effect. The tool never restarts it for you.

## Backups and rollback

Backups are stored under:

```
~/.local/state/soc-lab-address-updater/backups/<UTC timestamp>/
├── manifest.json         # 0600, includes paths, modes, and SHA-256 sums
├── files/                # 0600 copies of original config files
└── workflows/            # 0600 copies of original workflow JSON
```

List and restore:

```bash
python3 scripts/update-lab-addresses.py --list-backups
python3 scripts/update-lab-addresses.py --rollback latest
python3 scripts/update-lab-addresses.py --rollback ~/.local/state/soc-lab-address-updater/backups/20261213T003000Z --yes
```

Rollback restores files and re-`PUT`s the backed-up workflow JSON, then verifies
the restore. It also asks you to type `ROLLBACK` unless `--yes` is supplied.

You can change the backup location with `backup_dir` in the config file.

## Configuration

The default config is `scripts/lab-addresses.config.json`. Override it with
`--config`. The bundled config assumes the updater runs on the Shuffle VM
(`api_base` is `http://127.0.0.1:5001/api/v1` and the `.env` path is
`~/Shuffle/.env`); adjust those values if you run it elsewhere.

Important sections:

* `lab.subnet` / `lab.interface` — the LAN to scan and the interface to inspect.
* `services.splunk.mac` / `services.shuffle.mac` — the authoritative identity.
  Discovery fails safely if a MAC is missing or resolves to multiple IPs.
* `services.*.ports` and `tcp_check_ports` — used for reachability warnings.
* `workflows[]` — workflow ID, key, and display name to audit.
* `config_targets` — `.env`, JSON, and text files plus the exact keys/patterns
  that may be updated.
* `internal_hosts` — Docker/loopback names that must never be rewritten.
* `auth` — environment variable names and the default API key path.
* `backup_dir` — where backups are written.

### Discovery behavior

The tool first reads local interfaces and `ip neigh`. If a MAC is not present,
it performs a bounded ping sweep (configurable under `discovery`) to refresh the
ARP table, then re-reads it. It refuses to guess if:

* the MAC cannot be found
* the MAC maps to more than one IP
* two services resolve to the same IP
* the discovered IP is outside `lab.subnet`
* the ARP entry changes to a different MAC during the run

## Validation

The report includes:

* MAC → IP, interface, and TCP port state for both services
* Shuffle API `/workflows` reachability
* Splunk API/HEC TCP state, authentication, and HEC health (when reachable)
* A read-only audit of Splunk saved-search webhook URLs (when reachable)
* Post-apply re-reads of every file and re-`GET` of every updated workflow

## Optional systemd timer (not enabled automatically)

The units in `scripts/systemd/` run a **dry-run audit** on a schedule. They do
not apply changes. To install them as user units:

```bash
mkdir -p ~/.config/systemd/user
cp scripts/systemd/soc-lab-address-audit.service ~/.config/systemd/user/
cp scripts/systemd/soc-lab-address-audit.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now soc-lab-address-audit.timer

# Inspect results:
systemctl --user list-timers soc-lab-address-audit.timer
journalctl --user -u soc-lab-address-audit.service -n 100 --no-pager
```

The timer assumes the repository is at `~/SecOps-Tier-1-GUI` and that the
Shuffle API key is available to the user service. Edit `ExecStart` if your paths
differ. There is deliberately no apply timer. If you want scheduled writes,
create your own unit and keep `--yes` out so a human must confirm.

## Tests

```bash
cd ~/SecOps-Tier-1-GUI
python3 -m unittest tests.test_update_lab_addresses -v
```

The tests are offline: they use synthetic workflows and temporary files and
never touch the live lab.

## Troubleshooting

| Symptom | Meaning / action |
| --- | --- |
| `Could not find MAC address(es) ...` | VM is off, on another L2 segment, or the MAC changed. Power it on; confirm `ip neigh`; check `lab.subnet`/`lab.interface`. |
| `MAC ... appears on multiple IPs` | Stale ARP or duplicate IP. Clear the stale entry and re-run; do not force an update. |
| `No Shuffle API key found` | Set up the key file or use `--skip-workflows` for a config-only audit. |
| `Shuffle API ... returned HTTP 401` | The API key is wrong or expired. Do not disable auth. |
| `Splunk API/HEC ... closed/filtered` | Splunk services are stopped or firewalled. The tool skips Splunk-side validation. |
| `.env` change has no effect | Restart Shuffle so it reloads `.env`. The tool never restarts services. |
| `--apply` refused without `--yes` | Non-interactive run. Re-run with `--yes` after reviewing the dry-run. |
