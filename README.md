# CrowdSec for Webmin (v2)

A Webmin module for the CrowdSec Security Engine running on the same server.
It covers everything the online CrowdSec console offers for a Security Stack,
read straight from `cscli` and the files under `/etc/crowdsec`, so there is no
alert quota and no feature behind a paywall.

It appears as **CrowdSec** under the **Networking** category. The module
directory is `crowdsec2`, so it installs next to the first version of the
module (`crowdsec`) without replacing it.

Requirements : Webmin 2.680 or later (it uses the card, stats, badge, dialog
and dropdown widgets of `ui-lib.pl`), CrowdSec 1.6.8 or later (allowlists), and
the JSON::XS or JSON::PP Perl module.

## Repository layout

| Path | What it is |
|---|---|
| `crowdsec2.wbm.gz` | The installable module package |
| `crowdsec2/` | The module source, installed as `/usr/libexec/webmin/crowdsec2` |
| `build.sh` | Rebuilds `crowdsec2.wbm.gz` from `crowdsec2/` |

## Pages

| Page | What it shows and does | Where the data comes from |
|---|---|---|
| Overview | Health score, alerts in 24h with change, active scenarios, log processors, remediation components, services with start / stop / restart / reload, alerts over 7 or 30 days, blocklists feeding the engine, installed scenarios with their activity; add or remove bouncers and machines | `cscli machines list`, `bouncers list`, `metrics`, `hub list`, `alerts list`, `lapi status`, `capi status`, `console status`, `systemctl` |
| Alerts | Period (1h to all time, or an absolute range), filters on any dimension with include and exclude, test-range hiding, breakdowns (IP, /24, country, AS, scenario, behavior, MITRE, service, origin, scope, decision, engine, log file, target user), timeline, origin map, grouped by source or one row per alert, CSV export, actions per source (ban, allowlist, CTI lookup) | `cscli alerts list -o json`; behavior, MITRE and service labels from each scenario's YAML |
| Alert | One alert : source, scenario labels, decisions (remove each), context and every event; delete the alert | `cscli alerts inspect -d` |
| Attack surges | Hours well above the usual alert rate, merged into surges with alerts, increase, top scenarios and sources, engines, and a link to their alerts | Computed from `cscli alerts list` |
| Decisions | Active decisions per origin (local, community blocklist, subscribed lists), search any IP or range across every origin, filter by origin and type, add, remove selected, import a list | `cscli decisions list [-a]`, `cscli metrics` (decisions), `cscli decisions add / delete / import` |
| Remediation | Bytes and packets dropped per origin since the bouncers started, share of processed traffic, history per hour or day (24h, 7d, 30d), active decisions by attack behavior | `cscli metrics` (bouncers, decisions) plus hourly snapshots |
| Stack health | The console's eight checks, services, LAPI / CAPI connections, hub updates, data sources (read / parsed / unparsed), parsers, scenarios, parser whitelists, local API calls | `cscli metrics`, `machines list`, `bouncers list`, `hub list` |
| Hub | Every item type, installed or whole catalog, search, status filter, install / upgrade / remove, update index, upgrade all, then reload; item page with labels, contents, collections it belongs to, activity and its YAML | `cscli hub list [-a]`, `cscli <type> inspect`, `/etc/crowdsec/hub/.index.json` |
| Allowlists | Every allowlist and value with expiry, check an address, create and delete lists, add values (optionally lifting their bans), allow your own address | `cscli allowlists list / check / create / add / remove / delete` |
| Notifications | Profiles (filters, decisions, notifications sent), notification plugins with their state, send a test, edit `profiles.yaml` and plugin files with backup and automatic rollback if CrowdSec refuses them | `profiles.yaml`, `cscli notifications list / test` |
| Console | Enrollment status, plan, data sharing options (manual, custom, tainted, context), enroll with a key | `cscli console status / enable / disable / enroll`, `capi status` |
| Logs | Tail of the CrowdSec, local API and bouncer logs or their journals, with level and text filters | `/var/log/crowdsec*.log`, `journalctl` |

### Console features opened up locally

| Online console (paid) | Here |
|---|---|
| 500 alerts a month, 2 months history | Every alert the local API keeps |
| Attack surges | Surges computed from local alerts |
| Add a decision, remediation sync | `cscli decisions add`; every bouncer of this LAPI gets every decision |
| Custom blocklists | Import a list as decisions |
| Allowlists from the console | `cscli allowlists` |
| Notification rules and integrations | Profiles and notification plugins, editable, with tests |
| Noise canceling, alert filtering | Filters on any dimension, include or exclude, and test-range hiding |
| Service API | Not needed : the module talks to cscli |

Blocklist subscriptions, the AI blocklists, Am I Attacking and the full CTI
reports stay in the online console; the module links to them.

## Install

### From the package

Download [`crowdsec2.wbm.gz`](crowdsec2.wbm.gz?raw=1), then in Webmin :
**Webmin Configuration → Webmin Modules → Install Module → From uploaded
file**, and choose it. After changing the code, rebuild it with `./build.sh`.

### By linking a checkout (for development)

    git clone https://github.com/worthypants/CrowdSec_Webmin_v2.git /opt/webmin-crowdsec2
    ln -s /opt/webmin-crowdsec2/crowdsec2 /usr/libexec/webmin/crowdsec2
    rm -f /etc/webmin/module.infos.cache

Then grant the module to your Webmin user (**Webmin Users → <user> → Available
modules → CrowdSec**). A linked module gets no `/etc/webmin/crowdsec2/config`
from the installer; the module uses built-in defaults until you save its
configuration page once.

## Traffic history

The firewall bouncer only reports totals since it started. Turn on **hourly
snapshots** on the Remediation page : a cron job
(`/etc/cron.d/webmin-crowdsec2-snapshot`) saves the counters to
`/etc/webmin/crowdsec2/history.jsonl`, keeping 60 days. The first snapshot
copies in the history of the first module version
(`/etc/webmin/crowdsec/history.jsonl`) if there is one; after that you can turn
off the old module's snapshots.

## Access control

Per Webmin user : make changes (decisions, allowlists, hub, components,
console), control services, and edit profiles and notification files. Every
change is recorded in the Webmin actions log.

## Testing

    cd crowdsec2
    for f in *.pl *.cgi; do perl -I/usr/libexec/webmin -c $f; done

Then open each page in both the Authentic and Framed themes.
