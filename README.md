# wp-traffic-evidence

A CaymanMunda project.

Read-only traffic and security analysis for WordPress sites, straight from the web server's access logs.

It answers two questions without JavaScript trackers, cookies or third-party services:

- **Who seems to be reading?** Not a visitor count, but bounded evidence. A page request counts as "page + image" only when an image from that site's own media library follows it from the same address and browser within two minutes.
- **Who is trying to get in?** It reports:
  - probes for `.env`, `wp-config`, shells and backups
  - login and admin attempts, and accepted logins
  - 2xx answers to probe paths
  - fleets of addresses sharing one fingerprint
  - cloud-network origins
  - with front servers: what they refused, SSH and fail2ban activity, and anything that reached the web server without passing through them

It is one Python file using only the standard library. It never changes firewall rules, never contacts the addresses it finds in your logs, and never claims to identify people.

```
BOUNDED PAGE-REQUEST EVIDENCE
PAGE_IMAGE                   412 pages      268 IPs  page + site-manifest image; no hosting match
HOSTED_PAGE_IMAGE             37 pages       21 IPs  page + site-manifest image on hosting network
PROBE_ASSOCIATED             903 pages       12 IPs  page with probe activity in the bounded same-client context
TEXT_ONLY                  6,120 pages    3,877 IPs  no associated asset observed within the evidence interval
...
REACHED THE ORIGIN WITHOUT GOING THROUGH THE FRONT SERVERS
Origin requests with a connecting address: 251,330; via the front servers (10.20.1.1, 10.20.2.1): 251,330
```

## Contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Log format](#log-format)
- [The media-library manifest](#the-media-library-manifest)
- [Front servers (optional)](#front-servers-optional)
- [Commands](#commands)
- [Settings](#settings)
- [Reading the report](#reading-the-report)
- [Speed](#speed)
- [Privacy and security](#privacy-and-security)
- [Limits](#limits)

## Requirements

- Python 3.9 or newer. Free-threaded Python 3.14 (`python3.14t`) is used to its full speed if you have it.
- Apache 2.4 access logs: the combined format, or better the host-prefixed format below. Plain `.gz`, `.bz2` and `.xz` rotations are read directly.
- Optional:
  - The `mysql` client (MariaDB's works), and read access to `wp-config.php`, for `build-manifest`.
  - `igzip` (package `isal`) or `pigz`, for faster reading of `.gz` logs.
  - `fail2ban-client`, to show current bans of a local jail.
  - The `geoip2` package with a MaxMind database, or `geoiplookup`, for countries.
  - HAProxy front servers with rsyslog, for the front-server sections.

## Quick start

On the web server, as root (the logs usually need it):

```sh
install -m 0755 wp_traffic_evidence.py /usr/local/bin/wp-traffic-evidence
wp-traffic-evidence self-test
wp-traffic-evidence build-manifest            # once, then from a daily timer
wp-traffic-evidence report 24h
```

Without arguments it opens an interactive menu. Reports are printed and also saved under `WTE_OUTPUT_DIR` (default `~/wp-traffic-evidence-reports`, files mode 0600).

For a package installation, run this from the extracted source directory in a virtual environment. It provides the same `wp-traffic-evidence` command.

```sh
python3 -m pip install .
wp-traffic-evidence --version
```

## Log format

Any Apache combined-format log works. Recommended is the host-prefixed format in [`examples/apache/wp-traffic-evidence-logging.conf`](examples/apache/wp-traffic-evidence-logging.conf):

```apache
LogFormat "%{Host}i %a %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\" %{c}a" wte_host
CustomLog /var/log/apache2/sites-access.log wte_host
```

- **First field, the requested host.** One log can serve a whole multisite network. Leading `www.` and ports are ignored. For a host such as `[2001:db8::1]:443`, the complete IPv6 address identifies the site.
- **Last field, the connecting address.** Behind a reverse proxy this is the proxy. It enables the bypass check (see `WTE_FRONT_PEERS`).
- **Per-vhost logs.** Without a host field, the site is taken from the file name: `example.com-access.log`, `example.com_access.log`, `example.com-ssl_access_log`... Use `WTE_SITE_ALIASES` when file labels are not host names.
- **Mixed lines.** The format is recognised line by line, so old and new lines can share a file.
- **Quotes inside fields.** Apache escapes them as `\"`. A line with an unescaped quote inside the request, referrer or user agent is reported as unparsed rather than guessed at, so a client cannot change how its own request is read.

The program finds these files in `WTE_LOG_DIR` (default `/var/log/httpd`, else `/var/log/apache2`), including rotated copies:

- `access.log`
- `*-access.log`
- `*_access.log`
- `*access_log`

Rotate daily if you can. Rotated files last written before the period are not opened at all.

**Switching an existing shared log to `%{Host}i`?** Lines written before the switch held `%v` (one ServerName for every site). Set `WTE_HOST_FIELD_SINCE` to the moment of the switch. Older lines are then reported under the pseudo-site `pre-host-field` instead of being credited to the wrong site.

## The media-library manifest

Evidence of reading rests on images that belong to the site. Anyone can request `/wp-content/uploads/...`, but only files that are in the site's media library are trusted.

`build-manifest` reads each `wp-config.php` under `WTE_DOCROOTS` (default `/var/www/html`; colon-separated, globs allowed). It then asks the database, read-only:

- the site URL
- for multisite, every active site
- each site's attachment files (resized copies such as `photo-300x200.jpg` are matched to their original)

It writes `$WTE_CACHE_DIR/manifest.json` (default `/var/cache/wp-traffic-evidence/manifest.json`).

Details:

- Credentials are passed to `mysql` through a temporary 0600 defaults file, never on the command line.
- Only literal `DB_NAME`, `DB_USER`, `DB_PASSWORD` and `DB_HOST` values are understood; computed ones are refused.
- The file is read, never run, the way PHP would read it: commented-out lines are ignored, the first `define()` of a setting wins, and the last `$table_prefix` assignment wins.
- The refresh is all-or-nothing. If any site fails, the previous manifest stays in place.

Without a manifest the report still runs. A matching page and image can yield `UNVERIFIED_IMAGE`. For example, `WTE_SITE_ALIASES={"blog":"example.com"}` lets a page in `blog-access.log` match a referrer from `https://example.com/`. The alias cannot verify an attachment. A generic log without a Host field or a known label needs an explicit mapping for same-site matching. Only map a label when it represents one site.

Logos and icons that every page loads say nothing about reading. List them, relative to the uploads folder, in `WTE_CHROME_ASSETS`.

## Front servers (optional)

If HAProxy front servers (reverse proxies) sit in front of the web server, three more sections appear:

- **Requests answered by the front servers themselves.** This covers refusals, redirects, holding pages and "origin unreachable" 503s, plus TLS and protocol errors. Requests they forwarded are counted once, in the web server's log.
- **SSH, fail2ban and HAProxy notices from the front servers.** Successful and failed logins, usernames tried, bans, and server up/down events.
- **Requests that reached the web server without passing through a front server.** A non-zero count from other machines means the origin is reachable directly.

The plumbing, all in [`examples/`](examples/):

| Where | File | What it does |
|---|---|---|
| front server | [`haproxy/haproxy-logging.cfg`](examples/haproxy/haproxy-logging.cfg) | A log line per request in the origin's layout, plus `backend/server`, termination state and time; client fields escaped with `+E`; sent to the origin over syslog |
| front server | [`rsyslog/front-forward-ssh-fail2ban.conf`](examples/rsyslog/front-forward-ssh-fail2ban.conf) | Forwards `sshd*` and `fail2ban*` messages (set fail2ban `logtarget = SYSLOG`) |
| origin | [`rsyslog/origin-receive-front-servers.conf`](examples/rsyslog/origin-receive-front-servers.conf) | Writes `/var/log/edge/<name>-access.log` and `<name>-system.log` per front server |
| origin | [`logrotate/wte-edge`](examples/logrotate/wte-edge) | Daily rotation of those files |
| origin | [`apache/wp-traffic-evidence-logging.conf`](examples/apache/wp-traffic-evidence-logging.conf) | `mod_remoteip` so `%a` is the visitor, and health checks left out of the log |
| origin | [`apache/wordpress-admin-lock.conf`](examples/apache/wordpress-admin-lock.conf) | Optional: login and admin only from your own addresses, enforced on the file itself |

Then set, on the origin:

```sh
# Addresses the front servers connect from
WTE_FRONT_PEERS=10.20.1.1,10.20.2.1
WTE_INTERNAL_CIDRS=127.0.0.0/8,::1/128,10.20.0.0/16
```

Keep syslog inside a VPN or tunnel: it travels over UDP, unencrypted and unauthenticated. The examples use `10.20.N.1` for front server N and `10.20.N.2` for the origin's end of its tunnel.

Check the merged configuration on each host with `haproxy -c -f /etc/haproxy/haproxy.cfg`, `rsyslogd -N1` or `apache2 -t` as appropriate before reloading the service.

## Commands

| Command | What it shows |
|---|---|
| `report 24h\|weekly\|monthly` | The full report, also saved to `WTE_OUTPUT_DIR` (`--no-save` to skip) |
| `custom 01/Nov/2026 07/Nov/2026` | The full report for whole UTC days |
| `security [period]` | Probes, login/admin activity, 2xx answers to probes, bans |
| `front [period]` | The three front-server sections |
| `verify [period]` | Page evidence by /24 and /64 network |
| `fleets [period]` | Addresses sharing a fingerprint |
| `heatmap [period]` | Requests per site |
| `documents [period]` | Requests for PDFs and other documents |
| `trends` | 24 h, 7 days and 30 days from one common snapshot; `bundle` saves all three reports |
| `build-manifest` | Rebuild the media-library manifest |
| `update-netblocks` | Fetch the published IP ranges of AWS, Google, Azure and Cloudflare |
| `manifest-stats`, `netblock-stats` | What the manifest and the network classifier contain |
| `self-test` | Offline checks; changes nothing |

Global options:

- `--anchor sliding|calendar`: periods end now, or at the last UTC midnight.
- `--as-of 2026-11-28T05:20:00Z`: replay the logs as they stood at that moment.
- `--workers N`: number of parsing workers.
- `--runtime-info`: show the Python build and worker settings.

`--json PATH` writes a private machine-readable export; `--json -` prints only JSON.

## Settings

Settings are environment variables. They can also be put in `/etc/wp-traffic-evidence.conf` as `KEY=value` lines; another path can be given with `WTE_CONFIG`.

- The environment wins over the file. The command reads the file when it starts; importing the module from Python does not.
- Address lists (`WTE_FRONT_PEERS`, `WTE_LOCAL_PEERS`) accept any spelling of an IPv4 or IPv6 address. Entries that are not addresses are listed as warnings in the report.
- Use a regular UTF-8 file owned by root or the effective user. The immediate parent directory must also have a trusted owner. Group and other write permissions are rejected, with an exception for directories with the sticky bit set.
- The loader opens the parent directory and checks the file it actually reads. It refuses symbolic links for the file and its direct parent. Put comments on their own lines.

See [`examples/wp-traffic-evidence.conf.example`](examples/wp-traffic-evidence.conf.example) for all of them with comments.

| Setting | Default | Meaning |
|---|---|---|
| `WTE_LOG_DIR` | `/var/log/httpd` or `/var/log/apache2` | Origin access logs |
| `WTE_EDGE_LOG_DIR` | `/var/log/edge` | Front servers' logs (from rsyslog) |
| `WTE_OUTPUT_DIR` | `~/wp-traffic-evidence-reports` | Saved reports |
| `WTE_CACHE_DIR` | `/var/cache/wp-traffic-evidence` | Manifest and netblock snapshot |
| `WTE_MANIFEST`, `WTE_NETBLOCKS` | in `WTE_CACHE_DIR` | Override those two paths |
| `WTE_DOCROOTS` | `/var/www/html` | WordPress roots for `build-manifest` |
| `WTE_INTERNAL_CIDRS` | `127.0.0.0/8,::1/128` | Your own machines; never counted as readers |
| `WTE_CACHE_CIDRS` | none | Caching proxies or CDNs in front of the origin |
| `WTE_FRONT_PEERS` | none | Front servers' connecting addresses; enables the bypass check |
| `WTE_LOCAL_PEERS` | this machine's addresses | Shown as "this machine" in the bypass check |
| `WTE_EDGE_FRONTENDS` | `http_in,https_in` | HAProxy frontend names |
| `WTE_PORTFOLIO_DOMAINS` | from the manifest | Domains you own; links between them are not outside referrers |
| `WTE_SITE_ALIASES` | none | JSON (or a JSON file): log label to site host |
| `WTE_CHROME_ASSETS` | none | Upload paths of logos and icons every page loads |
| `WTE_HOST_FIELD_SINCE` | none (or the file `WTE_HOST_FIELD_SINCE_FILE`) | When the shared log's first field became the Host |
| `WTE_FAIL2BAN_JAIL` | none | Local jail whose current bans to list |
| `WTE_BAN_LOG` | none | Extra fail2ban-style ban logs (colon-separated, globs) |
| `WTE_BAN_TIMEZONE` | `UTC` | Zone for ban timestamps without an offset |
| `WTE_GEOIP_DB`, `WTE_GEOIP_CMD` | none, `geoiplookup` if installed | Country lookups |
| `WTE_AZURE_SERVICE_TAGS` | none | Azure Service Tags file for `update-netblocks`: an https URL or a downloaded file |
| `WTE_EVIDENCE_SECONDS` | `120` | How long after a page an image still counts with it |
| `WTE_PROBE_CONTEXT_SECONDS` | `300` | Probe activity this close to a page marks it |
| `WTE_FLEET_MIN_NODES` | `3` | Addresses sharing a fingerprint before it is a fleet |
| `WTE_WINDOW_ANCHOR` | `sliding` | `sliding` or `calendar` |
| `WTE_WORKERS` | CPUs - 1, at most 6 | Parsing workers |
| `WTE_PARALLEL` | `auto` | `threads`, `processes` or `auto` |
| `WTE_GZIP_TOOL` | `auto` | `igzip`, `pigz`, `python` or `auto` |

## Reading the report

**Page evidence.** Every browser page request lands in exactly one bucket:

| Bucket | Meaning |
|---|---|
| `PAGE_IMAGE` | Page, then an image from the site's media library, same address and browser |
| `HOSTED_PAGE_IMAGE` | The same, but from a hosting or cloud network |
| `PROBE_ASSOCIATED` | The same client probed for vulnerabilities around that time |
| `UNVERIFIED_IMAGE` | Page and image, but the image is not in the manifest |
| `PAGE_DOCUMENT` | Page, then a document from the media library |
| `PAGE_SUPPORT` | Only CSS, scripts, fonts or other media followed |
| `TEXT_ONLY` | Nothing followed within the interval |
| `PROVISIONAL` | Too close to the end of the period to know yet |

How the buckets work:

- An image supports at most one page.
- The referrer is used when present.
- IP counts overlap between buckets.

These are associations in a log: not sessions, not people, not proof that anyone looked at the page.

**Request disposition.** Each request is filed once, in the first matching category:

`INTERNAL`, `CACHE`, `BOT`, `PROBE`, `ADMIN`, `REDIRECT`, `CLIENT_ERROR`, `SERVER_ERROR`, `AUXILIARY`, `ASSET`, `PAGE_CANDIDATE`, `OTHER`.

Security signals overlap this partition on purpose.

**Accounting lines.** "Status accounting 10 / 10 OK" and the like check that nothing was lost or counted twice. A `MISMATCH` there is a bug: please report it.

**Accepted logins.** A POST to `wp-login.php` answered with a redirect, with no other `action` in the URL. Password resets, registrations and post passwords also get a redirect; they are counted separately. An `action` sent in the form body does not appear in the log, so treat the list as leads to check, not proof.

## Speed

- Rotated logs last written before the period are skipped.
- Big files are cut into blocks and handled by workers:
  - On free-threaded Python (`python3.14t`) the workers are threads that parse each line and classify each request. Each thread keeps its own caches, so they never wait on each other.
  - On regular Python they are processes that parse only. Sending classified requests back between processes costs about as much as it saves.
  - The final tally runs on one thread, in file order, so every total is identical for any number of workers.
- `.gz` files are piped through `igzip` or `pigz` when installed. A damaged file is still reported as partial.

Results are identical with any number of workers; the self-test checks this. `--runtime-info` shows what was picked.

## Privacy and security

**What the reports hold.** Reports, JSON exports and the manifest contain IP addresses, user agents and requested URLs. That is personal data in many jurisdictions.

- They are written with mode 0600.
- Keep `WTE_OUTPUT_DIR` private and decide how long you keep reports.

**What it touches.** Nothing on your system is changed except the files it writes in `WTE_OUTPUT_DIR` and `WTE_CACHE_DIR`.

- `update-netblocks` is the only network access. It fetches the providers' published range lists over HTTPS.
- GeoIP lookups are local.
- `fail2ban-client` is only asked for status.

**Front-server logs.** The receiver listens only on the tunnel addresses and accepts lines only from the front servers' addresses. Keep UDP 514 closed everywhere else: a UDP sender address can be forged.

**The daily timer.** The example systemd service saves private reports under `/var/lib/wp-traffic-evidence/reports`, overriding `WTE_OUTPUT_DIR` in the config. It discards the full report on stdout and sends stderr diagnostics to the journal. This affects future runs only. The service uses a private network namespace, hides home directories and restricts persistent writes to its state and cache directories. Set `WTE_LOCAL_PEERS` explicitly for the origin's own addresses. Keep any custom inputs accessible outside home directories.

**Reporting problems.** See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Limits

- Caches, CDNs, shared addresses (mobile carriers, offices, VPNs) and spoofed browser user agents all blur the evidence.
- A reader whose browser had the image cached leaves no image request: that page shows as `TEXT_ONLY`.
- Nginx logs are not supported yet. A combined-format Nginx log may parse, but this is untested.
- Front-server support assumes HAProxy with the log format above.

## License

To the extent possible under law, CuratorOfCaymanMunda has waived all copyright and related or neighboring rights to wp-traffic-evidence, under [CC0 1.0 Universal](https://creativecommons.org/publicdomain/zero/1.0/). The full text is in [LICENSE](LICENSE).

You may use, copy, change, redistribute and sell it, alone or inside your own code, for any purpose, without asking and without giving credit. CC0 grants no patent or trademark rights, and the program comes with no warranty.
