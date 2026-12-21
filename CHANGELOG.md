# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## 1.1.0 — 2026-12-21

### Fixed

- `custom` periods that end today no longer fail. The end is clamped to the current time (or `--as-of`), so `custom 15/Dec/2026 21/Dec/2026` runs on the 21st.
- Outside referrers: only a site you own, or a subdomain of it, counts as internal. Look-alike hosts under another ending (`example.net` or `example.co.uk` for `example.com`) were treated as your own and hidden; they now show as outside referrers.
- `wp-admin/admin-ajax.php` is always `ADMIN`, never `AUXILIARY`.
- Ban marks match an address however it is spelled in the log (for example a long-form IPv6 address).
- `build-manifest` leaves archived and spam sub-sites out of a multisite manifest.
- `.lzma` logs count as compressed when the parallel workers are sized.

### Changed

- `update-netblocks` fetches the Azure list more reliably. It tries `WTE_AZURE_SERVICE_TAGS` first (an https URL or a file you downloaded), then the weekly `ServiceTags_Public_YYYYMMDD.json` files of the last 35 days in Microsoft's download folder, and reads the download page only if both find nothing.
- A successful `HEAD` for a page (uptime monitors, link checkers) has its own disposition, `HEAD_CHECK`.
- Source lists mark an address `[CURRENTLY BANNED]` or `[BAN EVENT]` when fail2ban data covers it, with a legend in the report.
- Undated lines are placed in a period by the dated line next to them in the same file. The report counts lines placed in this period, lines in every scanned file, and lines that could not be placed; the warning appears only where it applies.
- When country lookups stop at the `geoiplookup` call budget, the report says how many addresses were not looked up, and shows them as "not looked up".
- Removed the unused `run_verify` and `run_fleets` wrappers. The `verify` and `fleets` commands work as before.
- Self-test: 96 checks.

## 1.0.1 — 2026-12-20

### Fixed

- "Logins accepted" counted every POST to `wp-login.php` answered with a redirect, including password-reset requests (`?action=lostpassword`), registrations and post passwords. Only sign-ins count now. The other actions are listed separately, and the count is no longer capped at 200.
- Subdirectory multisites: a subsite's images requested under its own path (`/sub/wp-content/uploads/sites/2/...`) now match its media library.
- Quoted log fields are read escape-aware. A client could use bare quotes in its Referer or User-Agent to change the status and size read for its own request in front-server logs written without HAProxy's `+E` flag. Such lines are now reported as unparsed, and the HAProxy example logs those fields with `+E`.
- `WTE_FRONT_PEERS` and `WTE_LOCAL_PEERS` accept any spelling of an address, such as `2001:DB8::1` or `::ffff:10.20.1.1`. Before, a different spelling flagged every request from that front server as a bypass. Invalid entries are now reported.
- `build-manifest` reads `\\` and `\'` in single-quoted `wp-config.php` values the way PHP does, and accepts the other quote character inside a value. Double-quoted values containing `$` or `\` are refused with a clear message.

### Changed

- Parser threads on free-threaded Python keep fully independent caches. A duplicated cache layer on request classification, and the standard library's process-wide URL cache, no longer sit between them. On 2 cores, 2 threads now read a 500,000-line log in 13.4 s against 19.9 s for one.
- The config file is read when the command starts, not when the module is imported. Importing no longer changes the environment. The command behaves as before.
- The report folder is created private (0700).
- Examples: `option forwardfor` applies to both HAProxy frontends; the optional admin locks leave `wp-admin/admin-post.php` open, like `admin-ajax.php`, for front-end forms.
- Repository: CI actions pinned to commit hashes with Dependabot updates, a lint job, Python 3.9 installed through uv, the version read from the script, author metadata. Self-test fixtures use documentation addresses.
- Self-test: 78 checks.

### Licence

- Created by CuratorOfCaymanMunda, who dedicates the program to the public domain under CC0 1.0 Universal.

## 1.0.0 — 2026-12-20

First public release.

### Analysis

- Bounded per-page evidence from Apache access logs, verified against each site's WordPress media library (`build-manifest`; single sites and multisite). Without a manifest, page-plus-image pairs still show as `UNVERIFIED_IMAGE`, matched by same-site referrer.
- `WTE_SITE_ALIASES` maps log labels to sites, with or without a manifest. Alias chains are resolved and loops are rejected. An alias can pair a page with an image; only the site's own manifest can verify it.
- IPv6 virtual hosts keep their full address when matching requests, referrers and manifest entries.
- Exclusive request dispositions, HTTP status accounting and self-checking totals.
- Security signals:
  - probes, including repeated URL encoding
  - login and admin attempts, and accepted logins
  - 2xx answers to probe paths
  - correlated scanner fleets
  - cloud-network classification with `update-netblocks`
- Host-prefixed origin log (`%{Host}i ... %{c}a`) for multisite networks, with a pseudo-site for lines written before the switch.
- Optional HAProxy front servers:
  - requests they answered themselves
  - TLS and protocol errors
  - "origin unreachable"
  - forwarded SSH, fail2ban and HAProxy notices
  - detection of requests that went around them

### Speed

- Files last written before the period are skipped.
- Parallel parsing with threads on free-threaded Python (`python3.14t`), or processes otherwise. Results are identical for any number of workers.
- `igzip`/`pigz` for `.gz` files.

### Security and configuration

- Settings from the environment or `/etc/wp-traffic-evidence.conf`. The file is read only if it is a regular file owned by root or the current user, not writable by group or others, not a symlink, and in a trusted folder. It is checked and read through the same open file descriptor.
- `build-manifest` reads `wp-config.php` without running it, the way PHP would: comments are ignored, the first `define()` of each setting wins and the last `$table_prefix` assignment wins. Database credentials go to `mysql` through a temporary 0600 file, never on the command line.
- Hardened examples: rsyslog listens on the tunnel addresses only; the systemd unit runs with a read-only file system apart from its report and cache folders, no network and no privilege gain, and keeps report text out of the journal.

### Tests

- Offline `self-test` (61 checks), run on Python 3.9 through 3.14t. The count reflects the checks that actually ran, including any external gzip readers.

### Licence

- Dedicated to the public domain by CuratorOfCaymanMunda under CC0 1.0 Universal: free for any use, no credit required.
