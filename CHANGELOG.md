# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/).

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
