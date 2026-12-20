# Security policy

## Reporting a vulnerability

Please do not open a public issue for a vulnerability. Use GitHub's private reporting instead: **Security → Report a vulnerability** on this repository.

Include what you ran, what happened, and a minimal log excerpt if it helps. Replace real addresses with documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and real names with `example.com`.

## Scope

In scope:

- Anything that makes the program execute code, write outside `WTE_OUTPUT_DIR` / `WTE_CACHE_DIR`, or leak database credentials, when it is fed crafted log lines, crafted `wp-config.php` values or crafted provider range lists.
- A crafted log line that hides requests from the totals without a parse warning.

Out of scope:

- Evidence categories being fooled by a client that deliberately imitates a reader. The README lists these limits.
- Weaknesses in the example server configurations that come from local changes.

## Handling of data

The program reads logs that contain personal data (IP addresses, user agents, URLs). It does not send them anywhere. The only network access is `update-netblocks`, which fetches cloud providers' published IP range lists over HTTPS.
