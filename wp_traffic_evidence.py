#!/usr/bin/env python3
"""wp-traffic-evidence: read-only traffic and security analysis of web-server logs.

Built for WordPress (single sites and multisite networks) behind a reverse proxy,
but any Apache combined-format log works. Standard library only; Python 3.9+.

What it reports
  * Requests by site, status and an exclusive disposition (bot, probe, admin, page...).
  * Bounded per-page evidence: a browser page request is only counted with an image
    from that site's own media library when the image follows the page from the same
    address and user agent within a short interval. These are log associations, never
    counts of people.
  * Security signals: probes, admin/login attempts, accepted logins, 2xx answers to
    probe paths, correlated scanner fleets, cloud-network origins.
  * Optional front servers (HAProxy): requests they answered themselves (refusals,
    redirects, holding pages, TLS errors), forwarded SSH/fail2ban events, and any
    request that reached the origin without passing through them.

It never changes firewall rules, never contacts the logged addresses and never
claims to identify people. See README.md for setup, log formats and settings.

Speed: rotated logs last written before the period are skipped; large logs are
parsed and classified by worker threads on free-threaded Python (python3.14t),
each with its own caches, or parsed by worker processes otherwise; .gz files can
be read through igzip or pigz.

Created by CuratorOfCaymanMunda. To the extent possible under law,
CuratorOfCaymanMunda has waived all copyright and related or neighboring rights
to wp-traffic-evidence: CC0 1.0 Universal,
https://creativecommons.org/publicdomain/zero/1.0/
SPDX-License-Identifier: CC0-1.0
"""
from __future__ import annotations

import argparse
import bisect
import bz2
import contextlib
import glob
import gzip
import hashlib
import html
import io
import ipaddress
import json
import lzma
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import concurrent.futures
import copy
import multiprocessing
import sysconfig
import threading
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import date, datetime, time as dt_time, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from time import perf_counter
from typing import Iterable, Optional, TextIO
from urllib.parse import parse_qs, unquote, unquote_plus, urlsplit

PROGRAM = "wp-traffic-evidence"
__author__ = "CuratorOfCaymanMunda"
VERSION = 1
RELEASE = "1.1.0"
DEFAULT_CONFIG_FILE = "/etc/wp-traffic-evidence.conf"
CONFIG_WARNINGS: list[str] = []

def _config_file_problem(st: os.stat_result, *, folder: bool = False) -> Optional[str]:
    """Check metadata from the open descriptor. The config can name the GeoIP command."""
    kind = "config folder" if folder else "config file"
    if not folder and not stat.S_ISREG(st.st_mode):
        return "not a regular file"
    if st.st_uid not in (0, os.geteuid()):
        return f"{kind} owned by uid {st.st_uid}, not root or the current user"
    if st.st_mode & 0o022 and not (folder and st.st_mode & stat.S_ISVTX):
        return f"{kind} writable by group or others (chmod go-w)"
    return None

def _load_config_file(path: str) -> None:
    """KEY=value lines (WTE_* only) from a config file; the real environment wins.
    An untrusted file (see _config_file_problem) is ignored."""
    folder, name = os.path.split(path)
    try:
        # Pin the parent, then validate and read a single open file. O_NONBLOCK
        # lets us reject a FIFO without waiting for a writer.
        with contextlib.ExitStack() as stack:
            dflags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW
            parent = os.open(folder or ".", dflags)
            stack.callback(os.close, parent)
            problem = _config_file_problem(os.fstat(parent), folder=True)
            if problem:
                # Stay quiet when the optional file is absent. Never open it here.
                os.stat(name, dir_fd=parent, follow_symlinks=False)
                raise PermissionError(problem)
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
            fd = os.open(name, flags, dir_fd=parent)
            stack.callback(os.close, fd)
            problem = _config_file_problem(os.fstat(fd))
            if problem:
                raise PermissionError(problem)
            with os.fdopen(fd, encoding="utf-8", closefd=False) as handle:
                lines = handle.read().splitlines()
    except FileNotFoundError:
        return
    except (OSError, UnicodeError) as exc:
        print(f"{PROGRAM}: ignoring {path}: {exc}", file=sys.stderr)
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key.startswith("export "):
            key = key[7:].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key.startswith("WTE_") and key not in os.environ:
            os.environ[key] = value

def available_cpus() -> int:
    count = getattr(os, "process_cpu_count", os.cpu_count)() or 1
    if hasattr(os, "sched_getaffinity"):
        count = min(count, len(os.sched_getaffinity(0)))
    return max(count, 1)

def _default_workers(value: Optional[str] = None) -> int:
    try:
        number = int(value if value is not None else os.environ.get("WTE_WORKERS", "0"))
    except ValueError:
        number = 0
    if number > 0:
        return min(number, 64)
    return max(1, min(available_cpus() - 1, 6))

FREE_THREADED = hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled()

def parallel_kind() -> str:
    if PARALLEL_MODE in ("threads", "processes"):
        return PARALLEL_MODE
    return "threads" if FREE_THREADED else "processes"

def runtime_info() -> dict:
    return {"release": RELEASE, "python": sys.version.split()[0], "executable": sys.executable,
            "free_threaded_build": bool(sysconfig.get_config_var("Py_GIL_DISABLED")),
            "gil_enabled": not FREE_THREADED, "available_cpus": available_cpus(),
            "workers": WORKERS, "worker_kind": parallel_kind() if WORKERS > 1 else "none",
            "gzip_reader": (gzip_command() or ("python gzip",))[0],
            "block_lines": PARALLEL_CHUNK_LINES}
PARALLEL_MIN_BYTES = 4 * 1024 * 1024   # smaller files are parsed in-process
PARALLEL_CHUNK_LINES = 20000
PARALLEL_CHUNK_BYTES = 4 * 1024 * 1024  # a block also ends at about this much text
# A file last written this long before the period cannot hold lines inside it.
SKIP_MARGIN_SECONDS = 600
AS_OF: Optional[datetime] = None
MAX_STORED_UNPARSED = 100
REPORT_WIDTH = 100
FLEET_SAMPLE_LIMIT = 200
GEOIP_COMMAND_BUDGET = 40
DEFAULT_SITE_ALIASES: dict[str, str] = {}  # log label -> site host, e.g. {"blog": "blog.example.com"}; see WTE_SITE_ALIASES


def _address_set(label: str, text: str, *, warn: bool = True) -> frozenset[str]:
    """Comma- or space-separated IP addresses, each in the spelling the log parser
    produces (compressed IPv6; IPv4 for an IPv4-mapped address), so they compare equal."""
    found: set[str] = set()
    for token in re.split(r"[\s,]+", text):
        token = token.strip().strip("[]")
        if not token:
            continue
        try:
            address = ipaddress.ip_address(token)
        except ValueError:
            if warn:
                CONFIG_WARNINGS.append(f"{label}: {token!r} is not an IP address; ignored")
            continue
        found.add(str(getattr(address, "ipv4_mapped", None) or address))
    return frozenset(found)


def local_peers() -> frozenset[str]:
    """This machine's own addresses (WTE_LOCAL_PEERS overrides): requests from them are this machine itself."""
    global _LOCAL_PEERS
    if _LOCAL_PEERS is None:
        found = {"127.0.0.1", "::1"}
        try:
            out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=3, check=False).stdout
            found.update(_address_set("hostname -I", out, warn=False))
        except (OSError, subprocess.SubprocessError):
            pass
        _LOCAL_PEERS = frozenset(found)
    return _LOCAL_PEERS


def _host_field_since_text(path: str) -> str:
    value = os.environ.get("WTE_HOST_FIELD_SINCE", "").strip()
    if value:
        return value
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
        if not minimum <= value <= maximum:
            raise ValueError("outside permitted range")
        return value
    except ValueError:
        CONFIG_WARNINGS.append(f"{name}: invalid value; using {default}")
        return default


def configure() -> None:
    """Set every WTE_* setting from the environment.

    Importing this module only reads the environment. The command line (main) first
    copies the trusted config file's WTE_* lines into the environment, then calls this
    again, so the environment still wins over the file."""
    global LOG_DIR, OUTPUT_DIR, BAN_LOG, EDGE_LOG_DIR, CACHE_DIR, WORKERS, PARALLEL_MODE
    global FRONT_PEERS, EDGE_FRONTENDS, HOST_FIELD_SINCE_FILE, HOST_FIELD_SINCE_TEXT
    global MANIFEST, DEFAULT_NETBLOCK_FILE, NETBLOCK_FILE, FAIL2BAN_JAIL, GEOIP_CMD, GEOIP_DB
    global DOCROOTS_DEFAULT, WINDOW_ANCHOR, EVIDENCE_SECONDS, PROBE_CONTEXT_SECONDS
    global FLEET_MIN_NODES, FINGERPRINT_PATH_LIMIT, PROBE_DETAIL_LIMIT, CHROME_ASSETS, GZIP_TOOL
    global _LOCAL_PEERS, _HOST_FIELD_SINCE, _HOST_FIELD_INVALID_TEXT, _GZIP_COMMANDS
    env = os.environ.get
    CONFIG_WARNINGS.clear()
    LOG_DIR = env("WTE_LOG_DIR", "/var/log/httpd" if os.path.isdir("/var/log/httpd") else "/var/log/apache2")
    OUTPUT_DIR = env("WTE_OUTPUT_DIR", os.path.expanduser("~/wp-traffic-evidence-reports"))
    BAN_LOG = env("WTE_BAN_LOG", "")  # optional extra ban log(s), path-separated, globs allowed
    EDGE_LOG_DIR = env("WTE_EDGE_LOG_DIR", "/var/log/edge")
    CACHE_DIR = env("WTE_CACHE_DIR", "/var/cache/wp-traffic-evidence")
    WORKERS = _default_workers()
    PARALLEL_MODE = env("WTE_PARALLEL", "auto").strip().lower()  # auto | threads | processes
    # Addresses the front servers connect to the origin from (Apache %{c}a). Empty: no bypass check.
    FRONT_PEERS = _address_set("WTE_FRONT_PEERS", env("WTE_FRONT_PEERS", ""))
    # This machine's own addresses for the bypass check; None means "ask hostname -I when needed".
    override = env("WTE_LOCAL_PEERS")
    _LOCAL_PEERS = (None if override is None
                    else frozenset({"127.0.0.1", "::1"} | _address_set("WTE_LOCAL_PEERS", override)))
    # HAProxy frontend names: a 503 "<frontend>/<NOSRV>" is a refusal, any other backend's is "origin unreachable".
    EDGE_FRONTENDS = frozenset(p.strip() for p in env("WTE_EDGE_FRONTENDS", "http_in,https_in").split(",") if p.strip())
    # Optional: the moment the origin log's first field became the requested Host
    # (%{Host}i). If it used to hold %v (the ServerName), lines before this moment
    # are attributed to the pseudo-site "pre-host-field". ISO 8601, e.g. 2026-01-31T14:40:00Z.
    HOST_FIELD_SINCE_FILE = env("WTE_HOST_FIELD_SINCE_FILE", "/var/lib/wp-traffic-evidence/host-field-since")
    HOST_FIELD_SINCE_TEXT = _host_field_since_text(HOST_FIELD_SINCE_FILE)
    _HOST_FIELD_SINCE = None
    _HOST_FIELD_INVALID_TEXT = None
    MANIFEST = env("WTE_MANIFEST", os.path.join(CACHE_DIR, "manifest.json"))
    DEFAULT_NETBLOCK_FILE = os.path.join(CACHE_DIR, "netblocks.json")
    NETBLOCK_FILE = env("WTE_NETBLOCKS", DEFAULT_NETBLOCK_FILE if os.path.isfile(DEFAULT_NETBLOCK_FILE) else "")
    FAIL2BAN_JAIL = env("WTE_FAIL2BAN_JAIL", "")  # a local jail whose current bans to show
    GEOIP_CMD = env("WTE_GEOIP_CMD", shutil.which("geoiplookup") or "")
    GEOIP_DB = env("WTE_GEOIP_DB", "")
    DOCROOTS_DEFAULT = [p for p in env("WTE_DOCROOTS", "/var/www/html").split(os.pathsep) if p]
    WINDOW_ANCHOR = env("WTE_WINDOW_ANCHOR", "sliding").strip().lower()
    EVIDENCE_SECONDS = env_int("WTE_EVIDENCE_SECONDS", 120, 1, 3600)
    PROBE_CONTEXT_SECONDS = env_int("WTE_PROBE_CONTEXT_SECONDS", 300, 1, 3600)
    FLEET_MIN_NODES = env_int("WTE_FLEET_MIN_NODES", 3, 2, 10000)
    FINGERPRINT_PATH_LIMIT = env_int("WTE_FINGERPRINT_PATH_LIMIT", 10000, 10, 1000000)
    PROBE_DETAIL_LIMIT = env_int("WTE_PROBE_DETAIL_LIMIT", 50000, 1, 1000000)
    # Upload-relative paths of site chrome (logos, icons) that every page loads: not evidence of reading.
    CHROME_ASSETS = frozenset(p.strip().lstrip("/") for p in env("WTE_CHROME_ASSETS", "").split(",") if p.strip())
    GZIP_TOOL = env("WTE_GZIP_TOOL", "auto").strip().lower()  # auto | igzip | pigz | python
    _GZIP_COMMANDS = {}


configure()  # environment only; main() adds the config file

_COLOR_ENABLED = sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"

# Your own servers and tunnels go in WTE_INTERNAL_CIDRS (comma-separated); they are
# reported as INTERNAL, never as readers. Other private addresses are PRIVATE.
DEFAULT_INTERNAL_CIDRS = (
    "127.0.0.0/8",
    "::1/128",
)

DEFAULT_CACHE_CIDRS: tuple[str, ...] = ()  # caching proxies/CDNs in front of the origin: WTE_CACHE_CIDRS

BUILTIN_NETBLOCKS = (
    # ── Amazon Web Services ──────────────────────────────────────────────
    # Coarse seed prefixes; "update-netblocks" fetches the providers' published lists.
    ("3.0.0.0/8", "AWS", "DATACENTER"),
    ("13.32.0.0/12", "AWS CloudFront", "DATACENTER"),
    ("13.48.0.0/12", "AWS", "DATACENTER"),
    ("15.152.0.0/13", "AWS", "DATACENTER"),
    ("15.220.0.0/14", "AWS", "DATACENTER"),
    ("18.32.0.0/11", "AWS", "DATACENTER"),
    ("18.128.0.0/9", "AWS", "DATACENTER"),
    # 34.192.0.0/10 is AWS, not Google; a blanket 34.0.0.0/8 "Google" rule would mislabel it.
    ("34.192.0.0/10", "AWS", "DATACENTER"),
    ("35.152.0.0/13", "AWS", "DATACENTER"),
    ("35.160.0.0/12", "AWS", "DATACENTER"),
    ("35.176.0.0/13", "AWS", "DATACENTER"),
    ("44.192.0.0/10", "AWS", "DATACENTER"),
    ("50.16.0.0/14", "AWS", "DATACENTER"),
    ("50.112.0.0/16", "AWS", "DATACENTER"),
    ("54.64.0.0/10", "AWS", "DATACENTER"),
    ("54.144.0.0/12", "AWS", "DATACENTER"),
    ("54.160.0.0/11", "AWS", "DATACENTER"),
    ("54.192.0.0/10", "AWS", "DATACENTER"),
    ("99.77.0.0/16", "AWS", "DATACENTER"),
    ("100.20.0.0/14", "AWS", "DATACENTER"),
    ("107.20.0.0/14", "AWS", "DATACENTER"),
    ("176.32.0.0/12", "AWS", "DATACENTER"),
    ("205.251.192.0/18", "AWS", "DATACENTER"),
    # ── Microsoft Azure ──────────────────────────────────────────────────
    ("13.64.0.0/11", "Microsoft Azure", "DATACENTER"),
    ("13.104.0.0/14", "Microsoft Azure", "DATACENTER"),
    ("20.0.0.0/8", "Microsoft Azure", "DATACENTER"),
    ("40.64.0.0/10", "Microsoft Azure", "DATACENTER"),
    ("52.96.0.0/12", "Microsoft Azure", "DATACENTER"),
    ("52.160.0.0/11", "Microsoft Azure", "DATACENTER"),
    ("104.40.0.0/13", "Microsoft Azure", "DATACENTER"),
    ("137.116.0.0/16", "Microsoft Azure", "DATACENTER"),
    ("168.61.0.0/16", "Microsoft Azure", "DATACENTER"),
    ("191.232.0.0/13", "Microsoft Azure", "DATACENTER"),
    # ── Google ───────────────────────────────────────────────────────────
    # Real Google prefixes.  34.192.0.0/10 is excluded above; 35.184-35.247
    # is Google while 35.152-35.183 is AWS.
    ("34.0.0.0/10", "Google Cloud", "DATACENTER"),
    ("34.64.0.0/10", "Google Cloud", "DATACENTER"),
    ("34.128.0.0/10", "Google Cloud", "DATACENTER"),
    ("35.184.0.0/13", "Google Cloud", "DATACENTER"),
    ("35.192.0.0/11", "Google Cloud", "DATACENTER"),
    ("35.224.0.0/12", "Google Cloud", "DATACENTER"),
    ("35.240.0.0/13", "Google Cloud", "DATACENTER"),
    ("104.196.0.0/14", "Google Cloud", "DATACENTER"),
    ("130.211.0.0/16", "Google Cloud", "DATACENTER"),
    ("146.148.0.0/17", "Google Cloud", "DATACENTER"),
    ("107.178.192.0/18", "Google Cloud", "DATACENTER"),
    ("199.192.112.0/22", "Google", "DATACENTER"),
    # ── OVHcloud ─────────────────────────────────────────────────────────
    ("15.204.0.0/16", "OVHcloud", "DATACENTER"),
    ("51.89.0.0/16", "OVHcloud", "DATACENTER"),
    ("54.36.0.0/14", "OVHcloud", "DATACENTER"),
    ("135.125.0.0/16", "OVHcloud", "DATACENTER"),
    ("145.239.0.0/16", "OVHcloud", "DATACENTER"),
    ("158.69.0.0/16", "OVHcloud", "DATACENTER"),
    # ── Hetzner ──────────────────────────────────────────────────────────
    ("49.12.0.0/15", "Hetzner", "DATACENTER"),
    ("65.21.0.0/16", "Hetzner", "DATACENTER"),
    ("78.46.0.0/15", "Hetzner", "DATACENTER"),
    ("88.99.0.0/16", "Hetzner", "DATACENTER"),
    ("116.202.0.0/15", "Hetzner", "DATACENTER"),
    ("136.243.0.0/16", "Hetzner", "DATACENTER"),
    ("138.201.0.0/16", "Hetzner", "DATACENTER"),
    ("144.76.0.0/16", "Hetzner", "DATACENTER"),
    ("148.251.0.0/16", "Hetzner", "DATACENTER"),
    ("159.69.0.0/16", "Hetzner", "DATACENTER"),
    ("162.55.0.0/16", "Hetzner", "DATACENTER"),
    ("168.119.0.0/16", "Hetzner", "DATACENTER"),
    ("195.201.0.0/16", "Hetzner", "DATACENTER"),
    # ── DigitalOcean ─────────────────────────────────────────────────────
    ("157.245.0.0/16", "DigitalOcean", "DATACENTER"),
    ("159.89.0.0/16", "DigitalOcean", "DATACENTER"),
    ("167.71.0.0/16", "DigitalOcean", "DATACENTER"),
    ("167.99.0.0/16", "DigitalOcean", "DATACENTER"),
    ("174.138.0.0/16", "DigitalOcean", "DATACENTER"),
    ("178.128.0.0/16", "DigitalOcean", "DATACENTER"),
    ("188.166.0.0/16", "DigitalOcean", "DATACENTER"),
    ("206.189.0.0/16", "DigitalOcean", "DATACENTER"),
    # ── Oracle Cloud ─────────────────────────────────────────────────────
    ("129.146.0.0/16", "Oracle Cloud", "DATACENTER"),
    ("130.61.0.0/16", "Oracle Cloud", "DATACENTER"),
    ("132.145.0.0/16", "Oracle Cloud", "DATACENTER"),
    ("140.238.0.0/16", "Oracle Cloud", "DATACENTER"),
    ("144.24.0.0/16", "Oracle Cloud", "DATACENTER"),
    ("150.136.0.0/16", "Oracle Cloud", "DATACENTER"),
    ("152.67.0.0/16", "Oracle Cloud", "DATACENTER"),
    ("158.101.0.0/16", "Oracle Cloud", "DATACENTER"),
    ("168.138.0.0/16", "Oracle Cloud", "DATACENTER"),
    ("193.122.0.0/15", "Oracle Cloud", "DATACENTER"),
    # ── Tencent / Alibaba / Huawei ───────────────────────────────────────
    ("43.128.0.0/13", "Tencent Cloud", "DATACENTER"),
    ("43.152.0.0/13", "Tencent Cloud", "DATACENTER"),
    ("49.51.0.0/16", "Tencent Cloud", "DATACENTER"),
    ("129.226.0.0/16", "Tencent Cloud", "DATACENTER"),
    ("170.106.0.0/16", "Tencent Cloud", "DATACENTER"),
    ("8.208.0.0/12", "Alibaba Cloud", "DATACENTER"),
    ("47.74.0.0/15", "Alibaba Cloud", "DATACENTER"),
    ("47.88.0.0/14", "Alibaba Cloud", "DATACENTER"),
    ("47.236.0.0/14", "Alibaba Cloud", "DATACENTER"),
    ("147.139.0.0/16", "Alibaba Cloud", "DATACENTER"),
    ("110.238.104.0/21", "Huawei Cloud", "DATACENTER"),
    ("159.138.0.0/16", "Huawei Cloud", "DATACENTER"),
    # ── Vultr / Linode ───────────────────────────────────────────────────
    ("45.32.0.0/16", "Vultr", "DATACENTER"),
    ("45.63.0.0/16", "Vultr", "DATACENTER"),
    ("45.76.0.0/15", "Vultr", "DATACENTER"),
    ("66.42.0.0/16", "Vultr", "DATACENTER"),
    ("95.179.0.0/16", "Vultr", "DATACENTER"),
    ("108.61.0.0/16", "Vultr", "DATACENTER"),
    ("149.28.0.0/16", "Vultr", "DATACENTER"),
    ("155.138.0.0/16", "Vultr", "DATACENTER"),
    ("45.33.0.0/17", "Linode", "DATACENTER"),
    ("45.79.0.0/16", "Linode", "DATACENTER"),
    ("50.116.0.0/18", "Linode", "DATACENTER"),
    ("139.162.0.0/16", "Linode", "DATACENTER"),
    ("172.104.0.0/15", "Linode", "DATACENTER"),
    ("178.79.128.0/17", "Linode", "DATACENTER"),
)

class C:
    RED = "\033[0;31m" if _COLOR_ENABLED else ""
    GREEN = "\033[0;32m" if _COLOR_ENABLED else ""
    YELLOW = "\033[1;33m" if _COLOR_ENABLED else ""
    BLUE = "\033[0;34m" if _COLOR_ENABLED else ""
    CYAN = "\033[0;36m" if _COLOR_ENABLED else ""
    MAGENTA = "\033[0;35m" if _COLOR_ENABLED else ""
    NC = "\033[0m" if _COLOR_ENABLED else ""
    BOLD = "\033[1m" if _COLOR_ENABLED else ""
    DIM = "\033[2m" if _COLOR_ENABLED else ""

ANSI = re.compile(r"\033\[[0-9;]*m")
ABSOLUTE_URL = re.compile(r"^https?://", re.I)
# urlsplit keeps one cache for the whole process. Parser threads call the plain
# function and keep their own memo (see _identity), so they never wait on each other.
_split_url = getattr(urlsplit, "__wrapped__", urlsplit)

def utc_now() -> datetime:
    return datetime.now(timezone.utc)

def fmt_int(value: int) -> str:
    return f"{value:,}"

def hr(char: str = "━", width: int = REPORT_WIDTH) -> str:
    return char * width

def safe_text(value: str, limit: int = 180) -> str:
    clean = re.sub(r"[\x00-\x1f\x7f]+", " ", value or "").strip()
    if len(clean) <= limit:
        return clean
    return clean[: max(0, limit - 1)] + "…"

def middle_ellipsis(value: str, width: int) -> str:
    if len(value) <= width:
        return value
    if width < 5:
        return value[:width]
    left = (width - 1) // 2
    right = width - left - 1
    return value[:left] + "…" + value[-right:]

def parse_csv_env(name: str, defaults: Iterable[str] = ()) -> list[str]:
    out = [x.strip() for x in defaults if x.strip()]
    raw = os.environ.get(name, "")
    if raw:
        out.extend(x.strip() for x in raw.split(",") if x.strip())
    # Stable de-duplication.
    return list(dict.fromkeys(out))

def atomic_write_text(path: str, text: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)  # reports hold visitors' addresses
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

@dataclass(frozen=True)
class TimeWindow:
    key: str
    label: str
    start: datetime
    end: datetime
    def contains(self, stamp: datetime) -> bool:
        return self.start <= stamp < self.end
    @property
    def duration_days(self) -> float:
        return (self.end - self.start).total_seconds() / 86400.0
    @property
    def exact_label(self) -> str:
        return (
            f"{self.start:%Y-%m-%d %H:%M:%S %Z} .. "
            f"{self.end:%Y-%m-%d %H:%M:%S %Z} (end exclusive)"
        )

PERIOD_SPECS = {
    "24h": ("Last 24 Hours", timedelta(hours=24)),
    "weekly": ("Last 7 Days", timedelta(days=7)),
    "monthly": ("Last 30 Days", timedelta(days=30)),
}

def parse_dmy(value: str) -> date:
    return datetime.strptime(value.strip(), "%d/%b/%Y").date()

def custom_window(start_text: str, end_text: str, now: Optional[datetime] = None) -> TimeWindow:
    start_date = parse_dmy(start_text)
    end_date = parse_dmy(end_text)
    if end_date < start_date:
        raise ValueError("end date precedes start date")
    start = datetime.combine(start_date, dt_time.min, tzinfo=timezone.utc)
    # The supplied end date is inclusive for command-line compatibility.
    end = datetime.combine(end_date + timedelta(days=1), dt_time.min,
                           tzinfo=timezone.utc)
    # An end date of today (or of the --as-of day) would otherwise run to the coming
    # midnight, past the cutoff that analyze_windows enforces: stop at the cutoff instead.
    cutoff = now or AS_OF or utc_now()
    if cutoff.tzinfo is None:
        cutoff = cutoff.replace(tzinfo=timezone.utc)
    cutoff = cutoff.astimezone(timezone.utc)
    if start >= cutoff:
        raise ValueError("start date is not before the as-of/snapshot cutoff")
    end = min(end, cutoff)
    return TimeWindow(
        "custom",
        f"Custom: {start_text} - {end_text}",
        start,
        end,
    )

@dataclass(frozen=True)
class NetworkRule:
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    provider: str
    kind: str
    source: str

@dataclass(frozen=True)
class NetworkInfo:
    kind: str
    provider: str = ""
    cidr: str = ""
    source: str = ""
    @property
    def display(self) -> str:
        if self.provider:
            return f"{self.kind}:{self.provider}"
        return self.kind

BOT_UA_CLASSES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "SECURITY_SCANNER",
        re.compile(
            r"cms-security-auditor|l9scan|internetmeasurement|censys|zgrab|masscan|"
            r"nmap|nikto|nuclei|sqlmap|acunetix|nessus|qualys|rootevidence|mozlila",
            re.I,
        ),
    ),
    (
        "AI_CRAWLER",
        re.compile(
            r"gptbot|chatgpt|oai-searchbot|openai|claudebot|anthropic|"
            r"perplexitybot|bytespider|ccbot|cohere-ai|amazonbot",
            re.I,
        ),
    ),
    (
        "SEARCH_BOT",
        re.compile(
            r"googlebot|bingbot|duckduckbot|yandexbot|baiduspider|applebot|"
            r"petalbot|slurp|sogou|seznambot|teoma|exabot",
            re.I,
        ),
    ),
    (
        "SOCIAL_PREVIEW",
        re.compile(
            r"facebookexternalhit|facebot|twitterbot|linkedinbot|whatsapp|"
            r"telegrambot|slackbot|discordbot|pinterestbot",
            re.I,
        ),
    ),
    (
        "SEO_ARCHIVER",
        re.compile(
            r"semrush|ahrefs|mj12bot|dotbot|rogerbot|megaindex|blexbot|"
            r"archive\.org|ia_archiver|wayback|commoncrawl",
            re.I,
        ),
    ),
    (
        "AUTOMATION",
        re.compile(
            r"curl/|wget/|python(?:-requests)?|aiohttp|scrapy|go-http-client|"
            r"libwww-perl|java/|okhttp|axios|http_request|headlesschrome|"
            r"phantomjs|selenium|webdriver|playwright",
            re.I,
        ),
    ),
    (
        "LEGACY_CRAWLER",
        re.compile(
            r"wotbox|ichiro|speedy|larbin|nutch|scooter|firefly|architext|"
            r"infoseek|lycos|mediapartners|scoutjet|twengabot|voilabot",
            re.I,
        ),
    ),
    (
        "GENERIC_BOT",
        re.compile(r"(?:^|[^a-z])(?:bot|crawler|spider|scraper)(?:[^a-z]|$)", re.I),
    ),
)

BROWSER_UA_PATTERN = re.compile(
    r"mozilla/5\.0.*(?:applewebkit|gecko)|(?:chrome|chromium|firefox|safari|"
    r"edg|opr)/\d+",
    re.I,
)

IMG_EXT = re.compile(r"\.(png|jpe?g|gif|webp|avif|ico|svg|bmp|tiff?)$", re.I)

DOC_EXT = re.compile(r"\.(pdf|epub|mobi|docx?|pptx?|xlsx?|zip|pages|txt)$", re.I)

CSSJS_EXT = re.compile(r"\.(css|js|mjs|map)$", re.I)

FONT_EXT = re.compile(r"\.(woff2?|ttf|otf|eot)$", re.I)

MEDIA_EXT = re.compile(r"\.(mp3|m4a|wav|ogg|mp4|m4v|webm|mov)$", re.I)

SIZE_SUFFIX = re.compile(r"-\d{1,4}x\d{1,4}(?=\.[a-z0-9]+$)", re.I)

SCALED_SUFFIX = re.compile(r"-(scaled|rotated(-\d+)?)(?=\.[a-z0-9]+$)", re.I)

DOUBLE_WEBP = re.compile(r"\.(png|jpe?g|gif)\.webp$", re.I)

ADMIN_PATH_PATTERN = re.compile(
    r"^/(?:wp-admin(?:/|$)|wp-login\.php(?:$|[/?])|xmlrpc\.php(?:$|[/?])|"
    r"wp-cron\.php(?:$|[/?])|wp-comments-post\.php(?:$|[/?])|"
    r"my-account(?:/|$)|login(?:/|$)|signin(?:/|$)|logout(?:/|$)|"
    r"register(?:/|$)|signup(?:/|$))",
    re.I,
)

# wp-admin/admin-ajax.php is deliberately absent: classify_target tests the admin
# paths first, so anything under wp-admin/ is ADMIN and can never be AUXILIARY.
AUXILIARY_PATH_PATTERN = re.compile(
    r"(?:^|/)(?:robots\.txt|favicon\.ico|sitemap(?:_index)?\.xml)$|"
    r"^/(?:\.well-known(?:/|$)|feed(?:/|$)|rss(?:/|$)|atom(?:/|$)|"
    r"wp-json(?:/|$)|oembed(?:/|$)|embed(?:/|$))",
    re.I,
)

SENSITIVE_PATH_PATTERN = re.compile(
    r"(?:^|/)(?:\.env(?:$|[./])|\.git(?:/|$)|\.svn(?:/|$)|\.hg(?:/|$)|"
    r"\.htaccess(?:$|[./])|\.htpasswd(?:$|[./])|wp-config(?:\.php)?(?:$|[.~])|"
    r"debug\.log$|error_log$|access_log$|id_rsa$|authorized_keys$|"
    r"phpmyadmin(?:/|$)|pma(?:/|$)|myadmin(?:/|$)|adminer(?:\.php)?(?:$|/)|"
    r"cgi-bin(?:/|$)|vendor/phpunit(?:/|$)|_ignition(?:/|$)|"
    r"jmx-console(?:/|$)|manager/html(?:/|$)|solr(?:/|$)|grafana(?:/|$)|"
    r"kibana(?:/|$)|jenkins(?:/|$)|weblogic(?:/|$)|websphere(?:/|$)|"
    r"wp-content/(?:wflogs|updraft|backups|ai1wm|upgrade)(?:/|$)|"
    r"alfacgiapi(?:/|$)|alfa_data(?:/|$)|\.vscode(?:/|$)|\.idea(?:/|$))",
    re.I,
)

ATTACK_PAYLOAD_PATTERN = re.compile(
    r"(?:\bunion(?:\s+all)?\s+select\b|extractvalue\s*\(|updatexml\s*\(|"
    r"information_schema|(?:sleep|benchmark)\s*\(|"
    r"<\s*script\b|javascript\s*:|onerror\s*=|onload\s*=|"
    r"(?:\.\./){2,}|/etc/passwd|/proc/self/environ|php://|data://|expect://|"
    r"pearcmd|base64_decode\s*\(|(?:eval|system|shell_exec|passthru)\s*\(|"
    r"\$\{jndi:|jndi:(?:ldap|rmi)|"
    r"mining\.(?:subscribe|authorize|submit)|xmrig|"
    r"/bin/(?:sh|bash)|cmd\.exe|powershell|"
    r"<!doctype\s+\w+\s+\[.*<!entity)",
    re.I,
)

WORDLIST_PATHS = re.compile(
    r"^/(?:home|wordpress|web|tmp|testing|test|site|dev|demo|old|new|portal|"
    r"staging|admin|server|cloud|app|api|cms|blog|shop|store|secure|private|"
    r"hidden|secret|files|data|db)/?$",
    re.I,
)

SUSPICIOUS_SCRIPT_SUFFIXES = (".php", ".phtml", ".phar", ".php3", ".php5", ".php7")

ALLOWED_PUBLIC_SCRIPTS = {
    "index.php",
    "wp-comments-post.php",
    "admin-ajax.php",
    "wp-cron.php",
    "wp-login.php",
    "xmlrpc.php",
}

@lru_cache(maxsize=1 << 15)
def classify_ua(ua: str) -> tuple[str, str]:
    value = (ua or "").strip()
    if not value or value == "-":
        return "EMPTY", "empty-ua"
    for label, pattern in BOT_UA_CLASSES:
        if pattern.search(value):
            return "BOT", label
    if BROWSER_UA_PATTERN.search(value):
        return "BROWSER", "browser-signature"
    return "UNKNOWN", "unrecognised-ua"

def path_kind(path: str) -> str:
    low = path.lower()
    if IMG_EXT.search(low):
        return "IMAGE"
    if DOC_EXT.search(low):
        return "DOCUMENT"
    if CSSJS_EXT.search(low):
        return "SUPPORT_ASSET"
    if FONT_EXT.search(low):
        return "SUPPORT_ASSET"
    if MEDIA_EXT.search(low):
        return "MEDIA"
    return "PAGE"

def normalize_request_path(target: str) -> list[str]:
    path = unquote(target_path(target))
    candidates: list[str] = [path]
    stripped = DOUBLE_WEBP.sub(lambda m: "." + m.group(1), path)
    if stripped != path:
        candidates.append(stripped)
    for base in list(candidates):
        sized = SIZE_SUFFIX.sub("", base)
        if sized != base:
            candidates.append(sized)
        unscaled = SCALED_SUFFIX.sub("", sized)
        if unscaled != sized:
            candidates.append(unscaled)
    return list(dict.fromkeys(candidates))

LOG_GLOBS = (
    "access.log",
    "access.log-*",
    "access.log.*",
    "*_access.log",
    "*_access.log-*",
    "*_access.log.*",
    "*-access.log",
    "*-access.log-*",
    "*-access.log.*",
    "*access_log",
    "*access_log-*",
    "*access_log.*",
)

EDGE_GLOBS = (
    "*-access.log",
    "*-access.log-*",
    "*-access.log.*",
)

def log_files() -> list[str]:
    return _discover_logs(LOG_DIR, LOG_GLOBS)

def edge_log_files() -> list[str]:
    if not EDGE_LOG_DIR or os.path.realpath(EDGE_LOG_DIR) == os.path.realpath(LOG_DIR):
        return []
    return _discover_logs(EDGE_LOG_DIR, EDGE_GLOBS)

def _discover_logs(directory: str, patterns: Iterable[str]) -> list[str]:
    found: set[str] = set()
    seen_inode: set[tuple[int, int]] = set()
    for pattern in patterns:
        for value in glob.glob(os.path.join(directory, pattern)):
            path = os.path.realpath(value)
            if not os.path.isfile(path):
                continue
            base = os.path.basename(path).lower()
            if base.endswith((".bak", ".swp", ".tmp")) or "error_log" in base:
                continue
            try:
                stat = os.stat(path)
                inode = (stat.st_dev, stat.st_ino)
            except OSError:
                inode = (0, hash(path))
            if inode in seen_inode:
                continue
            seen_inode.add(inode)
            found.add(path)
    return sorted(found)

def gzip_command() -> Optional[tuple[str, ...]]:
    """External decompressor for .gz logs, or None for Python's gzip module."""
    if GZIP_TOOL not in _GZIP_COMMANDS:
        command = None
        if GZIP_TOOL not in ("python", "none", "off", ""):
            for name in (("igzip", "pigz") if GZIP_TOOL == "auto" else (GZIP_TOOL,)):
                found = shutil.which(name)
                if found:
                    command = (found, "-dc")
                    break
        _GZIP_COMMANDS[GZIP_TOOL] = command
    return _GZIP_COMMANDS[GZIP_TOOL]


class _PipedLog:
    """Text lines from igzip/pigz running in its own process; closed and checked like a file."""
    def __init__(self, command: tuple[str, ...], path: str) -> None:
        self.path = path
        self.tool = os.path.basename(command[0])
        self.proc = subprocess.Popen([*command, path], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.text = io.TextIOWrapper(self.proc.stdout, encoding="utf-8", errors="replace")

    def __enter__(self) -> TextIO:
        return self.text

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None and self.proc.poll() is None:
            self.proc.kill()
        try:
            self.text.close()
        except OSError:
            pass
        message = ""
        if self.proc.stderr is not None:
            message = self.proc.stderr.read().decode("utf-8", "replace").strip()
            self.proc.stderr.close()
        code = self.proc.wait()
        if exc_type is None and code != 0:
            # Same outcome as Python's gzip on a damaged/truncated file: lines read so far count,
            # and the file is reported as failed-or-partial.
            raise EOFError(f"{self.tool} exit {code}: {safe_text(message, 160) or 'incomplete gzip stream'}")
        return False


def open_log(path: str) -> TextIO:
    lower = path.lower()
    if lower.endswith(".gz"):
        command = gzip_command()
        if command and os.path.getsize(path) > 0:
            return _PipedLog(command, path)  # type: ignore[return-value]
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    if lower.endswith(".bz2"):
        return bz2.open(path, "rt", encoding="utf-8", errors="replace")
    if lower.endswith((".xz", ".lzma")):
        return lzma.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")

def domain_of(logfile: str) -> str:
    name = os.path.basename(logfile)
    name = re.sub(r"\.(?:gz|bz2|xz|lzma)$", "", name, flags=re.I)
    name = re.sub(r"(?:[-.]\d{8}|\.\d+)$", "", name)
    suffixes = (
        "_ssl_access.log",
        "_access.log",
        "-access.log",
        "-ssl_access_log",
        "-access_log",
        "ssl_access_log",
        "access_log",
    )
    lowered = name.lower()
    for suffix in suffixes:
        if lowered.endswith(suffix):
            name = name[: -len(suffix)]
            break
    # Redirect-only log files commonly end in _redirect_access.log.  The
    # logging-role suffix is not part of the owned hostname.
    name = re.sub(r"(?:[_-](?:ssl[_-])?redirect)$", "", name, flags=re.I)
    name = name.strip("._-")
    if not name or name.lower() in {"ssl", "access", "default", "redirect"}:
        return "default-vhost"
    return name

ENVELOPE_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<stamp>[^\]]+)\]\s*(?P<tail>.*)$"
)

# "%{Host}i %a %l %u %t ..." (origin) and the front servers' matching HAProxy format.
VHOST_ENVELOPE_RE = re.compile(
    r"^(?P<host>\S+)\s+(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<stamp>[^\]]+)\]\s*(?P<tail>.*)$"
)

# Quoted fields as Apache writes them (and HAProxy with the +E flag): a quote inside
# a field is always escaped as \", so a client cannot close a field early and shift
# the status, size or front-server fields after it. Lines with bare quotes inside a
# field do not match and are reported as unparsed, never silently misread.
_QUOTED_FIELD = r'[^"\\]*(?:\\.[^"\\]*)*'
# Front-server lines carry "backend/server termination-state" after the user agent.
TAIL_RE = re.compile(
    rf'^"(?P<request>{_QUOTED_FIELD})"\s+(?P<status>\d{{3}}|-)\s+(?P<size>\S+)\s+'
    rf'"(?P<referer>{_QUOTED_FIELD})"\s+"(?P<ua>{_QUOTED_FIELD})"(?P<extra>(?:\s+[^\s"]+)*)\s*$'
)

REQUEST_RE = re.compile(
    r"^(?P<method>[A-Za-z][A-Za-z0-9_-]*)\s+(?P<target>.*?)\s+"
    r"(?P<protocol>HTTP/\d(?:\.\d+)?)$"
)

@dataclass(frozen=True)
class LogEnvelope:
    ip: str
    timestamp: datetime
    tail: str
    host: str = ""

@dataclass(frozen=True)
class LogRecord:
    ip: str
    timestamp: datetime
    request_field: str
    method: str
    target: str
    protocol: str
    status: Optional[int]
    bytes_sent: Optional[int]
    referer: str
    ua: str
    domain: str
    logfile: str
    source: str = "origin"      # "origin" (web server) or "edge" (front-server HAProxy)
    edge_server: str = ""       # HAProxy backend/server; ".../<NOSRV>" = answered by the front server
    edge_term: str = ""         # HAProxy termination state, e.g. PR-- for a denied request
    peer: str = ""              # origin only: the connection's own address (Apache %{c}a), if logged

def host_field_since() -> Optional[datetime]:
    global _HOST_FIELD_SINCE, _HOST_FIELD_INVALID_TEXT
    if HOST_FIELD_SINCE_TEXT and _HOST_FIELD_SINCE is None and HOST_FIELD_SINCE_TEXT != _HOST_FIELD_INVALID_TEXT:
        try:
            _HOST_FIELD_SINCE = parse_iso(HOST_FIELD_SINCE_TEXT)
        except ValueError:
            _HOST_FIELD_INVALID_TEXT = HOST_FIELD_SINCE_TEXT
            warning = "WTE_HOST_FIELD_SINCE: invalid ISO 8601 value; ignored"
            if warning not in CONFIG_WARNINGS:
                CONFIG_WARNINGS.append(warning)
            return None
    return _HOST_FIELD_SINCE

# Pseudo-site for host-prefixed lines written before WTE_HOST_FIELD_SINCE.
LEGACY_SITE = "pre-host-field"

def site_from_host(value: str, stamp: datetime, normaliser=None) -> str:
    """Site label from a logged Host header (or legacy %v), normalised."""
    since = host_field_since()
    if since is not None and stamp < since:
        return LEGACY_SITE
    return (normaliser or _normal_site)(value or "")

@lru_cache(maxsize=1 << 14)
def _normal_site(value: str) -> str:
    host = value.strip().strip('"').lower()
    if host in ("", "-"):
        return "no-host"
    if host.startswith("[") and "]" in host:
        host = host[1:host.index("]")]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    return safe_text(normalise_host(host), 120) or "no-host"

_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}

@lru_cache(maxsize=1 << 16)
def parse_apache_timestamp(value: str) -> Optional[datetime]:
    text = value.strip()
    # Fast path for the exact Apache/HAProxy layout "26/Nov/2026:09:40:01 -0500".
    if len(text) == 26 and text[2] == "/" and text[6] == "/" and text[11] == ":" and text[20] == " " \
            and text[21] in "+-" and text[22:].isdigit():
        try:
            hours, minutes = int(text[22:24]), int(text[24:26])
            if hours >= 24 or minutes >= 60:
                raise ValueError("invalid offset")
            offset = (hours * 60 + minutes) * (1 if text[21] == "+" else -1)
            return datetime(int(text[7:11]), _MONTHS[text[3:6]], int(text[0:2]), int(text[12:14]),
                            int(text[15:17]), int(text[18:20]), tzinfo=timezone.utc) - timedelta(minutes=offset)
        except (KeyError, ValueError):
            pass
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            stamp = datetime.strptime(text, fmt)
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            return stamp.astimezone(timezone.utc)
        except ValueError:
            continue
    return None

def extract_envelope(raw: str, *, timestamp_parser=None) -> tuple[Optional[LogEnvelope], str]:
    line = raw.rstrip("\r\n").lstrip()
    parts = line.split(None, 5)
    # Host-prefixed lines have the timestamp as the fifth token, combined lines as the fourth.
    vhost = len(parts) >= 5 and parts[4].startswith("[") and not parts[3].startswith("[")
    match = (VHOST_ENVELOPE_RE if vhost else ENVELOPE_RE).match(line)
    if not match:
        return None, "no-apache-prefix"
    stamp = (timestamp_parser or parse_apache_timestamp)(match.group("stamp"))
    if stamp is None:
        return None, "invalid-timestamp"
    return LogEnvelope(match.group("ip"), stamp, match.group("tail"),
                       match.group("host") if vhost else ""), ""

@lru_cache(maxsize=4096)
def _peer_address(token: str) -> str:
    try:
        address = ipaddress.ip_address(token.strip("[]"))
    except ValueError:
        return ""
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)

def parse_record(envelope: LogEnvelope, domain: str, logfile: str,
                 source: str = "origin", *, site_normaliser=None,
                 peer_parser=None) -> tuple[Optional[LogRecord], str]:
    match = TAIL_RE.match(envelope.tail)
    if not match:
        return None, "cannot-parse-status/referer/ua"
    request_field = match.group("request").strip()
    req_match = REQUEST_RE.match(request_field)
    if req_match:
        method = req_match.group("method").upper()
        target = req_match.group("target")
        protocol = req_match.group("protocol")
    elif request_field in ("", "-"):
        method, target, protocol = "-", "-", ""
    else:
        # Keep malformed payloads as analyzable records.  They are usually the
        # most interesting security traffic, not parser litter.
        method, target, protocol = "RAW", request_field, ""
    status_text = match.group("status")
    status = int(status_text) if status_text.isdigit() else None
    size_text = match.group("size")
    bytes_sent = int(size_text) if size_text.isdigit() else None
    extra = (match.group("extra") or "").split()
    if envelope.host:
        domain = site_from_host(envelope.host, envelope.timestamp, site_normaliser)
    if source == "edge" and ABSOLUTE_URL.match(target):
        # HTTP/2 requests are logged by HAProxy in absolute form. Same host -> origin form,
        # so pages match the origin's lines; a foreign host (proxy probing) stays absolute.
        try:
            u = _split_url(target)
            if normalise_host(u.hostname or "") == domain:
                target = (u.path or "/") + ("?" + u.query if u.query else "")
        except ValueError:
            pass
    peer = (peer_parser or _peer_address)(extra[0]) if source == "origin" and extra else ""
    return LogRecord(
        ip=envelope.ip,
        timestamp=envelope.timestamp,
        request_field=request_field,
        method=method,
        target=target,
        protocol=protocol,
        status=status,
        bytes_sent=bytes_sent,
        referer=match.group("referer"),
        ua=match.group("ua"),
        domain=domain,
        logfile=logfile,
        source=source,
        edge_server=extra[0] if extra and source == "edge" else "",
        edge_term=extra[1] if len(extra) > 1 and source == "edge" else "",
        peer=peer,
    ), ""

def normalise_host(value: str) -> str:
    host = (value or "").strip().lower().rstrip(".")
    if ":" in host:
        # Keep the whole address, and match compressed and expanded spellings.
        try:
            return str(ipaddress.IPv6Address(host))
        except ValueError:
            return host
    if host.startswith("www."):
        host = host[4:]
    return host

def host_from_value(value: str) -> str:
    return _identity(value)[0]

def is_external_referrer(referer: str, owned_domains: set[str]) -> bool:
    value = (referer or "").strip()
    if value in ("", "-") or value.startswith("/"):
        return False
    host = host_from_value(value)
    if not host:
        return False
    # Only an owned hostname or one of its subdomains is internal. A host that merely
    # shares the name under another ending (example.net for example.com) is someone
    # else's site and counts as an outside referrer.
    return not any(host == owned or host.endswith("." + owned) for owned in owned_domains)

def extract_ip_tokens(line: str) -> list[str]:
    tokens = re.findall(r"[0-9A-Fa-f:.]{3,}", line)
    out: list[str] = []
    for token in tokens:
        token = token.strip("[](),;")
        try:
            out.append(str(ipaddress.ip_address(token)))
        except ValueError:
            continue
    return list(dict.fromkeys(out))

def query_current_fail2ban(jail: str) -> tuple[Optional[set[str]], str]:
    if not jail:
        return None, "no local jail configured (WTE_FAIL2BAN_JAIL); front-server bans come from the forwarded logs"
    command = shutil.which("fail2ban-client")
    if not command:
        return None, "fail2ban-client not installed"
    try:
        result = subprocess.run(
            [command, "status", jail],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"fail2ban query failed: {exc}"
    if result.returncode != 0:
        message = (result.stderr or result.stdout).strip().splitlines()
        text = message[-1] if message else ""
        if "NOK" in text or "does not exist" in text or "Failed to access socket" in text:
            return None, f"no fail2ban jail {jail!r} on this machine (front-server bans are read from {EDGE_LOG_DIR})"
        return None, text or f"jail {jail!r} unavailable"
    current: set[str] = set()
    recognised = False
    for line in result.stdout.splitlines():
        if "Banned IP list:" in line:
            recognised = True
            current.update(extract_ip_tokens(line.split("Banned IP list:", 1)[1]))
    if not recognised:
        return None, f"fail2ban jail {jail}: unrecognised status output"
    return current, f"fail2ban jail {jail}"

def login_action(target: str) -> str:
    """The wp-login.php action named in the URL, "login" when none. WordPress also
    answers password resets, registrations and post passwords with a 302."""
    values = query_parameters(target).get("action")
    action = decode_for_detection(values[-1]).strip() if values else ""
    return safe_text(action, 40) or "login"


def ban_tag(ip: str, bans: BanData) -> str:
    """Suffix for an address in a report's source list (see BAN_TAG_LEGEND)."""
    key = _valid_ip(ip) or ip  # ban data holds the canonical spelling of each address
    if bans.current is not None and key in bans.current:
        return " [CURRENTLY BANNED]"
    if key in bans.events_in_window:
        return " [BAN EVENT]"
    return ""

@dataclass
class IPActivity:
    pages: int = 0
    library_images: int = 0
    library_docs: int = 0
    nonmanifest_images: int = 0
    unknown_images: int = 0
    unknown_docs: int = 0
    support_assets: int = 0
    media_assets: int = 0
    auxiliary: int = 0
    browser_requests: int = 0
    domains: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    def touch(self, stamp: datetime, domain: str) -> None:
        self.browser_requests += 1
        self.domains[domain] += 1
        if self.first_seen is None or stamp < self.first_seen:
            self.first_seen = stamp
        if self.last_seen is None or stamp > self.last_seen:
            self.last_seen = stamp

@dataclass
class DomainStats:
    total: int = 0
    status: Counter[int] = field(default_factory=Counter)
    status_missing: int = 0
    disposition: Counter[str] = field(default_factory=Counter)
    probe_hits: int = 0
    admin_hits: int = 0
    bot_hits: int = 0
    browser_pages: int = 0

DISPOSITIONS = (
    "INTERNAL",
    "CACHE",
    "BOT",
    "PROBE",
    "ADMIN",
    "REDIRECT",
    "CLIENT_ERROR",
    "SERVER_ERROR",
    "AUXILIARY",
    "ASSET",
    "PAGE_CANDIDATE",
    "HEAD_CHECK",
    "OTHER",
)

def status_key(status: Optional[int]) -> str:
    return str(status) if status is not None else "-"

def status_is_successish(status: Optional[int]) -> bool:
    return status is not None and (200 <= status < 300 or status == 304)

def is_reader_eligible_network(info: NetworkInfo) -> bool:
    return info.kind not in {"INTERNAL", "CACHE", "PRIVATE", "INVALID"}

def status_class_total(status: Counter[int], hundred: int) -> int:
    return sum(value for code, value in status.items() if code // 100 == hundred)

def status_class_detail(status: Counter[int], hundred: int) -> str:
    parts = [
        f"{code}={fmt_int(value)}"
        for code, value in sorted(status.items())
        if code // 100 == hundred
    ]
    return ", ".join(parts) if parts else "none"

def network_aggregate_key(ip: str) -> str:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    prefix = 24 if address.version == 4 else 64
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))

def _prefixes_aws(payload: dict) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for entry in payload.get("prefixes", []):
        cidr = entry.get("ip_prefix")
        if cidr:
            service = entry.get("service", "")
            label = "AWS CloudFront" if service == "CLOUDFRONT" else "AWS"
            out.append((cidr, label))
    for entry in payload.get("ipv6_prefixes", []):
        cidr = entry.get("ipv6_prefix")
        if cidr:
            out.append((cidr, "AWS"))
    return out

def _prefixes_google(payload: dict, label: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for entry in payload.get("prefixes", []):
        cidr = entry.get("ipv4Prefix") or entry.get("ipv6Prefix")
        if cidr:
            out.append((cidr, label))
    return out

def _prefixes_azure(payload: dict) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    values = payload.get("values")
    if isinstance(values, list):
        for group in values:
            properties = group.get("properties", {})
            for cidr in properties.get("addressPrefixes", []):
                out.append((cidr, "Microsoft Azure"))
        return out
    for cidr in payload.get("prefixes", []) or []:
        if isinstance(cidr, str):
            out.append((cidr, "Microsoft Azure"))
    return out

def _prefixes_cloudflare(payload: dict) -> list[tuple[str, str]]:
    result = payload.get("result", {})
    out: list[tuple[str, str]] = []
    for key in ("ipv4_cidrs", "ipv6_cidrs"):
        for cidr in result.get(key, []) or []:
            out.append((cidr, "Cloudflare"))
    return out

WPCONF_DEFINE = re.compile(
    r"""define\s*\(\s*['"](?P<key>DB_NAME|DB_USER|DB_PASSWORD|DB_HOST)['"]\s*,\s*"""
    r"""(?:'(?P<single>[^'\\]*(?:\\.[^'\\]*)*)'|"(?P<double>[^"\\]*(?:\\.[^"\\]*)*)")\s*\)"""
)


def _php_string(match: re.Match) -> str:
    """The value of a literal PHP string, as PHP reads it."""
    single = match.group("single")
    if single is not None:
        return re.sub(r"\\([\\'])", r"\1", single)  # single quotes know only \\ and \'
    double = match.group("double")
    if "$" in double or "\\" in double:
        raise ValueError(f"{match.group('key')}: double-quoted value with $ or \\ is not evaluated; "
                         "use single quotes in wp-config.php")
    return double

WPCONF_PREFIX = re.compile(
    r"""\$table_prefix\s*=\s*['"](?P<val>[^'"]*)['"]"""
)

VALID_TABLE_PREFIX = re.compile(r"^[A-Za-z0-9_]+$")

def fetch_attachments(
    creds: dict[str, str], prefix: str
) -> tuple[Optional[list[str]], Optional[str]]:
    if not VALID_TABLE_PREFIX.fullmatch(prefix):
        return None, f"unsafe table prefix {prefix!r}"
    rows, error = mysql_query(
        creds,
        (
            f"SELECT pm.meta_value FROM {prefix}postmeta pm "
            f"JOIN {prefix}posts po ON po.ID = pm.post_id "
            f"AND po.post_type = 'attachment' "
            f"WHERE pm.meta_key = '_wp_attached_file'"
        ),
    )
    if error:
        return None, error
    return sorted({value.strip().lstrip("/") for value in rows or [] if value.strip()}), None

def _selftest_log_line(
    ip: str,
    stamp: datetime,
    request: str,
    status: str,
    ua: str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "Chrome/120.0 Safari/537.36",
    referer: str = "-",
) -> str:
    return (
        f'{ip} - - [{stamp:%d/%b/%Y:%H:%M:%S %z}] '
        f'"{request}" {status} 123 "{referer}" "{ua}"\n'
    )

# ==================== Canonical targets and site-scoped manifests ====================

def json_digest(value: object) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode()).hexdigest()


def parse_iso(value: str) -> datetime:
    text = value.strip().replace(" UTC", "+00:00")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    stamp = datetime.fromisoformat(text)
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


def period_window(name: str, now: Optional[datetime] = None) -> TimeWindow:
    if name not in PERIOD_SPECS:
        raise ValueError(f"Unknown period: {name}")
    label, span = PERIOD_SPECS[name]
    end = now or AS_OF or utc_now()
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    end = end.astimezone(timezone.utc)
    if WINDOW_ANCHOR == "calendar":
        end = datetime.combine(end.date(), dt_time.min, tzinfo=timezone.utc)
    return TimeWindow(name, label, end - span, end)


def set_window_anchor(value: str) -> None:
    global WINDOW_ANCHOR
    if value not in {"calendar", "sliding"}:
        raise ValueError("anchor must be calendar or sliding")
    WINDOW_ANCHOR = value


def target_path(target: str) -> str:
    """Keep origin-form // paths intact. Only explicit HTTP URLs are absolute."""
    value = target or "-"
    if value in ("-", "*"):
        return value
    if ABSOLUTE_URL.match(value):
        try:
            return _split_url(value).path or "/"
        except ValueError:
            return value.split("?", 1)[0]
    return value.split("?", 1)[0].split("#", 1)[0] or "/"


def decode_for_detection(value: str, plus: bool = False) -> str:
    """Detection normalization only. Never use this to join content identities."""
    current = value or ""
    decoder = unquote_plus if plus else unquote
    for _ in range(3):
        decoded = decoder(current)
        if current == decoded:
            break
        current = decoded
    return current.lower()


def query_parameters(target: str) -> dict[str, list[str]]:
    query = target.partition("?")[2].split("#", 1)[0]
    try:
        return parse_qs(query, keep_blank_values=True, max_num_fields=2048)
    except ValueError:
        return {}


@dataclass(frozen=True)
class TargetFlags:
    path: str
    kind: str
    auxiliary: bool
    admin: bool
    wp_login: bool
    probe: bool
    probe_reason: str
    category: str = "CONTENT"
    surface: str = ""


_SLASHES = re.compile(r"/+")
_WP_JSON = re.compile(r"(?:^|/)wp-json(?:/|$)(.*)")
_ADMIN_SUFFIX = re.compile(r"/(?:wp-admin(?:/|$)|wp-login\.php(?:$|/)|wp-cron\.php$|xmlrpc\.php$)")
_WP_LOGIN = re.compile(r"(?:^|/)wp-login\.php(?:$|/)")
_FEED = re.compile(r"(?:^|/)(?:feed|rss|rss2|atom)(?:/[^/]*)?/?$")
_EMBED = re.compile(r"/(?:embed|oembed)/?$")
_ERROR_PAGE = re.compile(r"(?:^|/)(?:error-404|404|not-found)(?:\.(?:html?|php))?/?$")
_SITEMAP = re.compile(r"(?:^|/)[^/]*sitemap[^/]*\.xml$")
_REST_USERS = re.compile(r"^/wp/v2/users(?:/|$)")
_SCANNER_ENDPOINT = re.compile(r"(?:^|/)(?:setup-config|shell|cmd|eval|filemanager)(?:[./]|$)")


@lru_cache(maxsize=1 << 15)
def classify_target(method: str, target: str, request_field: str) -> TargetFlags:
    path = target_path(target)
    low = _SLASHES.sub("/", decode_for_detection(path))
    detection = decode_for_detection(f"{target} {request_field}", plus=True)
    params = query_parameters(target)
    # Query keys are structural. Search text containing 'rest_route=' is not a route.
    route_values = params.get("rest_route", [])
    pretty = _WP_JSON.search(low)
    route = "/" + pretty.group(1).lstrip("/") if pretty else ""
    if route_values:
        route = "/" + decode_for_detection(route_values[0]).lstrip("/")
    admin = bool(ADMIN_PATH_PATTERN.search(low) or _ADMIN_SUFFIX.search(low))
    wp_login = bool(_WP_LOGIN.search(low))
    category = "CONTENT"
    if admin:
        category = "ADMIN"
    elif pretty or "rest_route" in params:
        category = "API"
    elif _FEED.search(low) or "feed" in params:
        category = "FEED"
    elif _EMBED.search(low) or params.get("embed") in (["true"], ["1"]):
        category = "EMBED"
    elif _ERROR_PAGE.search(low):
        category = "ERROR_DESTINATION"
    elif AUXILIARY_PATH_PATTERN.search(low) or _SITEMAP.search(low):
        category = "AUXILIARY"
    surface = ""
    if _REST_USERS.match(route):
        surface = "REST_USERS"  # Public API surface, not proof of enumeration abuse.
    elif route.rstrip("/") == "/batch/v1":
        surface = "REST_BATCH"
    reason = ""
    if method == "RAW" and request_field not in ("", "-"):
        reason = "non-http-request"
    if ATTACK_PAYLOAD_PATTERN.search(detection):
        reason = "attack-payload"
    elif SENSITIVE_PATH_PATTERN.search(low):
        reason = "sensitive-path"
    else:
        base = os.path.basename(low.rstrip("/"))
        if base.endswith(SUSPICIOUS_SCRIPT_SUFFIXES) and base not in ALLOWED_PUBLIC_SCRIPTS:
            reason = "unexpected-script"
        elif _SCANNER_ENDPOINT.search(low):
            reason = "scanner-endpoint"
    kind = path_kind(unquote(path))
    return TargetFlags(path, kind, category not in {"CONTENT", "ADMIN"}, admin,
                       wp_login, bool(reason), reason, category, surface)


_IDENTITY_MEMO = threading.local()


def _identity(value: str) -> tuple[str, str]:
    """(host, base path) of a URL, host name or log label. Memoised per thread:
    the same few site identities are looked up for nearly every request."""
    memo = getattr(_IDENTITY_MEMO, "memo", None)
    if memo is None:
        memo = _IDENTITY_MEMO.memo = {}
    key = str(value or "")
    found = memo.get(key)
    if found is None:
        if len(memo) >= 1 << 16:
            memo.clear()
        found = memo[key] = _parse_identity(key)
    return found


def _parse_identity(value: str) -> tuple[str, str]:
    text = value.strip()
    if not text:
        return "", "/"
    # Parsed Host fields and manifest keys may already have lost URL brackets.
    # Feeding a bare IPv6 address to urlsplit as an authority loses all but
    # its first group. Preserve an optional multisite base path as well.
    if "://" not in text and not text.startswith("[") and text.count(":") >= 2:
        literal, _, base = text.partition("/")
        if literal.count(":") >= 2:
            base = base.split("#", 1)[0].split("?", 1)[0].strip("/")
            return normalise_host(literal), f"/{base}/" if base else "/"
    try:
        u = _split_url(text if "://" in text else "//" + text)
        host = normalise_host(u.hostname or "")
        path = "/" + u.path.strip("/") + "/" if u.path.strip("/") else "/"
        return host, path
    except ValueError:
        return "", "/"


def _alias_key(value: str) -> str:
    host, path = _identity(value)
    return host + (path if path != "/" else "")


@dataclass(frozen=True)
class SiteAssets:
    site_id: str
    host: str
    base_path: str
    uploads_prefix: str
    images: frozenset[str]
    documents: frozenset[str]
    chrome: frozenset[str]
    aliases: frozenset[str]
    generated: str = ""


@dataclass
class ManifestLookups:
    manifest: Optional[dict]
    images: frozenset[str] = frozenset()  # Stats only; never used for cross-site matching.
    documents: frozenset[str] = frozenset()
    chrome: frozenset[str] = frozenset()
    available: bool = False
    error: str = ""
    sites: dict[str, SiteAssets] = field(default_factory=dict)
    aliases: dict[str, set[str]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    snapshot: str = "unavailable"
    # Configured identities can pair events even when no attachments are known.
    context_aliases: dict[str, str] = field(default_factory=dict)

    def resolve(self, log_identity: str, target: str = "/") -> Optional[SiteAssets]:
        # Resolve only the log/vhost identity. An attacker-controlled absolute target
        # cannot borrow another site's manifest.
        token = _alias_key(log_identity)
        ids = self.aliases.get(token, set())
        if not ids:
            return None
        path = unquote(target_path(target))
        candidates = []
        for key in ids:
            site = self.sites[key]
            if path.startswith(site.uploads_prefix):
                candidates.append((len(site.uploads_prefix), site))
            elif site.base_path == "/" or path == site.base_path.rstrip("/") or path.startswith(site.base_path):
                candidates.append((len(site.base_path), site))
        if not candidates:
            return None
        score = max(length for length, _ in candidates)
        matches = [site for length, site in candidates if length == score]
        return matches[0] if len(matches) == 1 else None

    def context_id(self, log_identity: str, target: str = "/") -> str:
        site = self.resolve(log_identity, target)
        if site:
            return site.site_id
        token = _alias_key(log_identity)
        return "unresolved:" + self.context_aliases.get(token, token)


def load_site_aliases() -> tuple[dict[str, str], list[str]]:
    aliases = dict(DEFAULT_SITE_ALIASES)
    raw = os.environ.get("WTE_SITE_ALIASES", "").strip()
    warnings: list[str] = []
    if raw:
        try:
            payload = json.loads(raw) if raw.startswith("{") else json.loads(Path(raw).read_text())
            values = payload.get("aliases", payload)
            if not isinstance(values, dict) or not all(isinstance(v, str) for v in values.values()):
                raise ValueError("aliases must be a string-to-string mapping")
            aliases.update(values)
        except (OSError, ValueError, AttributeError) as exc:
            warnings.append(f"WTE_SITE_ALIASES unreadable/invalid: {exc}")
    return aliases, warnings


def _context_aliases(aliases: dict[str, str], warnings: list[str]) -> dict[str, str]:
    """Resolve configured chains once. Cyclic labels keep separate identities."""
    links = {}
    for label, target in aliases.items():
        key, value = _alias_key(label), _alias_key(target)
        if not key or not value:
            warnings.append(f"Empty site alias ignored for {label!r}")
        elif key != value:
            links[key] = value
    result: dict[str, str] = {}
    rejected: set[str] = set()
    for label in links:
        if label in result or label in rejected:
            continue
        trail: set[str] = set()
        key = label
        while key in links and key not in trail and key not in result and key not in rejected:
            trail.add(key)
            key = links[key]
        if key in trail or key in rejected:
            rejected.update(trail)
            continue
        canonical = result.get(key, key)
        for item in trail:
            result[item] = canonical
    if rejected:
        warnings.append("Cyclic site aliases ignored: " + ", ".join(sorted(rejected)))
    return result


def manifest_from_payload(payload: object, extra_aliases: Optional[dict[str, str]] = None) -> ManifestLookups:
    aliases, warnings = load_site_aliases()
    aliases.update(extra_aliases or {})
    out = ManifestLookups(payload if isinstance(payload, dict) else None, warnings=warnings)
    out.context_aliases = _context_aliases(aliases, warnings)
    if not isinstance(payload, dict) or not isinstance(payload.get("sites"), dict) or not payload["sites"]:
        out.error = "manifest has no valid site dictionary"
        return out
    for label, raw in payload["sites"].items():
        if not isinstance(raw, dict) or not isinstance(raw.get("attachments"), list):
            out.warnings.append(f"Invalid site entry: {label}")
            continue
        host, base = _identity(str(raw.get("siteurl", label)))
        if not host:
            out.warnings.append(f"Site {label}: no usable hostname")
            continue
        base = str(raw.get("base_path", base))
        base = "/" + base.strip("/") + "/" if base.strip("/") else "/"
        uploads = str(raw.get("uploads_prefix", "/wp-content/uploads/"))
        if not uploads.startswith("/") or "://" in uploads:
            out.warnings.append(f"Site {label}: invalid uploads_prefix")
            continue
        uploads = uploads.rstrip("/") + "/"
        images: set[str] = set()
        docs: set[str] = set()
        chrome: set[str] = set()
        valid = True
        for rel in raw["attachments"]:
            if not isinstance(rel, str) or ".." in rel.split("/") or "://" in rel:
                valid = False
                break
            rel = rel.lstrip("/")
            path = uploads + rel
            variants = {path, SCALED_SUFFIX.sub("", path)}
            if rel in CHROME_ASSETS:
                chrome.update(variants)
            elif IMG_EXT.search(rel):
                images.update(variants)
            elif DOC_EXT.search(rel):
                docs.update(variants)
        if not valid:
            out.warnings.append(f"Site {label}: invalid attachment path")
            continue
        key = str(label)
        alias_values = {str(label), host, host + (base if base != "/" else "")}
        raw_aliases = raw.get("aliases", [])
        if isinstance(raw_aliases, list):
            alias_values.update(x for x in raw_aliases if isinstance(x, str))
        site = SiteAssets(key, host, base, uploads, frozenset(images), frozenset(docs),
                          frozenset(chrome), frozenset(_alias_key(a) for a in alias_values),
                          str(raw.get("generated", payload.get("generated", ""))))
        out.sites[key] = site
        for alias in site.aliases:
            out.aliases.setdefault(alias, set()).add(key)
    # Resolve explicit aliases against canonical identities, not substring guessing.
    for token, target in out.context_aliases.items():
        if target in out.aliases:
            out.aliases[token] = set(out.aliases[target])
        else:
            # A partial manifest may still contain this label for a different site.
            out.aliases.pop(token, None)
    out.available = bool(out.sites)
    if not out.available:
        out.error = "manifest contains no usable sites"
    out.images = frozenset(p for s in out.sites.values() for p in s.images)
    out.documents = frozenset(p for s in out.sites.values() for p in s.documents)
    out.chrome = frozenset(p for s in out.sites.values() for p in s.chrome)
    out.snapshot = json_digest({"manifest": payload, "aliases": aliases})
    return out


def load_manifest() -> ManifestLookups:
    try:
        with open(MANIFEST, encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError) as exc:
        out = manifest_from_payload(None)
        out.error = f"cannot load {MANIFEST}: {exc}"
        return out
    return manifest_from_payload(payload)


def classify_manifest_asset(flags: TargetFlags, target: str, lookups: ManifestLookups,
                            domain: str = "") -> tuple[str, bool]:
    site = lookups.resolve(domain, target)
    candidates = normalize_request_path(target)
    if site and site.base_path != "/":
        # A subdirectory multisite serves a subsite's uploads under its own path as well:
        # /sub/wp-content/uploads/sites/2/x.jpg is /wp-content/uploads/sites/2/x.jpg.
        candidates += ["/" + c[len(site.base_path):] for c in candidates if c.startswith(site.base_path)]
    if site and any(c in site.chrome for c in candidates):
        return "CHROME", True
    if flags.kind == "IMAGE":
        if not site:
            return "UNKNOWN_IMAGE", False
        return ("LIBRARY_IMAGE" if any(c in site.images for c in candidates) else "NONMANIFEST_IMAGE"), False
    if flags.kind == "DOCUMENT":
        if site and any(c in site.documents for c in candidates):
            return "LIBRARY_DOCUMENT", False
        return "UNKNOWN_DOCUMENT", False
    return flags.kind, False


def portfolio_domains(lookups: ManifestLookups, files: Iterable[str]) -> set[str]:
    domains = {s.host for s in lookups.sites.values()}
    domains.update(host_from_value(domain_of(f)) for f in files if "." in domain_of(f))
    domains.update(host_from_value(v) for v in parse_csv_env("WTE_PORTFOLIO_DOMAINS"))
    # Explicit alias targets can declare portfolio ownership without a manifest.
    domains.update(host_from_value(v) for v in lookups.context_aliases.values())
    return {d for d in domains if d and ("." in d or ":" in d)}


# ==================== Network lookup and provenance ====================

def normalise_netblocks(payload: object) -> list[dict]:
    entries = payload.get("netblocks", payload) if isinstance(payload, dict) else payload
    if isinstance(entries, dict):
        rows = []
        for cidr, meta in entries.items():
            if isinstance(meta, str):
                rows.append({"cidr": cidr, "provider": meta, "kind": "DATACENTER"})
            elif isinstance(meta, dict):
                rows.append({**meta, "cidr": cidr})
            else:
                raise ValueError("invalid netblock mapping entry")
    elif isinstance(entries, list):
        rows = entries
    else:
        raise ValueError("netblocks must be a list or mapping")
    result = []
    for row in rows:
        if not isinstance(row, dict) or not row.get("cidr"):
            raise ValueError("netblock entry lacks cidr")
        copy = dict(row)
        copy["cidr"] = str(ipaddress.ip_network(str(row["cidr"]), strict=False))
        copy["provider"] = str(row.get("provider", row.get("label", "Unknown")))
        copy["kind"] = str(row.get("kind", "DATACENTER")).upper()
        if copy["kind"] not in {"DATACENTER", "CACHE", "INTERNAL", "PRIVATE", "UNCLASSIFIED"}:
            raise ValueError(f"unknown netblock kind: {copy['kind']}")
        result.append(copy)
    return result


class NetworkClassifier:
    """Indexed longest-prefix matching. Lookup is bounded by address width."""
    def __init__(self) -> None:
        self.warnings: list[str] = []
        self.rules: list[NetworkRule] = []
        self.payload: dict = {}
        self.internal = self._special("WTE_INTERNAL_CIDRS", DEFAULT_INTERNAL_CIDRS, "INTERNAL")
        self.cache_ranges = self._special("WTE_CACHE_CIDRS", DEFAULT_CACHE_CIDRS, "CACHE")
        for cidr, provider, kind in BUILTIN_NETBLOCKS:
            self.rules.append(NetworkRule(ipaddress.ip_network(cidr), provider, kind, "builtin"))
        if NETBLOCK_FILE:
            try:
                with open(NETBLOCK_FILE, encoding="utf-8") as handle:
                    payload = json.load(handle)
                self.payload = payload if isinstance(payload, dict) else {}
                for row in normalise_netblocks(payload):
                    self.rules.append(NetworkRule(ipaddress.ip_network(row["cidr"]), row["provider"], row["kind"], "external"))
            except (OSError, ValueError, TypeError) as exc:
                self.warnings.append(f"Cannot load netblock snapshot {NETBLOCK_FILE}: {exc}")
        self.rules.sort(key=lambda r: (r.network.version, r.network.prefixlen, r.source == "external"), reverse=True)
        self._index: dict[tuple[int, int, int], NetworkRule] = {}
        self._lengths: dict[int, list[int]] = {}
        for r in self.rules:
            key = (r.network.version, r.network.prefixlen, int(r.network.network_address))
            self._index.setdefault(key, r)
        for version in (4, 6):
            self._lengths[version] = sorted({r.network.prefixlen for r in self.rules if r.network.version == version}, reverse=True)
        self._cache: dict[str, NetworkInfo] = {}
        self.snapshot = json_digest({"rules": [(str(r.network), r.provider, r.kind, r.source) for r in self.rules],
                                     "internal": [str(r.network) for r in self.internal],
                                     "cache": [str(r.network) for r in self.cache_ranges]})

    def _special(self, env: str, defaults: tuple, kind: str) -> list[NetworkRule]:
        rules = []
        for cidr in parse_csv_env(env, defaults):
            try:
                rules.append(NetworkRule(ipaddress.ip_network(cidr, strict=False), kind.title(), kind, "configured"))
            except ValueError as exc:
                self.warnings.append(f"Invalid {env} CIDR {cidr!r}: {exc}")
        return sorted(rules, key=lambda r: r.network.prefixlen, reverse=True)

    def classify(self, ip: str) -> NetworkInfo:
        cached = self._cache.get(ip)
        if cached is not None:
            return cached
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return NetworkInfo("INVALID")
        for rules in (self.internal, self.cache_ranges):
            for r in rules:
                if addr.version == r.network.version and addr in r.network:
                    info = NetworkInfo(r.kind, r.provider, str(r.network), r.source)
                    self._cache[ip] = info
                    return info
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            info = NetworkInfo("PRIVATE")
        else:
            info = NetworkInfo("UNCLASSIFIED")
            bits, number = addr.max_prefixlen, int(addr)
            for length in self._lengths[addr.version]:
                base = (number >> (bits-length)) << (bits-length)
                rule = self._index.get((addr.version, length, base))
                if rule:
                    info = NetworkInfo(rule.kind, rule.provider, str(rule.network), rule.source)
                    break
        self._cache[ip] = info
        return info

    @property
    def external_rule_count(self) -> int:
        return sum(r.source == "external" for r in self.rules)

    @property
    def builtin_rule_count(self) -> int:
        return sum(r.source == "builtin" for r in self.rules)

    @property
    def external_configured(self) -> bool:
        return self.external_rule_count > 0

    @property
    def coverage_notes(self) -> list[str]:
        notes = []
        if not self.external_configured:
            notes.append("Only inherited seed prefixes are available; network coverage is incomplete.")
        providers = {r.provider for r in self.rules if r.source == "external"}
        missing = [p for p in ("AWS", "Microsoft Azure", "Google Cloud") if not any(s.startswith(p) for s in providers)]
        if missing:
            notes.append("No external snapshot for: " + ", ".join(missing))
        generated = self.payload.get("generated")
        try:
            age = ((AS_OF or utc_now()) - parse_iso(str(generated))).total_seconds() / 86400
            if age > 14:
                notes.append(f"Netblock snapshot is {age:.1f} days old; refresh may be needed.")
        except (ValueError, TypeError):
            if self.external_configured:
                notes.append("Netblock snapshot freshness is unknown.")
        source_states = self.payload.get("source_status", {})
        if not isinstance(source_states, dict):
            notes.append("Source-specific freshness metadata is invalid/unknown.")
            source_states = {}
        for label, state in source_states.items():
            if isinstance(state, dict) and state.get("status") != "ok":
                notes.append(f"Source {label}: {state.get('status', 'unknown')}; retained rules may be stale.")
        notes.append("Prefix ownership does not identify an operator or verify a crawler. UNCLASSIFIED does not mean residential.")
        return notes

    def provider_coverage(self, ips: Iterable[str]) -> Counter[str]:
        # Callers may provide Counter directly to avoid expanding every request.
        values = ips.items() if isinstance(ips, Counter) else Counter(ips).items()
        out: Counter[str] = Counter()
        for ip, count in values:
            info = self.classify(ip)
            out[info.provider or info.kind] += count
        return out
# ==================== Request accounting and bounded evidence ====================

@dataclass
class ClientFingerprint:
    requests: int = 0
    probe_hits: int = 0
    page_hits: int = 0
    bot_hits: int = 0
    paths: Counter[tuple[str, str]] = field(default_factory=Counter)
    paths_complete: bool = True
    uas: Counter[str] = field(default_factory=Counter)
    domains: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None

    def observe(self, path: str, status: Optional[int], stamp: datetime, domain: str,
                ua: str, method: str = "GET") -> None:
        self.requests += 1
        key = (method, path)
        if key in self.paths or len(self.paths) < FINGERPRINT_PATH_LIMIT:
            self.paths[key] += 1
        else:
            self.paths_complete = False
        self.domains[domain] += 1
        if ua in self.uas or len(self.uas) < 8:
            self.uas[ua] += 1
        self.first_seen = min(self.first_seen or stamp, stamp)
        self.last_seen = max(self.last_seen or stamp, stamp)

    @property
    def signature(self) -> tuple[int, str]:
        return self.requests, json_digest(sorted((m, p, n) for (m, p), n in self.paths.items()))


@dataclass(frozen=True)
class ProbeKey:
    site: str
    method: str
    target: str
    status: Optional[int]
    response_bytes: Optional[int]
    source: str
    reason: str


@dataclass
class ProbeDetail:
    count: int = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    logfile: str = ""
    line_number: int = 0


@dataclass
class EvidenceEvent:
    stamp: datetime
    site: str
    ip: str
    ua: str
    target: str
    subtype: str
    referer: str = "-"
    network: str = "UNCLASSIFIED"
    log_domain: str = ""
    status: Optional[int] = None
    source_id: tuple[str, int] = ("", 0)

    @property
    def context(self) -> tuple[str, str, str]:
        return self.site, self.ip, self.ua  # Exact user agent; not a person identifier.


EVIDENCE_BUCKETS = {
    "PAGE_IMAGE": "page + site-manifest image; no hosting match",
    "HOSTED_PAGE_IMAGE": "page + site-manifest image on hosting network",
    "PROBE_ASSOCIATED": "page with probe activity in the bounded same-client context",
    "UNVERIFIED_IMAGE": "page + image without site-manifest verification",
    "PAGE_DOCUMENT": "page + site-manifest document; intent unresolved",
    "PAGE_SUPPORT": "page + CSS/JS/font/media only",
    "TEXT_ONLY": "no associated asset observed within the evidence interval",
    "PROVISIONAL": "look-ahead context extends beyond the snapshot cutoff",
}


@dataclass
class PageEvidence:
    event: EvidenceEvent
    bucket: str = "TEXT_ONLY"
    assets: Counter[str] = field(default_factory=Counter)
    nearby_probes: int = 0
    matched_by_referrer: int = 0
    context_complete: bool = True


@dataclass
class Analysis:
    window: TimeWindow
    total: int = 0
    files_discovered: int = 0
    files_scanned: int = 0  # Successfully read to EOF.
    files_opened: int = 0
    files_skipped: int = 0  # last written before the period; nothing in them can count
    vhosts_scanned: int = 0
    file_errors: dict[str, str] = field(default_factory=dict)
    input_inventory: list[dict] = field(default_factory=list)
    in_window_unparsed: int = 0
    undated_lines_seen: int = 0      # every scanned file, whatever the period
    undated_lines_near: int = 0      # placed in this window by the dated line next to them
    undated_lines_unplaced: int = 0  # no dated line in the same block of their file
    status: Counter[int] = field(default_factory=Counter)
    status_missing: int = 0
    disposition: Counter[str] = field(default_factory=Counter)
    signals: Counter[str] = field(default_factory=Counter)
    categories: Counter[str] = field(default_factory=Counter)
    surfaces: Counter[str] = field(default_factory=Counter)
    pages: Counter[str] = field(default_factory=Counter)
    browser_page_requests: int = 0
    nonbrowser_page_candidates: int = 0
    domain: defaultdict[str, DomainStats] = field(default_factory=lambda: defaultdict(DomainStats))
    clients: defaultdict[str, ClientFingerprint] = field(default_factory=lambda: defaultdict(ClientFingerprint))
    ip_activity: defaultdict[str, IPActivity] = field(default_factory=lambda: defaultdict(IPActivity))
    ip_page_urls: defaultdict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    uas: Counter[str] = field(default_factory=Counter)
    unknown_uas: Counter[str] = field(default_factory=Counter)
    bot_uas: Counter[str] = field(default_factory=Counter)
    bot_classes: Counter[str] = field(default_factory=Counter)
    refs: Counter[str] = field(default_factory=Counter)
    admin_refs: Counter[str] = field(default_factory=Counter)
    probe_ip: Counter[str] = field(default_factory=Counter)
    probe_url: Counter[str] = field(default_factory=Counter)
    probe_status: Counter[str] = field(default_factory=Counter)
    probe_reason: Counter[str] = field(default_factory=Counter)
    probe_terminal_status: Counter[str] = field(default_factory=Counter)
    probe_details: dict[ProbeKey, ProbeDetail] = field(default_factory=dict)
    probe_detail_overflow: int = 0
    wplogin_total: int = 0
    wplogin_ip: Counter[str] = field(default_factory=Counter)
    wplogin_domain: Counter[str] = field(default_factory=Counter)
    wplogin_status: Counter[str] = field(default_factory=Counter)
    wplogin_method: Counter[str] = field(default_factory=Counter)
    admin_ip: Counter[str] = field(default_factory=Counter)
    wordlist: Counter[str] = field(default_factory=Counter)
    blocked_ip: Counter[str] = field(default_factory=Counter)
    blocked_url: Counter[str] = field(default_factory=Counter)
    server_error_url: Counter[str] = field(default_factory=Counter)
    server_error_domain: Counter[str] = field(default_factory=Counter)
    server_error_ip: Counter[str] = field(default_factory=Counter)
    server_error_status: Counter[str] = field(default_factory=Counter)
    document_requests: Counter[tuple[str, str, int, str]] = field(default_factory=Counter)
    document_bytes: Counter[tuple[str, str]] = field(default_factory=Counter)
    unparsed_reasons: Counter[str] = field(default_factory=Counter)
    unparsed_samples: list[tuple[str, str, str]] = field(default_factory=list)
    page_evidence: list[PageEvidence] = field(default_factory=list)
    context_events: list[EvidenceEvent] = field(default_factory=list, repr=False)
    context_cutoff: Optional[datetime] = None
    evidence_ready: bool = False
    manifest_snapshot: str = "unavailable"
    network_snapshot: str = "unavailable"
    settings_snapshot: str = ""
    warnings: list[str] = field(default_factory=list)
    # Front servers: only requests HAProxy answered itself are analysed.
    origin_files: int = 0
    edge_files: int = 0
    edge_answered: int = 0
    edge_forwarded: int = 0
    edge_unknown: int = 0
    edge_front: Counter[str] = field(default_factory=Counter)
    edge_status: Counter[str] = field(default_factory=Counter)
    edge_route: Counter[str] = field(default_factory=Counter)
    edge_refused_ip: Counter[str] = field(default_factory=Counter)
    edge_refused_target: Counter[str] = field(default_factory=Counter)
    edge_holding: Counter[str] = field(default_factory=Counter)
    edge_redirect_site: Counter[str] = field(default_factory=Counter)
    origin_unreachable: int = 0
    host_field_legacy: int = 0
    edge_conn_errors: Counter[str] = field(default_factory=Counter)   # source IP -> TLS/protocol errors
    edge_conn_kinds: Counter[str] = field(default_factory=Counter)
    origin_with_peer: int = 0
    origin_peer: Counter[str] = field(default_factory=Counter)
    bypass_total: int = 0
    bypass_peer: Counter[str] = field(default_factory=Counter)
    bypass_client: Counter[str] = field(default_factory=Counter)
    bypass_target: Counter[str] = field(default_factory=Counter)
    wplogin_accepted: list[tuple[str, str, str]] = field(default_factory=list)  # first 200
    wplogin_accepted_total: int = 0
    wplogin_redirected_actions: Counter[str] = field(default_factory=Counter)  # lostpassword, postpass...


def edge_answered_by_front(record: LogRecord) -> Optional[bool]:
    """True: HAProxy answered (no server); False: forwarded to the origin; None: unknown."""
    if not record.edge_server or "/" not in record.edge_server:
        return None
    return record.edge_server.rsplit("/", 1)[1] == "<NOSRV>"


def _page_eligible(record: LogRecord, flags: TargetFlags, network: NetworkInfo, ua_kind: str) -> bool:
    return (record.method == "GET" and record.status in (200, 304) and flags.kind == "PAGE"
            and flags.category == "CONTENT" and not flags.probe and not flags.admin
            and ua_kind == "BROWSER" and is_reader_eligible_network(network))


def evidence_event(record: LogRecord, lookups: ManifestLookups, networks: NetworkClassifier,
                   line_number: int = 0, *, network: Optional[NetworkInfo] = None,
                   ua_kind: Optional[str] = None, flags: Optional[TargetFlags] = None) -> Optional[EvidenceEvent]:
    network = network if network is not None else networks.classify(record.ip)
    ua_kind = ua_kind if ua_kind is not None else classify_ua(record.ua)[0]
    if ua_kind != "BROWSER" or not is_reader_eligible_network(network):
        return None
    flags = flags if flags is not None else classify_target(record.method, record.target, record.request_field)
    subtype = ""
    if flags.probe:
        subtype = "PROBE"
    elif _page_eligible(record, flags, network, ua_kind):
        subtype = "PAGE"
    elif record.method == "GET" and status_is_successish(record.status) and not flags.admin:
        if flags.auxiliary:
            subtype = "AUXILIARY"
        else:
            subtype, chrome = classify_manifest_asset(flags, record.target, lookups, record.domain)
            if chrome or subtype == "PAGE":
                return None
    if not subtype:
        return None
    return EvidenceEvent(record.timestamp, lookups.context_id(record.domain, record.target),
                         record.ip, record.ua, record.target, subtype, record.referer,
                         network.kind, record.domain, record.status, (record.logfile, line_number))


@dataclass(frozen=True)
class RecordFacts:
    """Read-only classifications of one request, shared by every overlapping report window."""
    network: NetworkInfo
    ua_kind: str
    ua_reason: str
    flags: TargetFlags
    event: Optional[EvidenceEvent]
    referrer_kind: str = ""


def prepare_record(record: LogRecord, lookups: ManifestLookups, networks: NetworkClassifier,
                   owned_domains: set[str], line_number: int = 0, *,
                   ua_classifier=classify_ua, target_classifier=classify_target) -> RecordFacts:
    network = networks.classify(record.ip)
    ua_kind, ua_reason = ua_classifier(record.ua)
    flags = target_classifier(record.method, record.target, record.request_field)
    event = evidence_event(record, lookups, networks, line_number,
                           network=network, ua_kind=ua_kind, flags=flags)
    referrer_kind = ""
    if _page_eligible(record, flags, network, ua_kind) and is_external_referrer(record.referer, owned_domains):
        ref_flags = target_classifier("GET", record.referer, "")
        referrer_kind = "admin" if ref_flags.admin or ref_flags.probe else "content"
    return RecordFacts(network, ua_kind, ua_reason, flags, event, referrer_kind)


def process_record(a: Analysis, record: LogRecord, lookups: ManifestLookups,
                   networks: NetworkClassifier, owned_domains: set[str], *,
                   line_number: int = 0, collect_context: bool = True,
                   facts: Optional[RecordFacts] = None) -> None:
    """Account once per parsed request. Security signals deliberately overlap.
    `facts` may carry prepare_record() for this record, already computed (possibly in a worker)."""
    a.total += 1
    if record.domain == LEGACY_SITE:
        a.host_field_legacy += 1
    if record.peer:
        a.origin_with_peer += 1
        a.origin_peer[record.peer] += 1
        if FRONT_PEERS and record.peer not in FRONT_PEERS:
            key = record.peer + (" (this machine)" if record.peer in local_peers() else "")
            a.bypass_total += 1
            a.bypass_peer[key] += 1
            a.bypass_client[record.ip] += 1
            a.bypass_target[record.domain + " " + record.method + " " + record.target + " -> " + status_key(record.status)] += 1
    if record.source == "edge":
        front = domain_of(record.logfile)
        a.edge_answered += 1
        a.edge_front[front] += 1
        a.edge_status[status_key(record.status)] += 1
        a.edge_route[record.edge_server] += 1
        backend = record.edge_server.rsplit("/", 1)[0]
        if record.status == 503 and backend not in EDGE_FRONTENDS:
            a.origin_unreachable += 1
        elif record.status is not None and 300 <= record.status < 400:
            a.edge_redirect_site[record.domain] += 1
        elif record.status is not None and 400 <= record.status < 500:
            a.edge_refused_ip[record.ip] += 1
            a.edge_refused_target[record.domain + " " + record.method + " " + record.target] += 1
        elif record.status == 200 and record.method in ("GET", "HEAD"):
            a.edge_holding[record.domain] += 1
    ds = a.domain[record.domain]
    ds.total += 1
    if record.status is None:
        a.status_missing += 1
        ds.status_missing += 1
    else:
        a.status[record.status] += 1
        ds.status[record.status] += 1
    facts = facts if facts is not None else prepare_record(record, lookups, networks, owned_domains, line_number)
    network, ua_kind, ua_reason, flags = facts.network, facts.ua_kind, facts.ua_reason, facts.flags
    success = status_is_successish(record.status)
    redirect = record.status is not None and 300 <= record.status < 400 and record.status != 304
    client_error = record.status is not None and 400 <= record.status < 500
    server_error = record.status is not None and 500 <= record.status < 600
    fp = a.clients[record.ip]
    fp.observe(record.target, record.status, record.timestamp, record.domain, record.ua, record.method)
    a.categories[flags.category] += 1
    if flags.surface:
        a.surfaces[flags.surface] += 1
    if ua_kind == "BOT":
        a.signals["BOT_UA"] += 1
        a.bot_classes[ua_reason] += 1
        a.bot_uas[record.ua] += 1
        ds.bot_hits += 1
        fp.bot_hits += 1
    if flags.probe:
        a.signals["SECURITY_PROBE"] += 1
        fp.probe_hits += 1
        ds.probe_hits += 1
        terminal = ("redirected" if redirect else "not-modified" if record.status == 304 else
                    "denied-or-limited" if record.status in (401, 403, 429) else
                    "not-found" if record.status == 404 else "2xx" if record.status is not None and 200 <= record.status < 300
                    else "other")
        a.probe_terminal_status[terminal] += 1
        a.probe_ip[record.ip] += 1
        a.probe_url[record.target] += 1
        a.probe_status[status_key(record.status)] += 1
        a.probe_reason[flags.probe_reason] += 1
        key = ProbeKey(record.domain, record.method, record.target, record.status,
                       record.bytes_sent, record.ip, flags.probe_reason)
        if key in a.probe_details or len(a.probe_details) < PROBE_DETAIL_LIMIT:
            detail = a.probe_details.setdefault(key, ProbeDetail(logfile=record.logfile, line_number=line_number))
            detail.count += 1
            detail.first_seen = min(detail.first_seen or record.timestamp, record.timestamp)
            detail.last_seen = max(detail.last_seen or record.timestamp, record.timestamp)
        else:
            a.probe_detail_overflow += 1
    if flags.admin:
        a.signals["ADMIN_ENDPOINT"] += 1
        a.admin_ip[record.ip] += 1
        ds.admin_hits += 1
    if flags.wp_login:
        a.wplogin_total += 1
        a.wplogin_ip[record.ip] += 1
        a.wplogin_domain[record.domain] += 1
        a.wplogin_status[status_key(record.status)] += 1
        a.wplogin_method[record.method] += 1
        if record.method == "POST" and record.status == 302 and record.source == "origin":
            action = login_action(record.target)
            if action == "login":
                a.wplogin_accepted_total += 1
                if len(a.wplogin_accepted) < 200:
                    a.wplogin_accepted.append((record.timestamp.strftime("%Y-%m-%d %H:%M:%SZ"), record.ip, record.domain))
            else:
                a.wplogin_redirected_actions[action] += 1
    if record.status == 403:
        a.signals["BLOCKED_403"] += 1
        a.blocked_ip[record.ip] += 1
        a.blocked_url[record.target] += 1
    if server_error:
        a.signals["SERVER_ERROR"] += 1
        a.server_error_url[record.target] += 1
        a.server_error_domain[record.domain] += 1
        a.server_error_ip[record.ip] += 1
        a.server_error_status[status_key(record.status)] += 1
    if ua_kind != "BOT" and network.kind not in {"INTERNAL", "CACHE"} and WORDLIST_PATHS.search(flags.path):
        a.wordlist[record.ip] += 1
    # Exclusive precedence: the first matching disposition wins.
    if network.kind == "INTERNAL":
        disposition = "INTERNAL"
    elif network.kind == "CACHE":
        disposition = "CACHE"
    elif ua_kind == "BOT":
        disposition = "BOT"
    elif flags.probe:
        disposition = "PROBE"
    elif flags.admin:
        disposition = "ADMIN"
    elif redirect:
        disposition = "REDIRECT"
    elif client_error:
        disposition = "CLIENT_ERROR"
    elif server_error:
        disposition = "SERVER_ERROR"
    elif flags.auxiliary:
        disposition = "AUXILIARY"
    elif success and flags.kind in {"IMAGE", "DOCUMENT", "SUPPORT_ASSET", "MEDIA"}:
        disposition = "ASSET"
    elif record.status in (200, 304) and record.method == "GET" and flags.kind == "PAGE":
        disposition = "PAGE_CANDIDATE"
    elif record.status in (200, 304) and record.method == "HEAD" and flags.kind == "PAGE":
        # Uptime monitors and link checkers: the page was asked about, not fetched.
        disposition = "HEAD_CHECK"
    else:
        disposition = "OTHER"
    a.disposition[disposition] += 1
    ds.disposition[disposition] += 1
    if disposition == "PAGE_CANDIDATE" and ua_kind != "BROWSER":
        a.nonbrowser_page_candidates += 1
        a.unknown_uas[record.ua] += 1
    if flags.kind == "DOCUMENT" and record.status in (200, 206, 304) and record.method == "GET":
        a.document_requests[(record.domain, flags.path, record.status, ua_kind)] += 1
        a.document_bytes[(record.domain, flags.path)] += record.bytes_sent or 0
    event = facts.event
    if event and collect_context:
        a.context_events.append(event)
        a.evidence_ready = False
    if event and event.subtype != "PROBE":
        # Raw per-IP diagnostics only, never used to certify pages.
        activity = a.ip_activity[record.ip]
        activity.touch(record.timestamp, record.domain)
        attr = {"LIBRARY_IMAGE": "library_images", "LIBRARY_DOCUMENT": "library_docs",
                "UNKNOWN_IMAGE": "unknown_images", "UNKNOWN_DOCUMENT": "unknown_docs",
                "NONMANIFEST_IMAGE": "nonmanifest_images", "SUPPORT_ASSET": "support_assets",
                "MEDIA": "media_assets", "AUXILIARY": "auxiliary"}.get(event.subtype)
        if attr:
            setattr(activity, attr, getattr(activity, attr) + 1)
    if _page_eligible(record, flags, network, ua_kind):
        a.browser_page_requests += 1
        ds.browser_pages += 1
        fp.page_hits += 1
        a.ip_activity[record.ip].pages += 1
        # Include site to keep identical paths on unrelated domains distinct.
        page_key = record.domain + " " + record.target
        a.pages[page_key] += 1
        a.ip_page_urls[record.ip][page_key] += 1
        a.uas[record.ua] += 1
        if facts.referrer_kind:
            (a.admin_refs if facts.referrer_kind == "admin" else a.refs)[record.referer] += 1


def _content_key(target: str) -> str:
    # Keep query parameters and case. They can identify different content.
    if ABSOLUTE_URL.match(target):
        try:
            u = _split_url(target)
            return u.path + ("?" + u.query if u.query else "")
        except ValueError:
            return target
    return target.split("#", 1)[0]


def build_page_evidence(events: Iterable[EvidenceEvent], lookups: ManifestLookups,
                        cutoff: datetime) -> list[PageEvidence]:
    """Assign each asset to at most one preceding page in its bounded context.

    Referrer path matches are preferred. With no referrer (or an origin-only
    referrer), use the nearest preceding page. Nonmatching explicit referrers are
    not ignored. Equal timestamps use a deterministic target/source tie-break.
    Probe association is a local caution label, never an enforcement action.
    """
    groups: defaultdict[tuple[str, str, str], list[EvidenceEvent]] = defaultdict(list)
    for event in events:
        if event.stamp < cutoff:
            groups[event.context].append(event)
    result = []
    guard = max(EVIDENCE_SECONDS, PROBE_CONTEXT_SECONDS)
    for context, group in groups.items():
        group.sort(key=lambda e: (e.stamp, e.subtype != "PAGE", e.target, e.source_id))
        pages = [PageEvidence(e) for e in group if e.subtype == "PAGE"]
        if not pages:
            continue
        stamps = [p.event.stamp.timestamp() for p in pages]
        probe_stamps = sorted(e.stamp.timestamp() for e in group if e.subtype == "PROBE")
        for event in group:
            if event.subtype in {"PAGE", "PROBE", "AUXILIARY"}:
                continue
            second = event.stamp.timestamp()
            lo = bisect.bisect_left(stamps, second-EVIDENCE_SECONDS)
            hi = bisect.bisect_right(stamps, second)
            if lo == hi:
                continue
            candidates = list(range(lo, hi))
            ref_match = False
            if event.referer not in ("", "-"):
                ref_host = host_from_value(event.referer)
                if ref_host:
                    # Same identity rule as the events themselves: a manifest site id,
                    # or "unresolved:<host>" when no manifest covers this site. Without
                    # a manifest, a same-site referrer must still match its own pages.
                    if lookups.context_id(ref_host, event.referer) != context[0]:
                        continue
                elif not event.referer.startswith("/"):
                    continue
                ref_key = _content_key(event.referer)
                exact = [i for i in candidates if _content_key(pages[i].event.target) == ref_key]
                if exact:
                    candidates = exact
                    ref_match = True
                elif ref_key not in ("", "/"):
                    continue
            chosen = pages[candidates[-1]]
            chosen.assets[event.subtype] += 1
            chosen.matched_by_referrer += int(ref_match)
        for page in pages:
            second = page.event.stamp.timestamp()
            lo = bisect.bisect_left(probe_stamps, second-PROBE_CONTEXT_SECONDS)
            hi = bisect.bisect_right(probe_stamps, second+PROBE_CONTEXT_SECONDS)
            page.nearby_probes = hi-lo
            page.context_complete = page.event.stamp + timedelta(seconds=guard) <= cutoff
            if not page.context_complete:
                page.bucket = "PROVISIONAL"
            elif page.nearby_probes:
                page.bucket = "PROBE_ASSOCIATED"
            elif page.assets["LIBRARY_IMAGE"]:
                page.bucket = "HOSTED_PAGE_IMAGE" if page.event.network == "DATACENTER" else "PAGE_IMAGE"
            elif page.assets["UNKNOWN_IMAGE"] or page.assets["NONMANIFEST_IMAGE"]:
                page.bucket = "UNVERIFIED_IMAGE"
            elif page.assets["LIBRARY_DOCUMENT"]:
                page.bucket = "PAGE_DOCUMENT"
            elif page.assets["SUPPORT_ASSET"] or page.assets["MEDIA"]:
                page.bucket = "PAGE_SUPPORT"
            else:
                page.bucket = "TEXT_ONLY"
        result.extend(pages)
    return sorted(result, key=lambda p: (p.event.stamp, p.event.context, p.event.target, p.event.source_id))


def finalize_evidence(a: Analysis, lookups: ManifestLookups, cutoff: Optional[datetime] = None) -> None:
    cutoff = cutoff or a.context_cutoff or AS_OF or utc_now()
    a.page_evidence = [p for p in build_page_evidence(a.context_events, lookups, cutoff) if a.window.contains(p.event.stamp)]
    a.context_cutoff = cutoff
    a.evidence_ready = True


@dataclass
class ScanResult:
    analyses: dict[str, Analysis]
    files: list[str]
    undated_lines: int
    undated_samples: list[tuple[str, str, str]]


def _line_blocks(handle: TextIO, size: int = 0, counter: Optional[list] = None):
    """Lines in blocks, numbered from 1. A read error still yields the lines read before it."""
    size = size or PARALLEL_CHUNK_LINES
    block: list[str] = []
    first = 1
    chars = 0
    try:
        for number, raw in enumerate(handle, 1):
            if not block:
                first = number
            block.append(raw)
            chars += len(raw)
            if len(block) >= size or chars >= PARALLEL_CHUNK_BYTES:
                if counter is not None:
                    counter[0] += len(block)
                yield first, block
                block, chars = [], 0
    except BaseException:
        if block:
            if counter is not None:
                counter[0] += len(block)
            yield first, block
        raise
    if block:
        if counter is not None:
            counter[0] += len(block)
        yield first, block


class _ThreadTools:
    """One worker thread's own caches: uncontended on free-threaded Python.
    Each wraps the plain function (one cache layer only; the self-test checks this).
    The network index is shared read-only; only its result cache is per thread.
    Site identities use a per-thread memo too (_identity)."""
    def __init__(self, networks: NetworkClassifier) -> None:
        self.timestamp = lru_cache(maxsize=1 << 16)(parse_apache_timestamp.__wrapped__)
        self.site = lru_cache(maxsize=1 << 14)(_normal_site.__wrapped__)
        self.peer = lru_cache(maxsize=4096)(_peer_address.__wrapped__)
        self.ua = lru_cache(maxsize=1 << 15)(classify_ua.__wrapped__)
        self.target = lru_cache(maxsize=1 << 15)(classify_target.__wrapped__)
        self.networks = copy.copy(networks)
        self.networks._cache = {}


def _needs_facts(record: LogRecord) -> bool:
    if record.source != "edge":
        return True
    return not record.edge_server.endswith("/<CONNERR>") and edge_answered_by_front(record) is True


def _scan_lines(lines: list[str], first_number: int, domain: str, logfile: str, source: str,
                windows: list[TimeWindow], context_start: datetime, context_end: datetime,
                facts_ctx: Optional[tuple] = None) -> list[tuple]:
    """Parse a block; keep only lines that can count. Runs in a worker or in-process.
    With facts_ctx (lookups, owned, tools) each request is also classified here."""
    kept: list[tuple] = []
    tools = facts_ctx[2] if facts_ctx else None
    timestamps = tools.timestamp if tools else None
    sites = tools.site if tools else None
    peers = tools.peer if tools else None
    last_stamp: Optional[datetime] = None
    waiting: list[int] = []  # undated lines ahead of the block's first dated line
    for offset, raw in enumerate(lines):
        if not raw.strip():
            continue
        envelope, err = extract_envelope(raw, timestamp_parser=timestamps)
        if envelope is None:
            # An undated line has no period of its own. Logs are written in time order, so
            # the dated line next to it (the one before, else the one after) places it.
            if last_stamp is None:
                waiting.append(len(kept))
            kept.append((first_number + offset, None, None, err, raw, None, last_stamp))
            continue
        stamp = envelope.timestamp
        if waiting:
            for index in waiting:
                kept[index] = kept[index][:6] + (stamp,)
            waiting.clear()
        last_stamp = stamp
        if not (context_start <= stamp < context_end) and not any(w.contains(stamp) for w in windows):
            continue
        record, err = parse_record(envelope, domain, logfile, source, site_normaliser=sites, peer_parser=peers)
        facts = None
        if record is not None and tools is not None and _needs_facts(record):
            facts = prepare_record(record, facts_ctx[0], tools.networks, facts_ctx[1], first_number + offset,
                                   ua_classifier=tools.ua, target_classifier=tools.target)
        kept.append((first_number + offset, stamp, record, err, raw if record is None else "", facts, None))
    return kept


def _scan_block(args: tuple) -> list[tuple]:
    return _scan_lines(*args)


def _parallel_scan(pool, task, handle: TextIO, tail: tuple, depth: int, counter: list):
    """Blocks parsed by the pool, yielded in file order, with at most `depth` blocks in flight."""
    pending: deque = deque()
    try:
        for first, block in _line_blocks(handle, counter=counter):
            pending.append(pool.submit(task, (block, first) + tail))
            if len(pending) >= depth:
                yield pending.popleft().result()
    except BaseException:
        while pending:
            yield pending.popleft().result()
        raise
    while pending:
        yield pending.popleft().result()


def _start_pool(kind: str, workers: int, lookups: ManifestLookups, networks: NetworkClassifier,
                owned: set[str]):
    """(pool, task): threads also classify each request; processes only parse
    (their results would have to be copied back, which costs more than it saves)."""
    if kind == "threads":
        state = threading.local()

        def initialise() -> None:
            state.tools = _ThreadTools(networks)

        def task(args: tuple) -> list[tuple]:
            tools = state.tools
            if len(tools.networks._cache) > 65536:
                tools.networks._cache.clear()
            return _scan_lines(*args, facts_ctx=(lookups, owned, tools))

        pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="wte-parse",
                                                     initializer=initialise)
        return pool, task
    pool = concurrent.futures.ProcessPoolExecutor(max_workers=workers,
                                                  mp_context=multiprocessing.get_context("fork"))
    return pool, _scan_block


def analyze_windows(windows: Iterable[TimeWindow], lookups: ManifestLookups,
                    networks: NetworkClassifier, *, quiet: bool = False,
                    sample_limit: int = 0, cutoff: Optional[datetime] = None) -> ScanResult:
    window_list = list(windows)
    if not window_list or len({w.key for w in window_list}) != len(window_list):
        raise ValueError("at least one window, with unique keys, is required")
    cutoff = cutoff or AS_OF or utc_now()
    if cutoff.tzinfo is None:
        cutoff = cutoff.replace(tzinfo=timezone.utc)
    if any(w.end > cutoff for w in window_list):
        raise ValueError("report window extends beyond the as-of/snapshot cutoff")
    analyses = {w.key: Analysis(w) for w in window_list}
    origin_files = log_files()
    edge_files = edge_log_files()
    files = origin_files + edge_files
    sources = {f: "origin" for f in origin_files}
    sources.update({f: "edge" for f in edge_files})
    owned = portfolio_domains(lookups, origin_files)
    guard = max(EVIDENCE_SECONDS, PROBE_CONTEXT_SECONDS)
    # Additional left-side page context lets an asset match the correct predecessor.
    context_start = min(w.start for w in window_list) - timedelta(seconds=guard+EVIDENCE_SECONDS)
    context_end = min(cutoff, max(w.end for w in window_list) + timedelta(seconds=guard))
    events: list[EvidenceEvent] = []
    undated = 0
    unplaced = 0
    undated_samples = []
    errors: dict[str, str] = {}
    inventory: list[dict] = []
    opened = 0
    complete = 0
    vhosts: set[str] = set()
    skipped = 0
    skip_before = context_start.timestamp() - SKIP_MARGIN_SECONDS
    host_field_since()  # resolve (and warn about) the setting once, before any worker starts
    sample_cap = min(max(sample_limit, 0), MAX_STORED_UNPARSED)
    pool = None
    task = None
    pool_failed = False
    lines_read = [0]
    started = perf_counter()

    def handle(logfile: str, source: str, line_number: int, stamp: Optional[datetime],
               record: Optional[LogRecord], err: str, raw: str, facts: Optional[RecordFacts],
               near: Optional[datetime] = None) -> None:
        nonlocal undated, unplaced
        if stamp is None:
            undated += 1
            if near is None:
                unplaced += 1
            else:
                for a in analyses.values():
                    if a.window.contains(near):
                        a.undated_lines_near += 1
            if len(undated_samples) < sample_cap:
                undated_samples.append((logfile, err, safe_text(raw, 500)))
            return
        matching = [a for a in analyses.values() if a.window.contains(stamp)]
        in_context = context_start <= stamp < context_end
        if not matching and not in_context:
            return
        if record is not None and source == "edge" and record.edge_server.endswith("/<CONNERR>"):
            # HAProxy error-log-format: a connection that never became an HTTP request.
            for a in matching:
                a.edge_conn_errors[record.ip] += 1
                a.edge_conn_kinds[record.ua or "-"] += 1
            return
        if record is not None and source == "edge":
            answered = edge_answered_by_front(record)
            if not answered:
                # Forwarded requests are counted once, in the origin's own log.
                for a in matching:
                    if answered is None:
                        a.edge_unknown += 1
                    else:
                        a.edge_forwarded += 1
                return
        if record is None:
            for a in matching:
                a.in_window_unparsed += 1
                a.unparsed_reasons[err] += 1
                if len(a.unparsed_samples) < sample_cap:
                    a.unparsed_samples.append((logfile, err, safe_text(raw, 500)))
            return
        if facts is None:
            facts = prepare_record(record, lookups, networks, owned, line_number)
        if in_context and facts.event is not None:
            events.append(facts.event)
        for a in matching:
            process_record(a, record, lookups, networks, owned,
                           line_number=line_number, collect_context=False, facts=facts)

    if not quiet:
        print(f"Scanning {len(origin_files)} origin and {len(edge_files)} front-server log files; "
              f"bounded evidence context +/- {guard}s; "
              + (f"{WORKERS} worker {'threads' if parallel_kind() == 'threads' else 'processes'}"
                 if WORKERS > 1 else "single process") + "...", file=sys.stderr)
    try:
        for logfile in files:
            source = sources[logfile]
            domain = domain_of(logfile) if source == "origin" else "no-host"
            item = {"path": logfile, "source": source}
            try:
                st = os.stat(logfile)
                item.update(size=st.st_size, mtime_ns=st.st_mtime_ns, device=st.st_dev, inode=st.st_ino)
                if st.st_mtime < skip_before:
                    # Last written before the period (and its context): no line in it can count.
                    skipped += 1
                    item["read_status"] = "skipped-older-than-period"
                    inventory.append(item)
                    continue
                compressed = logfile.lower().endswith((".gz", ".bz2", ".xz", ".lzma"))
                tail = (domain, logfile, source, window_list, context_start, context_end)
                parallel = (WORKERS > 1 and not pool_failed
                            and st.st_size * (8 if compressed else 1) >= PARALLEL_MIN_BYTES)
                if parallel and pool is None:
                    try:
                        pool, task = _start_pool(parallel_kind(), WORKERS, lookups, networks, owned)
                        pool.submit(task, ([], 1) + tail).result()  # workers must be able to run the parser
                    except Exception:
                        if pool is not None:
                            pool.shutdown(wait=False, cancel_futures=True)
                        pool, task, pool_failed, parallel = None, None, True, False
                        if not quiet:
                            print("Worker processes unavailable; parsing in one process.", file=sys.stderr)
                with open_log(logfile) as handle_in:
                    opened += 1
                    vhosts.add(domain)
                    blocks = (_parallel_scan(pool, task, handle_in, tail, WORKERS * 2, lines_read)
                              if parallel and pool is not None
                              else (_scan_lines(block, first, *tail)
                                    for first, block in _line_blocks(handle_in, counter=lines_read)))
                    for kept in blocks:
                        for line_number, stamp, record, err, raw, facts, near in kept:
                            handle(logfile, source, line_number, stamp, record, err, raw, facts, near)
                complete += 1
                item["read_status"] = "complete"
                end_stat = os.stat(logfile)
                if (end_stat.st_size, end_stat.st_mtime_ns, end_stat.st_ino) != (st.st_size, st.st_mtime_ns, st.st_ino):
                    item["changed_during_scan"] = True
            except (OSError, EOFError, lzma.LZMAError) as exc:
                errors[logfile] = f"{type(exc).__name__}: {exc}"
                item["read_status"] = "failed-or-partial"
                item["error"] = errors[logfile]
            inventory.append(item)
    finally:
        if pool is not None:
            pool.shutdown(wait=True, cancel_futures=True)
    scanned = perf_counter()
    classified = build_page_evidence(events, lookups, cutoff)
    if not quiet:
        print(f"Read {lines_read[0]:,} lines from {len(files) - skipped} files ({skipped} older skipped); "
              f"scan and accounting {scanned - started:.1f}s; page evidence {perf_counter() - scanned:.1f}s.",
              file=sys.stderr)
    settings = {"evidence_seconds": EVIDENCE_SECONDS, "probe_context_seconds": PROBE_CONTEXT_SECONDS,
                "site_aliases": lookups.context_aliases,
                "page_evidence_model": "bounded-per-page-1", "release": RELEASE}
    for a in analyses.values():
        a.files_discovered, a.files_opened, a.files_scanned = len(files), opened, complete
        a.files_skipped = skipped
        a.origin_files, a.edge_files = len(origin_files), len(edge_files)
        a.vhosts_scanned = len(vhosts)
        a.file_errors = dict(errors)
        a.input_inventory = inventory
        a.undated_lines_seen = undated
        a.undated_lines_unplaced = unplaced
        a.context_cutoff = cutoff
        a.page_evidence = [p for p in classified if a.window.contains(p.event.stamp)]
        a.evidence_ready = True
        a.manifest_snapshot = lookups.snapshot
        a.network_snapshot = getattr(networks, "snapshot", "test-classifier")
        a.settings_snapshot = json_digest(settings)
        a.warnings = list(CONFIG_WARNINGS) + lookups.warnings + list(getattr(networks, "warnings", []))
        if not files:
            a.warnings.append("No matching log files were discovered; this is not evidence of zero traffic.")
        elif not origin_files:
            a.warnings.append(f"No origin access logs found in {LOG_DIR}; reader traffic is missing.")
        if not edge_files:
            a.warnings.append(f"No front-server logs in {EDGE_LOG_DIR}: requests refused by the front servers are not included.")
        if a.edge_unknown:
            a.warnings.append(f"{a.edge_unknown:,} front-server lines lack the backend/server field and were skipped; "
                              "check the HAProxy log-format.")
        if a.host_field_legacy:
            a.warnings.append(f"{a.host_field_legacy:,} origin requests predate the Host field ({HOST_FIELD_SINCE_TEXT}) "
                              f"and are reported under the pseudo-site '{LEGACY_SITE}'.")
        if errors:
            a.warnings.append("INPUT INCOMPLETE: failed/partial files can change evidence classification and totals.")
        if any(i.get("changed_during_scan") for i in inventory):
            a.warnings.append("Some logs changed during scanning. Use immutable log copies for exact replay.")
        if a.in_window_unparsed or a.undated_lines_near or unplaced:
            a.warnings.append("Unparsed/undated input exists in or next to this period; "
                              "missing request context can affect the evidence labels.")
        if len(a.page_evidence) != a.browser_page_requests:
            a.warnings.append("EVIDENCE ACCOUNTING MISMATCH: inspect input and evidence limits.")
    return ScanResult(analyses, files, undated, undated_samples)


def analyze_window(window: TimeWindow, lookups: ManifestLookups, networks: NetworkClassifier,
                   *, quiet: bool = False, sample_limit: int = 0,
                   cutoff: Optional[datetime] = None) -> Analysis:
    return analyze_windows([window], lookups, networks, quiet=quiet,
                           sample_limit=sample_limit, cutoff=cutoff).analyses[window.key]
# ==================== Ban telemetry and optional GeoIP ====================

@dataclass
class BanData:
    current: Optional[set[str]] = None
    current_source: str = "unavailable"
    events_in_window: Counter[str] = field(default_factory=Counter)
    undated_entries: int = 0
    all_log_ips: set[str] = field(default_factory=set)
    log_available: bool = False
    log_source: str = "unavailable"
    unrecognised_actions: int = 0
    warnings: list[str] = field(default_factory=list)
    # Forwarded from the front servers (sshd, fail2ban, HAProxy notices) into EDGE_LOG_DIR/*-system.log*
    system_files: list[str] = field(default_factory=list)
    ssh_failed: Counter[str] = field(default_factory=Counter)
    ssh_invalid: Counter[str] = field(default_factory=Counter)
    ssh_preauth: Counter[str] = field(default_factory=Counter)
    ssh_scans: Counter[str] = field(default_factory=Counter)
    ssh_users: Counter[str] = field(default_factory=Counter)
    ssh_front: Counter[str] = field(default_factory=Counter)
    ssh_accepted: list[tuple[str, str, str, str, str]] = field(default_factory=list)
    f2b_jails: Counter[str] = field(default_factory=Counter)
    proxy_notices: list[tuple[str, str, str]] = field(default_factory=list)


SSH_FAILED_RE = re.compile(r"\bFailed (?P<method>\S+) for (?:invalid user )?(?P<user>\S*) from (?P<ip>[0-9A-Fa-f:.]+) port \d+")
SSH_INVALID_RE = re.compile(r"\bInvalid user (?P<user>\S*) from (?P<ip>[0-9A-Fa-f:.]+)(?: port \d+)?")
SSH_ACCEPTED_RE = re.compile(r"\bAccepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+) port \d+")
SSH_PREAUTH_RE = re.compile(r"\b(?:Connection closed|Disconnected|Received disconnect) (?:by|from) "
                            r"(?:(?:invalid|authenticating) user (?P<user>\S*) )?(?P<ip>[0-9A-Fa-f:.]+) port \d+.*\[preauth\]")
SSH_SCAN_RE = re.compile(r"\b(?:Unable to negotiate with|banner exchange: Connection from|"
                         r"Did not receive identification string from|kex_exchange_identification: .*? from|"
                         r"Bad protocol version identification .*? from) (?P<ip>[0-9A-Fa-f:.]+)")
F2B_RE = re.compile(r"\[(?P<jail>[^\]\s]+)\]\s+(?P<action>Restore Ban|Increase Ban|Ban|Unban|Found)\s+(?P<ip>[0-9A-Fa-f:.]+)")
PROXY_NOTICE_RE = re.compile(r"\bhaproxy\[\d+\]:?\s*(?P<text>.*(?:Server|backend|Proxy).*)$")


def _expand_paths(spec: str) -> list[str]:
    out: list[str] = []
    for item in (p for p in spec.split(os.pathsep) if p):
        out.extend(sorted(glob.glob(item)) if any(c in item for c in "*?[") else [item])
    return list(dict.fromkeys(out))


def system_log_files() -> list[str]:
    if not EDGE_LOG_DIR:
        return []
    return sorted(f for f in glob.glob(os.path.join(EDGE_LOG_DIR, "*-system.log*")) if os.path.isfile(f))


def _valid_ip(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        return None


def read_front_system(data: "BanData", window: TimeWindow) -> None:
    """sshd / fail2ban / HAProxy notices forwarded from the front servers."""
    data.system_files = system_log_files()
    for path in data.system_files:
        front = domain_of(path.replace("-system.log", "-access.log"))
        try:
            with open_log(path) as handle:
                for line in handle:
                    stamp = parse_ban_timestamp(line, window.end)
                    if stamp is None or not window.contains(stamp):
                        continue
                    when = stamp.strftime("%Y-%m-%d %H:%M:%SZ")
                    m = F2B_RE.search(line)
                    if m and "fail2ban" in line:
                        ip = _valid_ip(m.group("ip"))
                        if ip and m.group("action") in ("Ban", "Restore Ban", "Increase Ban"):
                            data.events_in_window[ip] += 1
                            data.all_log_ips.add(ip)
                            data.f2b_jails[m.group("jail")] += 1
                        continue
                    if "sshd" in line:
                        m = SSH_ACCEPTED_RE.search(line)
                        if m:
                            data.ssh_accepted.append((when, front, m.group("user"), m.group("ip"), m.group("method")))
                            continue
                        m = SSH_FAILED_RE.search(line)
                        if m:
                            data.ssh_failed[m.group("ip")] += 1
                            data.ssh_users[m.group("user") or "(empty)"] += 1
                            data.ssh_front[front] += 1
                            continue
                        m = SSH_INVALID_RE.search(line)
                        if m:
                            data.ssh_invalid[m.group("ip")] += 1
                            data.ssh_users[m.group("user") or "(empty)"] += 1
                            continue
                        m = SSH_PREAUTH_RE.search(line)
                        if m:
                            data.ssh_preauth[m.group("ip")] += 1
                            continue
                        m = SSH_SCAN_RE.search(line)
                        if m:
                            data.ssh_scans[m.group("ip")] += 1
                        continue
                    m = PROXY_NOTICE_RE.search(line)
                    if m and len(data.proxy_notices) < 200:
                        data.proxy_notices.append((when, front, safe_text(m.group("text"), 200)))
        except (OSError, EOFError, lzma.LZMAError) as exc:
            data.warnings.append(f"{path}: {exc}")


def _ban_zone():
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    name = os.environ.get("WTE_BAN_TIMEZONE", "UTC")
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError(f"Unknown WTE_BAN_TIMEZONE: {name}") from None


def parse_ban_timestamp(line: str, reference: datetime) -> Optional[datetime]:
    apache = re.search(r"\[([^\]]+)\]", line)
    if apache:
        stamp = parse_apache_timestamp(apache.group(1))
        if stamp:
            return stamp
    iso = re.search(r"\b(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)"
                    r"(?:\s*(Z|UTC|[+-]\d{2}:?\d{2}))?", line)
    if iso:
        try:
            suffix = iso.group(3) or ""
            suffix = "+00:00" if suffix in {"UTC", "Z"} else suffix
            stamp = datetime.fromisoformat(iso.group(1)+"T"+iso.group(2).replace(",", ".")+suffix)
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=_ban_zone())
            return stamp.astimezone(timezone.utc)
        except ValueError:
            return None
    syslog = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})", line)
    if syslog:
        candidates = []
        for year in (reference.year-1, reference.year, reference.year+1):
            try:
                candidate = datetime.strptime(f"{year} {syslog.group(1)} {syslog.group(2)} {syslog.group(3)}",
                                              "%Y %b %d %H:%M:%S").replace(tzinfo=_ban_zone())
                candidates.append(candidate.astimezone(timezone.utc))
            except ValueError:
                continue
        return min(candidates, key=lambda d: abs((d-reference).total_seconds())) if candidates else None
    return None


def load_ban_data(window: TimeWindow) -> BanData:
    data = BanData()
    data.current, data.current_source = query_current_fail2ban(FAIL2BAN_JAIL)
    try:
        _ban_zone()
    except ValueError as exc:
        data.warnings.append(str(exc))
        data.log_source = str(exc)
        return data
    read_front_system(data, window)
    sources: list[str] = []
    if data.f2b_jails:
        sources.append("fail2ban on the front servers")
    problems: list[str] = []
    for path in _expand_paths(BAN_LOG):
        try:
            _read_ban_log(data, path, window)
            sources.append(path)
        except OSError as exc:
            problems.append(f"{path}: {exc.strerror or exc}")
    data.log_available = bool(sources)
    data.log_source = "; ".join(sources) if sources else ("; ".join(problems) or "no ban log configured")
    if data.undated_entries or data.unrecognised_actions:
        data.warnings.append("Ban log includes unparsed timestamps or actions; known event totals may be incomplete.")
    data.warnings.append("Yearless dates use the nearest year to the window end; timestamps without offsets use WTE_BAN_TIMEZONE.")
    return data


def _read_ban_log(data: BanData, path: str, window: TimeWindow) -> None:
    with open_log(path) as handle:
        for line in handle:
            ips = extract_ip_tokens(line)
            if not ips:
                continue
            data.all_log_ips.update(ips)
            if re.search(r"\b(?:unban|unbanned|release|released)\b", line, re.I):
                continue
            if not re.search(r"\b(?:ban|banned|banning)\b", line, re.I):
                data.unrecognised_actions += 1
                continue
            stamp = parse_ban_timestamp(line, window.end)
            if stamp is None:
                data.undated_entries += 1
            elif window.contains(stamp):
                data.events_in_window.update(ips)


GEO_CACHE: dict[str, str] = {}
_GEOIP_READER = None
_GEOIP_READER_TRIED = False
_GEOIP_COMMAND_CALLS = 0
_GEOIP_SKIPPED = 0  # addresses not looked up because the command budget was already spent
GEOIP_SKIPPED_LABEL = "not looked up"


def geoip_coverage_notes() -> list[str]:
    """Say so when country lookups stopped at the command budget. Read after the lookups."""
    if not _GEOIP_SKIPPED:
        return []
    return [f"Country lookup: {os.path.basename(GEOIP_CMD) or 'the GeoIP command'} is limited to "
            f"{GEOIP_COMMAND_BUDGET} calls per run; {_GEOIP_SKIPPED:,} further addresses were not looked up "
            f"and are shown as '{GEOIP_SKIPPED_LABEL}'. Set WTE_GEOIP_DB (a country .mmdb file, read with "
            "the geoip2 module) to look up every address."]


def geoip(ip: str) -> str:
    global _GEOIP_READER, _GEOIP_READER_TRIED, _GEOIP_COMMAND_CALLS, _GEOIP_SKIPPED
    if ip in GEO_CACHE:
        return GEO_CACHE[ip]
    if not _GEOIP_READER_TRIED:
        _GEOIP_READER_TRIED = True
        if GEOIP_DB:
            try:
                import geoip2.database
                _GEOIP_READER = geoip2.database.Reader(GEOIP_DB)
            except Exception:
                _GEOIP_READER = None
    country = "N/A"
    if _GEOIP_READER is not None:
        try:
            country = _GEOIP_READER.country(ip).country.iso_code or "Unknown"
        except Exception:
            country = "Unknown"
    elif os.access(GEOIP_CMD, os.X_OK):
        if _GEOIP_COMMAND_CALLS >= GEOIP_COMMAND_BUDGET:
            # One process per address is slow; past the budget the gap is counted and reported.
            _GEOIP_SKIPPED += 1
            country = GEOIP_SKIPPED_LABEL
        else:
            _GEOIP_COMMAND_CALLS += 1
            try:
                run = subprocess.run([GEOIP_CMD, ip], capture_output=True, text=True, timeout=2, check=False)
                match = re.search(r":\s*([A-Z]{2})(?:,|\s|$)", run.stdout)
                country = match.group(1) if run.returncode == 0 and match else "Unknown"
            except (OSError, subprocess.SubprocessError):
                country = "Unknown"
    GEO_CACHE[ip] = country
    return country


# ==================== Client correlations, not actor attribution ====================

@dataclass
class Fleet:
    members: list[str]
    requests_each: int
    probe_hits: int
    page_hits: int
    total_requests: int
    countries: Counter[str]
    providers: Counter[str]
    ua: str
    exact: bool
    vhosts: int = 0
    sampled: bool = False
    distinct_paths: int = 0
    member_probes: dict[str, int] = field(default_factory=dict)

    @property
    def size(self) -> int:
        return len(self.members)


def _build_fleet(a: Analysis, networks: NetworkClassifier, members: list[str],
                 requests_each: int, *, exact: bool) -> Fleet:
    providers: Counter[str] = Counter()
    countries: Counter[str] = Counter()
    uas: Counter[str] = Counter()
    vhosts: set[str] = set()
    selected = sorted(members)
    for i, ip in enumerate(selected):
        info = networks.classify(ip)
        providers[info.provider or info.kind] += 1
        vhosts.update(a.clients[ip].domains)
        if i < FLEET_SAMPLE_LIMIT:
            countries[geoip(ip)] += 1
            uas.update(a.clients[ip].uas)
    return Fleet(selected, requests_each, sum(a.clients[ip].probe_hits for ip in members),
                 sum(a.clients[ip].page_hits for ip in members), requests_each*len(members),
                 countries, providers, uas.most_common(1)[0][0] if uas else "-", exact,
                 len(vhosts), len(members) > FLEET_SAMPLE_LIMIT,
                 len(a.clients[members[0]].paths) if exact else 0,
                 {ip: a.clients[ip].probe_hits for ip in members})


def detect_fleets(a: Analysis, networks: NetworkClassifier, min_nodes: Optional[int] = None,
                  min_requests: int = 20) -> list[Fleet]:
    if min_nodes is None:
        min_nodes = FLEET_MIN_NODES
    signatures: defaultdict[tuple, list[str]] = defaultdict(list)
    for ip, fp in a.clients.items():
        if fp.requests >= min_requests and fp.paths_complete:
            signatures[fp.signature].append(ip)
    groups = []
    assigned: set[str] = set()
    for members in signatures.values():
        # Hash equality only shortlists. Exact groups require full Counter equality.
        partitions: list[list[str]] = []
        for ip in sorted(members):
            for partition in partitions:
                if a.clients[ip].paths == a.clients[partition[0]].paths:
                    partition.append(ip)
                    break
            else:
                partitions.append([ip])
        for partition in partitions:
            if len(partition) >= min_nodes:
                assigned.update(partition)
                groups.append(_build_fleet(a, networks, partition, a.clients[partition[0]].requests, exact=True))
    volumes: defaultdict[int, list[str]] = defaultdict(list)
    for ip, fp in a.clients.items():
        if ip not in assigned and fp.requests >= min_requests:
            volumes[fp.requests].append(ip)
    for requests, members in volumes.items():
        if len(members) >= max(4, min_nodes+1):
            groups.append(_build_fleet(a, networks, members, requests, exact=False))
    return sorted(groups, key=lambda f: (not f.exact, -f.total_requests, f.members))


def render_fleet_section(fleets: list[Fleet], limit: int = 6) -> list[str]:
    lines = ["CLIENT CORRELATIONS", hr()]
    if not fleets:
        lines.append("No groups meet the configured request/node thresholds.")
    for i, fleet in enumerate(fleets[:limit], 1):
        label = "verified method/target multiset equality" if fleet.exact else "equal request volume only: weak evidence"
        lines.append(f"Group {i}: {fleet.size} IPs x {fleet.requests_each:,} requests = {fleet.total_requests:,} ({label})")
        lines.append(f"  Probe-labelled requests: {fleet.probe_hits:,}; browser pages: {fleet.page_hits:,}; vhosts: {fleet.vhosts}")
        if fleet.exact:
            lines.append(f"  Distinct method/target pairs per IP: {fleet.distinct_paths:,}")
        lines.append("  Networks: " + ", ".join(f"{p}={n}" for p, n in fleet.providers.most_common(5)))
        lines.append("  Country lookup: " + ", ".join(f"{p}={n}" for p, n in fleet.countries.most_common(6))
                     + (" (sampled)" if fleet.sampled else ""))
        lines.append("  UA sample: " + safe_text(fleet.ua, 140))
        lines.append("  IPs (probe hits): " + ", ".join(f"{ip} ({fleet.member_probes[ip]})" for ip in fleet.members[:8])
                     + (f"; +{fleet.size-8} more" if fleet.size > 8 else ""))
    if len(fleets) > limit:
        lines.append(f"Showing {limit} of {len(fleets)} groups; use the JSON export for all members.")
    lines.append("Matching traffic is correlation, not proof of common control or maliciousness.")
    lines.append("Evaluate each source's behavior independently; no automatic blocking recommendation is made.")
    return lines
# ==================== Atomic snapshot acquisition ====================

CLOUD_PREFIX_SOURCES = (
    ("AWS", "https://ip-ranges.amazonaws.com/ip-ranges.json"),
    ("Google Cloud", "https://www.gstatic.com/ipranges/cloud.json"),
    ("Google", "https://www.gstatic.com/ipranges/goog.json"),
    ("Microsoft Azure", "https://www.microsoft.com/en-us/download/details.aspx?id=56519"),
    ("Cloudflare", "https://api.cloudflare.com/client/v4/ips"),
)


def _http_bytes(url: str, timeout: int = 30, maximum: int = 32*1024*1024) -> bytes:
    if not url.startswith("https://"):
        raise ValueError("snapshot downloads require HTTPS")
    request = urllib.request.Request(url, headers={"User-Agent": f"{PROGRAM}/{RELEASE}"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if not response.geturl().startswith("https://"):
            raise ValueError("snapshot download redirected outside HTTPS")
        content = response.read(maximum+1)
    if len(content) > maximum:
        raise ValueError(f"snapshot download exceeds {maximum} bytes")
    return content


def _http_json(url: str, timeout: int = 30) -> dict:
    payload = json.loads(_http_bytes(url, timeout).decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("provider response is not a JSON object")
    return payload


# Microsoft publishes no fixed "latest" URL for the Azure list. The weekly files
# (ServiceTags_Public_YYYYMMDD.json) have stayed in one download.microsoft.com folder
# since 2018, so update-netblocks asks that folder for recent dates first and reads the
# download page only if that finds nothing. WTE_AZURE_SERVICE_TAGS (an https URL or a
# local file you downloaded) skips both.
AZURE_SERVICE_TAGS_PAGE = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
AZURE_SERVICE_TAGS_FOLDER = "https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63/"
AZURE_PROBE_DAYS = 35  # files appear weekly; five weeks tolerates a few skipped releases


def _azure_service_tags(raw: bytes) -> dict:
    """Parse and sanity-check a Service Tags file; raise ValueError if it is not one."""
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("values"), list) or not payload["values"]:
        raise ValueError("not an Azure Service Tags file (no 'values' list)")
    cloud = payload.get("cloud")
    if cloud is not None and str(cloud).lower() != "public":
        raise ValueError(f"Service Tags file is for cloud {cloud!r}, not Public")
    return payload


def _fetch_azure(timeout: int = 30, today: Optional[date] = None) -> tuple[dict, str]:
    """Return (Service Tags payload, URL or path it came from), or raise ValueError naming every attempt."""
    override = os.environ.get("WTE_AZURE_SERVICE_TAGS", "").strip()
    if override:
        try:
            raw = (_http_bytes(override, timeout) if override.startswith("https://")
                   else Path(override).expanduser().read_bytes())
            return _azure_service_tags(raw), override
        except (OSError, ValueError) as exc:
            raise ValueError(f"WTE_AZURE_SERVICE_TAGS={override!r} is unusable: {exc}; old Azure rules retained") from exc
    attempts: list[str] = []
    day = today or utc_now().date()
    for back in range(AZURE_PROBE_DAYS + 1):
        url = f"{AZURE_SERVICE_TAGS_FOLDER}ServiceTags_Public_{(day - timedelta(days=back)):%Y%m%d}.json"
        try:
            raw = _http_bytes(url, timeout)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                continue  # no release that day
            attempts.append(f"direct download answered HTTP {exc.code} ({url})")
            break
        except (OSError, ValueError) as exc:  # network down, timeout, redirect off HTTPS: stop probing
            attempts.append(f"direct download failed: {getattr(exc, 'reason', exc)}")
            break
        try:
            return _azure_service_tags(raw), url
        except ValueError as exc:
            attempts.append(f"direct download returned an unusable file ({url}): {exc}")
            break
    else:
        attempts.append(f"no ServiceTags_Public file dated in the last {AZURE_PROBE_DAYS} days in Microsoft's download folder")
    try:
        page = html.unescape(_http_bytes(AZURE_SERVICE_TAGS_PAGE, timeout).decode("utf-8", "replace"))
        page = page.replace("\\/", "/").replace("\\u002f", "/").replace("\\u002F", "/")
        links = re.findall(r'https://download\.microsoft\.com/download/[^\s"\'<>\\]+?ServiceTags_Public_\d{8}\.json', page, re.I)
        if not links:
            raise ValueError("the page shows no ServiceTags_Public JSON link (its layout may have changed)")
        url = max(links, key=lambda u: re.search(r"_(\d{8})\.json", u, re.I).group(1))
        return _azure_service_tags(_http_bytes(url, timeout)), url
    except (OSError, ValueError) as exc:
        attempts.append(f"download page fallback failed: {getattr(exc, 'reason', exc)}")
    raise ValueError("could not fetch the Azure IP list; old Azure rules retained. Tried: " + "; ".join(attempts)
                     + f". To fix by hand, download the JSON from {AZURE_SERVICE_TAGS_PAGE}, set "
                     "WTE_AZURE_SERVICE_TAGS to the saved file's path and rerun update-netblocks.")


def _managed_source(row: dict, legacy_generated: bool) -> str:
    if "managed_source" in row:
        return str(row["managed_source"])
    # Provider entries from snapshots written by other tools have no provenance tags. Preserve custom kinds.
    provider, kind = row["provider"], row["kind"]
    if legacy_generated and ((provider == "Cloudflare" and kind == "CACHE") or kind == "DATACENTER"):
        if provider.startswith("AWS"):
            return "AWS"
        if provider in {p for p, _ in CLOUD_PREFIX_SOURCES}:
            return provider
    return "manual"


def _write_snapshot(target: str, document: dict) -> None:
    """Preserve last good bytes as .bak; replace the target atomically (mode 0600)."""
    if os.path.exists(target):
        previous = Path(target).read_text(encoding="utf-8")
        atomic_write_text(target+".bak", previous)
    atomic_write_text(target, json.dumps(document, indent=2, sort_keys=True)+"\n")


def run_update_netblocks(output: str = "") -> bool:
    target = output or NETBLOCK_FILE or DEFAULT_NETBLOCK_FILE
    old_payload: object = {}
    previous: list[dict] = []
    if os.path.exists(target):
        try:
            old_payload = json.loads(Path(target).read_text(encoding="utf-8"))
            previous = normalise_netblocks(old_payload)
        except (OSError, ValueError, TypeError) as exc:
            print(f"Existing snapshot is invalid; refusing to replace {target}: {exc}", file=sys.stderr)
            return False
    legacy = isinstance(old_payload, dict) and not str(old_payload.get("generator", "")).startswith(PROGRAM)
    now = utc_now().isoformat()
    fetched: dict[str, dict] = {}
    successes: set[str] = set()
    prior_states = old_payload.get("source_status", {}) if isinstance(old_payload, dict) else {}
    states = dict(prior_states) if isinstance(prior_states, dict) else {}
    for label, url in CLOUD_PREFIX_SOURCES:
        try:
            if label == "Microsoft Azure":
                payload, url = _fetch_azure()
            else:
                payload = _http_json(url)
            if label == "AWS":
                rows = _prefixes_aws(payload)
            elif label.startswith("Google"):
                rows = _prefixes_google(payload, label)
            elif label == "Microsoft Azure":
                rows = _prefixes_azure(payload)
            else:
                rows = _prefixes_cloudflare(payload)
            valid: dict[str, dict] = {}
            for cidr, provider in rows:
                cidr = str(ipaddress.ip_network(cidr, strict=False))
                valid.setdefault(cidr, {"cidr": cidr, "provider": provider,
                                        "kind": "CACHE" if label == "Cloudflare" else "DATACENTER",
                                        "managed_source": label, "source_url": url, "fetched_at": now})
            if not valid:
                raise ValueError("response contained no valid prefixes")
            for cidr, row in valid.items():
                fetched.setdefault(cidr, row)  # Cloud list before broader Google list.
            successes.add(label)
            states[label] = {"status": "ok", "fetched_at": now, "source_url": url,
                             "prefixes": len(valid), "payload_sha256": json_digest(payload)}
            print(f"  OK {label}: {len(valid):,} distinct prefixes", file=sys.stderr)
        except (OSError, ValueError, TypeError, AttributeError, urllib.error.URLError) as exc:
            prior_state = states.get(label, {})
            state = dict(prior_state) if isinstance(prior_state, dict) else {}
            state.update(status="failed-retained", last_attempt=now, error=str(exc), source_url=url)
            states[label] = state
            print(f"  FAILED {label}: {exc}", file=sys.stderr)
    if not successes:
        print(f"No provider refresh succeeded; {target} left byte-for-byte unchanged.", file=sys.stderr)
        return False
    retained = 0
    manual: dict[str, dict] = {}
    for row in previous:
        source = _managed_source(row, legacy)
        if source == "manual":
            manual[row["cidr"]] = row
        elif source not in successes:
            fetched.setdefault(row["cidr"], row)
            retained += 1
    fetched.update(manual)  # Custom rules retain all metadata and equal-prefix precedence.
    document = {"version": VERSION, "generated": now,
                "generator": f"{PROGRAM} {RELEASE} update-netblocks",
                "source_status": states, "sources": [u for _, u in CLOUD_PREFIX_SOURCES],
                "netblocks": [fetched[cidr] for cidr in sorted(fetched)]}
    _write_snapshot(target, document)
    print(f"Wrote {len(fetched):,} prefixes to {target}; retained {retained:,} provider rules and {len(manual):,} custom rules.")
    if len(successes) != len(CLOUD_PREFIX_SOURCES):
        print("Partial provider refresh. Failed-source rules remain available but may be stale.")
    if not NETBLOCK_FILE:
        if os.path.realpath(target) != os.path.realpath(DEFAULT_NETBLOCK_FILE):
            print(f"Set WTE_NETBLOCKS={target} so later runs load this snapshot.")
        else:
            print("Later runs load this snapshot automatically.")
    return True


def _mysql_quote(value: str) -> str:
    # Quoted option values, not shell arguments. Avoid newline/section injection.
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\r', '\\r') + '"'


def mysql_query(creds: dict[str, str], sql: str) -> tuple[Optional[list[str]], Optional[str]]:
    host_spec = creds.get("DB_HOST", "localhost")
    host = host_spec
    extras = []
    if host_spec.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", host_spec)
        if not match:
            return None, "unsupported DB_HOST IPv6 format"
        host = match.group(1)
        if match.group(2):
            extras.append("port="+match.group(2))
    elif ":/" in host_spec:
        host, socket = host_spec.split(":", 1)
        extras.append("socket="+_mysql_quote(socket))
    elif host_spec.count(":") == 1:
        host, port = host_spec.split(":", 1)
        if not port.isdigit():
            return None, "unsupported DB_HOST port"
        extras.append("port="+port)
    options = ["[client]", "user="+_mysql_quote(creds["DB_USER"]),
               "password="+_mysql_quote(creds["DB_PASSWORD"]), "host="+_mysql_quote(host or "localhost"), *extras]
    path = ""
    try:
        fd, path = tempfile.mkstemp(prefix="wte-", suffix=".cnf")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(options)+"\n")
        os.chmod(path, 0o600)
        run = subprocess.run(["mysql", f"--defaults-extra-file={path}", "-N", "-B", "-e", sql,
                              creds["DB_NAME"]], capture_output=True, text=True, timeout=60, check=False)
        if run.returncode:
            return None, "mysql query failed: " + safe_text(run.stderr, 400)
        return [line for line in run.stdout.splitlines() if line], None
    except (OSError, subprocess.SubprocessError) as exc:
        return None, str(exc)
    finally:
        if path:
            with contextlib.suppress(OSError):
                os.unlink(path)


def _strip_php_comments(text: str) -> str:
    """Blank out PHP comments (//, # and /* */) but leave quoted strings intact,
    so a disabled define() is never read and a password containing // or # survives.
    Comments become spaces (newlines kept), so nothing joins across them."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "'\"":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j+1])
            i = j + 1
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        elif text.startswith("//", i) or (ch == "#" and not text.startswith("#[", i)):
            # A line comment ends at the newline or at a closing ?> tag.
            j = n
            for end in ("\n", "?>"):
                k = text.find(end, i)
                if 0 <= k < j:
                    j = k
            out.append(" " * (j - i))
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _read_wp_config(path: str) -> dict[str, str]:
    """Read literal config values only. Never execute uploaded PHP."""
    text = _strip_php_comments(Path(path).read_text(encoding="utf-8", errors="replace"))
    creds: dict[str, str] = {}
    for m in WPCONF_DEFINE.finditer(text):
        # PHP keeps the first define() of a constant and ignores later ones.
        if m.group("key") not in creds:
            creds[m.group("key")] = _php_string(m)
    if not all(k in creds for k in ("DB_NAME", "DB_USER", "DB_PASSWORD")):
        raise ValueError("wp-config requires literal DB_NAME/DB_USER/DB_PASSWORD; computed values are not evaluated")
    # A variable takes its last assignment.
    matches = list(WPCONF_PREFIX.finditer(text))
    creds["prefix"] = matches[-1].group("val") if matches else "wp_"
    if not VALID_TABLE_PREFIX.fullmatch(creds["prefix"]):
        raise ValueError("unsafe table prefix")
    return creds


def run_build_manifest(docroots: list[str]) -> bool:
    """All-or-nothing refresh. Any failed site leaves the entire old file intact."""
    sites: dict[str, dict] = {}
    configs: list[tuple[str, str]] = []
    failures = []
    seen = set()
    for pattern in docroots:
        roots = sorted(glob.glob(pattern))
        found = [(d, os.path.join(d, "wp-config.php")) for d in roots
                 if os.path.isfile(os.path.join(d, "wp-config.php"))]
        if not found:
            failures.append(f"No wp-config.php under pattern {pattern!r}")
        configs.extend(found)
    generated = utc_now().isoformat()
    for root, config in configs:
        label = os.path.basename(root.rstrip("/"))
        try:
            creds = _read_wp_config(config)
            source = (creds.get("DB_HOST", "localhost"), creds["DB_NAME"], creds["prefix"])
            if source in seen:
                continue
            seen.add(source)
            prefix = creds["prefix"]
            tables, error = mysql_query(creds, f"SHOW TABLES LIKE '{prefix}blogs'")
            if error:
                raise ValueError(error)
            records = []
            if tables:
                rows, error = mysql_query(creds, f"SELECT blog_id, domain, path FROM {prefix}blogs WHERE deleted = 0 AND archived = '0' AND spam = '0' ORDER BY blog_id")
                if error:
                    raise ValueError(error)
                if not rows:
                    raise ValueError("multisite query returned no active blogs")
                for row in rows:
                    parts = row.split("\t")
                    if len(parts) < 2 or not parts[0].isdigit() or not parts[1]:
                        raise ValueError("malformed multisite blog row")
                    blog_id = int(parts[0])
                    base = parts[2] if len(parts) > 2 else "/"
                    records.append((blog_id, parts[1]+base, prefix if blog_id == 1 else f"{prefix}{blog_id}_"))
            else:
                rows, error = mysql_query(creds, f"SELECT option_value FROM {prefix}options WHERE option_name='siteurl' LIMIT 1")
                if error or not rows:
                    raise ValueError(error or "siteurl missing; refusing to guess site identity")
                records.append((1, rows[0], prefix))
            for blog_id, siteurl, blog_prefix in records:
                paths, error = fetch_attachments(creds, blog_prefix)
                if error:
                    failures.append(f"{label} blog {blog_id}: {error}")
                    continue
                host, base = _identity(siteurl)
                if not host or ("." not in host and not _peer_address(host)):
                    failures.append(f"{label}: unusable public siteurl {siteurl!r}")
                    continue
                source_hash = json_digest(source)[:16]
                site_id = f"{host}{base}#{source_hash}:{blog_id}"
                if site_id in sites:
                    failures.append(f"duplicate site ID {site_id}")
                    continue
                # Standard WordPress uploads. Custom layouts can use an explicitly
                # maintained manifest rather than a guessed path.
                uploads = "/wp-content/uploads/" if blog_id == 1 else f"/wp-content/uploads/sites/{blog_id}/"
                if not tables and base != "/":
                    uploads = base.rstrip("/") + uploads
                sites[site_id] = {"siteurl": siteurl, "base_path": base,
                                  "blog_id": blog_id, "source_id": source_hash,
                                  "uploads_prefix": uploads, "attachments": paths or [],
                                  "aliases": [label] if not tables else [], "generated": generated}
                print(f"  OK {label} blog {blog_id}: {len(paths or []):,} attachments ({host}{base})", file=sys.stderr)
        except (OSError, ValueError, TypeError) as exc:
            failures.append(f"{label}: {exc}")
    if failures or not sites:
        print(f"Manifest refresh rejected; {MANIFEST} left unchanged.", file=sys.stderr)
        for failure in failures:
            print("  "+failure, file=sys.stderr)
        return False
    document = {"version": VERSION, "schema_version": 2, "generated": generated,
                "generator": f"{PROGRAM} {RELEASE} build-manifest", "sites": sites}
    loaded = manifest_from_payload(document)
    if not loaded.available or len(loaded.sites) != len(sites):
        print("Manifest validation failed; previous file retained.", file=sys.stderr)
        return False
    _write_snapshot(MANIFEST, document)
    print(f"Manifest: {len(sites)} sites, {sum(len(s['attachments']) for s in sites.values()):,} paths -> {MANIFEST}")
    return True
# ==================== Reports and machine-readable exports ====================

def evidence_counts(a: Analysis) -> Counter[str]:
    return Counter(p.bucket for p in a.page_evidence)


def _top(counter: Counter, limit: int = 12, tag=None) -> list[str]:
    """Top rows of a counter. `tag` may add a suffix to each key (see _ban_tagger)."""
    return [f"  {count:>10,}  {safe_text(str(key), 150)}{tag(str(key)) if tag else ''}"
            for key, count in counter.most_common(limit)] or ["  None observed"]


BAN_TAG_LEGEND = ("Source lists mark an address [CURRENTLY BANNED] when the local fail2ban jail holds it now, "
                  "or [BAN EVENT] when a ban was logged for it in this period.")


def _ban_tagger(bans: Optional[BanData]):
    """A `tag` for _top over a counter keyed by address; None when there is no ban data."""
    return (lambda ip: ban_tag(ip, bans)) if bans is not None else None


def _ban_count_text(bans: BanData) -> str:
    if not bans.log_available:
        return "UNKNOWN (ban log unavailable or incompletely read)"
    value = f"{sum(bans.events_in_window.values()):,} known events"
    if bans.undated_entries or bans.unrecognised_actions:
        value += "; parsing incomplete"
    return value


def render_reconciliation(a: Analysis) -> list[str]:
    status = sum(a.status.values()) + a.status_missing
    disposition = sum(a.disposition.values())
    return [f"Status accounting:      {status:,} / {a.total:,} {'OK' if status == a.total else 'MISMATCH'}",
            f"Disposition accounting: {disposition:,} / {a.total:,} {'OK' if disposition == a.total else 'MISMATCH'}",
            f"Page-evidence accounting: {len(a.page_evidence):,} / {a.browser_page_requests:,} "
            f"{'OK' if len(a.page_evidence) == a.browser_page_requests else 'MISMATCH'}"]


def render_status_section(a: Analysis) -> list[str]:
    lines = ["HTTP STATUS CODES", hr()]
    for hundred in range(1, 6):
        lines.append(f"{hundred}xx {status_class_total(a.status, hundred):>12,}  {status_class_detail(a.status, hundred)}")
    lines.append(f"Missing status: {a.status_missing:,}; 304 is included in 3xx here, not in redirects.")
    lines.extend(render_reconciliation(a))
    return lines


def render_disposition_section(a: Analysis) -> list[str]:
    lines = ["REQUEST DISPOSITION (exclusive)", hr()]
    lines.extend(f"{key:<18} {a.disposition[key]:>12,}" for key in DISPOSITIONS)
    lines.append("Only this partition reconciles to requests. Security and UA signals overlap it.")
    lines.append("AUXILIARY includes feeds, embeds, REST, sitemap and configured error destinations.")
    lines.append("HEAD_CHECK is a successful HEAD for a page (uptime monitors, link checkers): asked about, not fetched.")
    return lines


def render_probe_details(a: Analysis, limit: int = 20, only_2xx: bool = True) -> list[str]:
    title = "PROBE-LABELLED 2xx RESPONSE DETAILS" if only_2xx else "PROBE JOINT RESPONSE DETAILS"
    lines = [title, hr()]
    rows = [(k, d) for k, d in a.probe_details.items()
            if not only_2xx or (k.status is not None and 200 <= k.status < 300)]
    rows.sort(key=lambda x: (-x[1].count, x[0].site, x[0].target, x[0].source))
    for key, detail in rows[:limit]:
        size = "unknown" if key.response_bytes is None else str(key.response_bytes)
        lines.append(f"{detail.count:>7,}  {safe_text(key.site, 50)}  {key.method} {safe_text(key.target, 160)}")
        lines.append(f"         status={status_key(key.status)} bytes/response={size} source={key.source} reason={key.reason}")
        lines.append(f"         example={safe_text(detail.logfile, 120)}:{detail.line_number}; first={detail.first_seen}")
    if not rows:
        lines.append("No matching retained detail rows.")
    lines.append(f"Showing {min(len(rows), limit):,} of {len(rows):,} retained joint rows in this view.")
    if a.probe_detail_overflow:
        lines.append(f"DETAIL LIMIT REACHED: {a.probe_detail_overflow:,} requests have no retained joint row; aggregate counters remain complete.")
    lines.append("A 2xx code is an observed response, not verified exposure. Bodies and redirect destinations are absent from combined logs.")
    return lines


def render_containment_section(a: Analysis, bans: BanData) -> list[str]:
    lines = ["PROBE RESPONSE HANDLING / BAN TELEMETRY", hr()]
    probes = a.signals["SECURITY_PROBE"]
    lines.append(f"Probe-labelled requests: {probes:,}")
    labels = {"redirected": "3xx redirects (not 304)", "not-modified": "304 cache validation",
              "denied-or-limited": "401/403/429 responses", "not-found": "404 responses",
              "2xx": "2xx responses", "other": "Other/missing statuses"}
    for key, label in labels.items():
        lines.append(f"  {label:<30} {a.probe_terminal_status[key]:>12,}")
    lines.append("Ban-log events in window: " + _ban_count_text(bans))
    if a.probe_terminal_status["redirected"]:
        lines.append("Redirected probe-labelled requests need destination/filter review; these logs alone do not show a containment gap.")
    if a.probe_terminal_status["2xx"]:
        lines.append("Some probe paths returned 2xx; review the joint endpoint/status/size/source evidence below.")
    if not bans.log_available:
        lines.append("Ban history is unknown; no conclusion about how many bans fired is available.")
    lines.append("HTTP response codes cannot measure packet drops or fail2ban effectiveness. This analyzer never changes firewall rules.")
    return lines


def render_manifest_coverage_section(a: Analysis, lookups: ManifestLookups) -> list[str]:
    lines = ["SITE / MANIFEST COVERAGE", hr()]
    for domain, stats in sorted(a.domain.items()):
        if not stats.browser_pages:
            continue
        ids = lookups.aliases.get(_alias_key(domain), set())
        lines.append(f"{domain:<45} {stats.browser_pages:>9,} browser pages; "
                     + (f"{len(ids)} mapped manifest site(s)" if ids else "NO MAPPED MANIFEST"))
    unresolved = Counter(p.event.log_domain for p in a.page_evidence if p.event.site.startswith("unresolved:"))
    for domain, n in unresolved.items():
        lines.append(f"  {domain}: {n:,} page requests have unresolved/ambiguous site context.")
    if not lookups.available:
        lines.append("Manifest unavailable: " + lookups.error)
    lines.append("Only the resolved site's own attachment paths can support its page evidence.")
    lines.append("Use WTE_SITE_ALIASES for log labels. No hostname-prefix inference or cross-site path pooling is used.")
    return lines


def render_front_section(a: Analysis, limit: int = 12, bans: Optional[BanData] = None) -> list[str]:
    lines = ["FRONT SERVERS: REQUESTS ANSWERED WITHOUT REACHING THE ORIGIN", hr()]
    tag = _ban_tagger(bans)
    if not a.edge_files:
        return lines + [f"No front-server logs in {EDGE_LOG_DIR} (optional; see README: front servers)."]
    lines.append(f"Answered at the front: {a.edge_answered:,}   "
                 + "   ".join(f"{k} {v:,}" for k, v in sorted(a.edge_front.items())))
    lines.append(f"Forwarded to the origin (counted in its own log, not here): {a.edge_forwarded:,}")
    if a.edge_unknown:
        lines.append(f"Lines without backend/server field (skipped): {a.edge_unknown:,}")
    lines.append("Statuses: " + (", ".join(f"{k}={v:,}" for k, v in sorted(a.edge_status.items())) or "none"))
    lines.append("Answered by: " + (", ".join(f"{k}={v:,}" for k, v in a.edge_route.most_common(6)) or "none"))
    lines.append(f"Origin unreachable (503 from the front): {a.origin_unreachable:,}")
    lines.append(f"Connections that never became a request (TLS/protocol errors): "
                 f"{sum(a.edge_conn_errors.values()):,} from {len(a.edge_conn_errors):,} sources; "
                 + (", ".join(f"{safe_text(k, 40)}={v:,}" for k, v in a.edge_conn_kinds.most_common(4)) or "none"))
    lines.extend(["", "Refused at the front (4xx): top sources", *_top(a.edge_refused_ip, limit, tag)])
    lines.extend(["", "Refused at the front (4xx): top targets", *_top(a.edge_refused_target, limit)])
    if a.edge_conn_errors:
        lines.extend(["", "TLS/protocol error sources", *_top(a.edge_conn_errors, min(limit, 8), tag)])
    lines.extend(["", "Holding-page and front-only 200 answers by site", *_top(a.edge_holding, limit)])
    lines.extend(["", "Redirects at the front (mostly http -> https) by site", *_top(a.edge_redirect_site, 8)])
    lines.append("Front-answered requests are included in every total above; forwarded ones are not double counted.")
    return lines


def render_bypass_section(a: Analysis, limit: int = 12) -> list[str]:
    lines = ["REACHED THE ORIGIN WITHOUT GOING THROUGH THE FRONT SERVERS", hr()]
    if not FRONT_PEERS:
        return lines + ["Not configured: set WTE_FRONT_PEERS to the addresses your front servers connect from."]
    if not a.origin_with_peer:
        return lines + ["Connecting address not in the origin log yet (Apache %{c}a); nothing to check."]
    lines.append(f"Origin requests with a connecting address: {a.origin_with_peer:,}; "
                 f"via the front servers ({', '.join(sorted(FRONT_PEERS))}): {a.origin_with_peer - a.bypass_total:,}")
    if not a.bypass_total:
        return lines + ["Other ways in: none. Every logged request arrived through the front servers."]
    lines.append(f"OTHER WAYS IN: {a.bypass_total:,} requests")
    lines.extend(["", "By connecting address", *_top(a.bypass_peer, limit)])
    lines.extend(["", "By reported client", *_top(a.bypass_client, limit)])
    lines.extend(["", "Targets and answers", *_top(a.bypass_target, limit)])
    outside = sum(n for k, n in a.bypass_peer.items() if not k.endswith("(this machine)"))
    lines.append(f"From other machines: {outside:,}. This machine's own requests (tests, WordPress cron) are listed "
                 "so nothing is hidden; they are not visitors.")
    return lines


def render_ssh_section(bans: BanData, limit: int = 12) -> list[str]:
    lines = ["FRONT SERVERS: SSH, FAIL2BAN AND HAPROXY NOTICES", hr()]
    if not bans.system_files:
        return lines + [f"Nothing forwarded yet ({EDGE_LOG_DIR}/*-system.log). SSH attempts on the front servers are not included."]
    lines.append(f"Successful SSH logins: {len(bans.ssh_accepted):,}")
    for when, front, user, ip, method in bans.ssh_accepted[-limit:]:
        lines.append(f"  {when}  {front:<4} {safe_text(user, 30):<14} from {ip:<40} ({method})")
    sources = bans.ssh_failed + bans.ssh_invalid + bans.ssh_preauth + bans.ssh_scans
    lines.append(f"Failed authentications: {sum(bans.ssh_failed.values()):,}   invalid-user attempts: "
                 f"{sum(bans.ssh_invalid.values()):,}   pre-auth disconnects: {sum(bans.ssh_preauth.values()):,}   "
                 f"protocol scans: {sum(bans.ssh_scans.values()):,}   distinct sources: {len(sources):,}")
    if bans.ssh_front:
        lines.append("Failed authentications by server: " + ", ".join(f"{k} {v:,}" for k, v in sorted(bans.ssh_front.items())))
    lines.extend(["", "Top SSH sources (all failure kinds; kinds overlap)", *_top(sources, limit, _ban_tagger(bans))])
    lines.extend(["", "Top usernames tried", *_top(bans.ssh_users, limit)])
    lines.append("")
    lines.append("fail2ban bans in window: " + (", ".join(f"{k}={v:,}" for k, v in bans.f2b_jails.most_common())
                                                or "none seen (fail2ban may log to a file on the server instead)"))
    if bans.proxy_notices:
        lines.extend(["", "HAProxy notices (server up/down and restarts)"])
        lines.extend(f"  {when}  {front:<4} {text}" for when, front, text in bans.proxy_notices[-limit:])
    return lines


def render_evidence_section(a: Analysis) -> list[str]:
    counts = evidence_counts(a)
    lines = ["BOUNDED PAGE-REQUEST EVIDENCE", hr()]
    for bucket, description in EVIDENCE_BUCKETS.items():
        ips = len({p.event.ip for p in a.page_evidence if p.bucket == bucket})
        lines.append(f"{bucket:<22} {counts[bucket]:>9,} pages  {ips:>7,} IPs  {description}")
    lines.extend([
        "Page buckets are exclusive. IP counts overlap across buckets and must not be added.",
        f"Assets: same site + exact UA + IP, following a page by at most {EVIDENCE_SECONDS}s.",
        f"Probe caution: same context within +/-{PROBE_CONTEXT_SECONDS}s; no whole-IP lifetime penalty.",
        "Each asset supports at most one preceding page. Referrer matching is used when available.",
        "These are origin-log associations, not browser render confirmation, sessions, or people.",
        "Caches, shared IPs, browser-UA spoofing and unobserved requests limit audience inference.",
        "PROVISIONAL pages lack full look-ahead at the snapshot cutoff and are not promoted.",
    ])
    return lines


def render_report(a: Analysis, bans: BanData, networks: NetworkClassifier,
                  lookups: ManifestLookups, show_unparsed: int = 0) -> str:
    if not a.evidence_ready:
        finalize_evidence(a, lookups)
    lines = ["="*REPORT_WIDTH, f"{PROGRAM} {RELEASE}: traffic analysis",
             f"Period: {a.window.label}", f"Window: {a.window.exact_label}",
             f"Snapshot cutoff: {a.context_cutoff}", f"Anchor: {WINDOW_ANCHOR}",
             f"Scope: {a.origin_files} origin + {a.edge_files} front-server log files; "
             f"{a.files_scanned}/{a.files_discovered - a.files_skipped} read completely"
             + (f" ({a.files_skipped} older skipped)" if a.files_skipped else "") + f"; {len(a.domain)} sites seen",
             f"Parsed requests: {a.total:,}; in-window unparsed: {a.in_window_unparsed:,}",
             f"Eligible browser-UA page requests: {a.browser_page_requests:,}",
             f"Non-browser page candidates: {a.nonbrowser_page_candidates:,}",
             "="*REPORT_WIDTH]
    if a.warnings:
        lines.extend(["", "INPUT / CONFIGURATION WARNINGS", hr(), *["! "+safe_text(w, 300) for w in a.warnings]])
    lines.extend(["", *render_evidence_section(a), "", *render_disposition_section(a), "", *render_status_section(a)])
    supported = Counter(p.event.log_domain+" "+p.event.target for p in a.page_evidence if p.bucket == "PAGE_IMAGE")
    lines.extend(["", "TOP IMAGE-ASSOCIATED PAGES (NO HOSTING MATCH)", hr(), *_top(supported)])
    lines.extend(["", "TOP ELIGIBLE BROWSER PAGES (ALL EVIDENCE BUCKETS)", hr(), *_top(a.pages)])
    lines.extend(["", *render_fleet_section(detect_fleets(a, networks))])
    capped = sum(not fp.paths_complete for fp in a.clients.values())
    if capped:
        lines.append(f"Fingerprint path cap reached for {capped:,} clients; they cannot enter exact groups.")
    lines.extend(["", "TOP BROWSER USER AGENTS", hr(), *_top(a.uas, 8),
                  "", "TOP EXTERNAL REFERRERS (UNVERIFIED REQUEST HEADERS)", hr(), *_top(a.refs)])
    if a.admin_refs:
        lines.extend(["", "EXCLUDED EXTERNAL ADMIN/PROBE REFERRERS", hr(), *_top(a.admin_refs)])
    lines.extend(["", "SECURITY SIGNALS (OVERLAPPING)", hr(),
                  f"Declared bot/automation UAs: {a.signals['BOT_UA']:,}",
                  f"Probe-labelled requests: {a.signals['SECURITY_PROBE']:,}",
                  f"Admin/auth requests: {a.signals['ADMIN_ENDPOINT']:,}",
                  f"403 responses: {a.signals['BLOCKED_403']:,}", f"5xx responses: {a.signals['SERVER_ERROR']:,}",
                  "UA class labels are declarations/signatures, not verified identities or downstream uses.",
                  "Bot classes: " + ", ".join(f"{k}={v:,}" for k,v in a.bot_classes.most_common()),
                  "Probe reasons: " + ", ".join(f"{k}={v:,}" for k,v in a.probe_reason.most_common()),
                  "API surfaces (not inherently attacks): " + ", ".join(f"{k}={v:,}" for k,v in a.surfaces.most_common()),
                  "", *render_containment_section(a, bans), "", *render_probe_details(a),
                  "", "WP-LOGIN / ADMIN", hr(), f"WP-login requests: {a.wplogin_total:,}",
                  "Methods: " + str(dict(a.wplogin_method)), "Statuses: " + str(dict(a.wplogin_status)),
                  f"Logins accepted by WordPress (POST answered 302, no other action in the URL): "
                  f"{a.wplogin_accepted_total:,}",
                  *[f"  {w}  {ip:<40} {d}" for w, ip, d in a.wplogin_accepted[-10:]],
                  "Other wp-login.php actions answered 302 (password reset, registration, post password): "
                  + (", ".join(f"{k}={v:,}" for k, v in a.wplogin_redirected_actions.most_common()) or "none"),
                  "Top wp-login.php sources:", *_top(a.wplogin_ip, 10, _ban_tagger(bans)),
                  "", "SERVER ERROR ENDPOINTS", hr(), *_top(a.server_error_url),
                  "", *render_bypass_section(a), "", *render_front_section(a, bans=bans), "", *render_ssh_section(bans),
                  "", *render_manifest_coverage_section(a, lookups),
                  "", "NETWORK COVERAGE", hr(), *networks.coverage_notes, *geoip_coverage_notes(),
                  "", "BAN STATE", hr(),
                  "Current bans: " + (str(len(bans.current)) if bans.current is not None else "UNKNOWN") + " ("+bans.current_source+")",
                  "Ban-log events: " + _ban_count_text(bans), BAN_TAG_LEGEND, *bans.warnings,
                  "", "PARSER / INPUT DIAGNOSTICS", hr(),
                  f"Discovered={a.files_discovered}; skipped as older than the period={a.files_skipped}; "
                  f"opened={a.files_opened}; complete={a.files_scanned}; failed/partial={len(a.file_errors)}",
                  f"Undated lines next to this period's lines (placed by the nearest dated line in the same file): "
                  f"{a.undated_lines_near:,}",
                  f"Undated lines in every scanned file, whatever the period: {a.undated_lines_seen:,}; "
                  f"of those, with no dated line nearby: {a.undated_lines_unplaced:,}"])
    for path, error in sorted(a.file_errors.items()):
        lines.append(f"FAILED/PARTIAL {safe_text(path, 180)}: {safe_text(error, 250)}")
    for filename, reason, raw in a.unparsed_samples[:max(0, show_unparsed)]:
        lines.append(f"[{safe_text(filename)}] {reason}: {safe_text(raw, 500)}")
    lines.extend(["", "REPLAY PROVENANCE", hr(),
                  "Manifest + aliases SHA256: " + a.manifest_snapshot,
                  "Network rules SHA256: " + a.network_snapshot,
                  "Evidence settings SHA256: " + a.settings_snapshot,
                  "Exact replay requires the same input bytes, cutoff, rules and aliases. Calendar anchoring alone is insufficient.",
                  "End of report", "="*REPORT_WIDTH])
    return "\n".join(lines)


def run_verify_view(a: Analysis, networks: NetworkClassifier, bans: BanData) -> None:
    print("\n".join(render_evidence_section(a)))
    for bucket in EVIDENCE_BUCKETS:
        rows: dict[str, dict] = {}
        for page in a.page_evidence:
            if page.bucket != bucket:
                continue
            key = network_aggregate_key(page.event.ip)
            row = rows.setdefault(key, {"pages": 0, "assets": 0, "ips": set(), "providers": set()})
            row["pages"] += 1
            row["assets"] += sum(page.assets.values())
            row["ips"].add(page.event.ip)
            info = networks.classify(page.event.ip)
            row["providers"].add(info.provider or info.kind)
        print(f"\n{bucket}: IPv4 /24, IPv6 /64\n{hr()}")
        ordered = sorted(rows.items(), key=lambda x: (-x[1]["pages"], x[0]))
        for net, row in ordered[:20]:
            print(f"{net:<40} {row['pages']:>8,} pages / {row['assets']:>8,} associated assets / {len(row['ips']):>5} IPs  "
                  + ", ".join(sorted(row["providers"])))
        print(f"Showing {min(20, len(rows))}/{len(rows)} networks; all-row total={sum(r['pages'] for r in rows.values()):,} pages.")
    print("IP/subnet counts are traffic views, not counts of people.")


def run_heatmap_view(a: Analysis) -> None:
    print(f"DOMAIN TRAFFIC MAP {RELEASE}\n{a.window.exact_label}\n{hr()}")
    print(f"{'Domain':<43} {'Total':>9} {'2xx':>9} {'3xx':>9} {'4xx':>8} {'5xx':>7} {'Other':>7} {'Bots':>8} {'Probes':>8} {'Pages':>8}")
    for domain, ds in sorted(a.domain.items(), key=lambda x: (-x[1].total, x[0])):
        totals = [status_class_total(ds.status, h) for h in (2,3,4,5)]
        other = ds.total-sum(totals)
        print(f"{middle_ellipsis(domain,43):<43} {ds.total:>9,} " + " ".join(f"{n:>9,}" for n in totals)
              + f" {other:>7,} {ds.bot_hits:>8,} {ds.probe_hits:>8,} {ds.browser_pages:>8,}")
    print("Status columns reconcile to Total. Bot/probe columns overlap. Pages are browser-UA candidates, not people.")


def run_security_view(a: Analysis, networks: NetworkClassifier, bans: BanData, show_unparsed: int = 0) -> None:
    tag = _ban_tagger(bans)
    sections = [f"SECURITY OVERVIEW {RELEASE}: {a.window.exact_label}", hr(),
                f"Parsed={a.total:,}; probes={a.signals['SECURITY_PROBE']:,}; bots={a.signals['BOT_UA']:,}; 5xx={a.signals['SERVER_ERROR']:,}",
                "", *render_bypass_section(a, 20), "", *render_front_section(a, 20, bans), "", *render_ssh_section(bans, 20),
                "", *render_containment_section(a, bans), "", *render_probe_details(a),
                "", *render_probe_details(a, only_2xx=False), "", *render_fleet_section(detect_fleets(a, networks), 20),
                *geoip_coverage_notes(),
                "", "TOP PROBE SOURCES", hr(), *_top(a.probe_ip, 20, tag),
                "", "TOP PROBED ENDPOINTS", hr(), *_top(a.probe_url, 20),
                "", "PROBE SOURCE NETWORKS", hr(), *_top(networks.provider_coverage(a.probe_ip), 12),
                "", "WP-LOGIN SOURCES", hr(), *_top(a.wplogin_ip, 15, tag),
                "", "SERVER ERROR ENDPOINTS", hr(), *_top(a.server_error_url, 20),
                "", "REPEATED WORDLIST-LIKE PATH HITS (NOT PROOF OF SCANNING)", hr(),
                *_top(Counter({ip:n for ip,n in a.wordlist.items() if n >= 5}), 20, tag),
                "", "BAN STATE", hr(), "Current state: " + bans.current_source,
                "Known current bans: " + (str(len(bans.current)) if bans.current is not None else "UNKNOWN"),
                "Ban history: " + _ban_count_text(bans), BAN_TAG_LEGEND, *bans.warnings,
                "", *["WARNING: "+w for w in a.warnings]]
    for filename, reason, raw in a.unparsed_samples[:max(0, show_unparsed)]:
        sections.append(f"[{safe_text(filename)}] {reason}: {safe_text(raw,500)}")
    print("\n".join(sections))


def run_document_view(a: Analysis) -> None:
    print(f"DOCUMENT REQUESTS {RELEASE}\n{a.window.exact_label}\n{hr()}")
    for (site, path, status, ua_kind), count in a.document_requests.most_common(40):
        print(f"{count:>8,} {status} {ua_kind:<8} {safe_text(site)} {safe_text(path,150)}")
    print("These are requests, including 206 ranges and 304 cache checks, not completed downloads or readers.")
    print("Response bytes are logged transfer bytes; repeated/range responses cannot establish unique complete files.")


def _counter_rows(counter: Counter) -> list[dict]:
    return [{"key": key, "count": count} for key, count in counter.most_common()]


def analysis_document(a: Analysis, lookups: ManifestLookups, networks: NetworkClassifier, bans: BanData) -> dict:
    if not a.evidence_ready:
        finalize_evidence(a, lookups)
    probe_rows = []
    for key, detail in a.probe_details.items():
        probe_rows.append({"site": key.site, "method": key.method, "target": key.target,
                           "status": key.status, "response_bytes": key.response_bytes,
                           "source": key.source, "reason": key.reason, "count": detail.count,
                           "first_seen": detail.first_seen.isoformat() if detail.first_seen else None,
                           "last_seen": detail.last_seen.isoformat() if detail.last_seen else None,
                           "example_log": detail.logfile, "example_line": detail.line_number})
    pages = [{"time": p.event.stamp.isoformat(), "site": p.event.site, "log_domain": p.event.log_domain,
              "source": p.event.ip, "ua": p.event.ua, "target": p.event.target, "bucket": p.bucket,
              "associated_assets": dict(p.assets), "nearby_probes": p.nearby_probes,
              "matched_by_referrer": p.matched_by_referrer, "context_complete": p.context_complete,
              "logfile": p.event.source_id[0], "line": p.event.source_id[1]} for p in a.page_evidence]
    return {"schema_version": 1, "release": RELEASE,
            "window": {"key": a.window.key, "start": a.window.start.isoformat(), "end_exclusive": a.window.end.isoformat(),
                       "snapshot_cutoff": a.context_cutoff.isoformat() if a.context_cutoff else None},
            "provenance": {"manifest_sha256": a.manifest_snapshot, "network_sha256": a.network_snapshot,
                           "settings_sha256": a.settings_snapshot, "input_inventory": a.input_inventory,
                           "evidence_seconds": EVIDENCE_SECONDS, "probe_context_seconds": PROBE_CONTEXT_SECONDS},
            "scope": {"discovered": a.files_discovered, "skipped_older": a.files_skipped,
                      "opened": a.files_opened, "complete": a.files_scanned,
                      "file_errors": a.file_errors},
            "requests": a.total, "statuses": dict(a.status), "status_missing": a.status_missing,
            "dispositions": dict(a.disposition), "signals": dict(a.signals),
            "categories": dict(a.categories), "api_surfaces": dict(a.surfaces),
            "browser_page_requests": a.browser_page_requests, "page_evidence_counts": dict(evidence_counts(a)),
            "page_evidence": pages, "top_browser_pages": _counter_rows(a.pages),
            "external_referrers": _counter_rows(a.refs), "excluded_admin_referrers": _counter_rows(a.admin_refs),
            "probe_details": probe_rows, "probe_detail_overflow_requests": a.probe_detail_overflow,
            "probe_details_complete": a.probe_detail_overflow == 0,
            "client_correlations": [{"members": f.members, "requests_each": f.requests_each,
                                     "verified_multiset_equality": f.exact, "distinct_method_targets": f.distinct_paths,
                                     "probe_hits_by_member": f.member_probes, "providers": dict(f.providers)}
                                    for f in detect_fleets(a, networks)],
            "document_requests": [{"site": key[0], "path": key[1], "status": key[2], "ua_kind": key[3], "requests": n}
                                  for key,n in a.document_requests.most_common()],
            "ban_telemetry": {"current": sorted(bans.current) if bans.current is not None else None,
                              "current_source": bans.current_source, "log_available": bans.log_available,
                              "known_events": dict(bans.events_in_window), "log_source": bans.log_source},
            "front_servers": {"files": a.edge_files, "answered": a.edge_answered, "forwarded_skipped": a.edge_forwarded,
                              "unknown_skipped": a.edge_unknown, "by_server": dict(a.edge_front),
                              "statuses": dict(a.edge_status), "answered_by": dict(a.edge_route),
                              "origin_unreachable": a.origin_unreachable,
                              "refused_sources": _counter_rows(a.edge_refused_ip),
                              "refused_targets": _counter_rows(a.edge_refused_target),
                              "front_only_200_by_site": dict(a.edge_holding),
                              "redirects_by_site": dict(a.edge_redirect_site),
                              "connection_errors_by_source": dict(a.edge_conn_errors),
                              "connection_error_kinds": dict(a.edge_conn_kinds)},
            "origin_bypass": {"with_peer": a.origin_with_peer, "peers": dict(a.origin_peer),
                              "bypass_total": a.bypass_total, "bypass_by_peer": dict(a.bypass_peer),
                              "bypass_clients": dict(a.bypass_client),
                              "bypass_targets": _counter_rows(a.bypass_target)},
            "wp_login_accepted": [{"time": w, "source": i, "site": d} for w, i, d in a.wplogin_accepted],
            "wp_login_accepted_total": a.wplogin_accepted_total,
            "wp_login_other_redirects": dict(a.wplogin_redirected_actions),
            "front_ssh": {"files": bans.system_files,
                          "accepted": [{"time": w, "server": f, "user": u, "source": i, "method": m}
                                       for w, f, u, i, m in bans.ssh_accepted],
                          "failed": dict(bans.ssh_failed), "invalid_user": dict(bans.ssh_invalid),
                          "preauth": dict(bans.ssh_preauth), "scans": dict(bans.ssh_scans),
                          "usernames": dict(bans.ssh_users), "fail2ban_bans_by_jail": dict(bans.f2b_jails),
                          "haproxy_notices": [{"time": w, "server": f, "text": x} for w, f, x in bans.proxy_notices]},
            "unparsed_in_window": a.in_window_unparsed, "undated_input_lines": a.undated_lines_seen,
            "undated_lines_near_window": a.undated_lines_near, "undated_lines_unplaced": a.undated_lines_unplaced,
            "warnings": a.warnings, "network_coverage": networks.coverage_notes + geoip_coverage_notes(),
            "limitations": "Origin log evidence is not proof of humans, rendering, common actor control, exposure, or completed downloads."}


def save_report(text: str, tag: str) -> str:
    suffix = "_cal" if WINDOW_ANCHOR == "calendar" else ""
    path = os.path.join(OUTPUT_DIR, f"traffic_{tag}{suffix}_{utc_now():%Y%m%d_%H%M%S_%f}.txt")
    atomic_write_text(path, ANSI.sub("", text)+"\n")
    return path
# ==================== Runners and compatible interactive commands ====================

def load_runtime() -> tuple[ManifestLookups, NetworkClassifier]:
    return load_manifest(), NetworkClassifier()


def run_manifest_stats() -> None:
    lookups = load_manifest()
    print(f"Manifest {RELEASE}: {MANIFEST}")
    if not lookups.available:
        print("UNAVAILABLE: " + lookups.error)
        return
    print(f"Sites: {len(lookups.sites)}; unique image paths: {len(lookups.images)}; document paths: {len(lookups.documents)}")
    print("Global path totals are statistics only. Verification is site-scoped.")
    print("Snapshot SHA256: " + lookups.snapshot)
    for key, site in sorted(lookups.sites.items()):
        print(f"  {key}: {site.host}{site.base_path}; images={len(site.images)}, documents={len(site.documents)}")
    print("Resolved log-label aliases:")
    for alias, ids in sorted(lookups.aliases.items()):
        print("  " + alias + " -> " + ", ".join(sorted(ids)))
    for warning in lookups.warnings:
        print("WARNING: " + warning)


def run_netblock_stats() -> None:
    networks = NetworkClassifier()
    print(f"Network classifier {RELEASE}\n{hr()}")
    print(f"Seed rules: {networks.builtin_rule_count:,}; external rules: {networks.external_rule_count:,}")
    print("Snapshot: " + (NETBLOCK_FILE or "not configured"))
    print("SHA256: " + networks.snapshot)
    for provider, count in Counter(r.provider for r in networks.rules).most_common():
        print(f"  {provider:<35} {count:>9,}")
    for line in networks.warnings + networks.coverage_notes:
        print("  " + line)


def _run_window(command: str, window: TimeWindow, *, show_unparsed: int = 0,
                json_path: str = "", no_save: bool = False) -> None:
    lookups, networks = load_runtime()
    a = analyze_window(window, lookups, networks, sample_limit=show_unparsed)
    bans = load_ban_data(window)
    if json_path == "-":
        print(json.dumps(analysis_document(a, lookups, networks, bans), ensure_ascii=True, indent=2))
        return
    if command in {"report", "custom"}:
        text = render_report(a, bans, networks, lookups, show_unparsed)
        print(text)
        if not no_save:
            print("Report saved to: " + save_report(text, window.key))
    elif command == "verify":
        run_verify_view(a, networks, bans)
    elif command == "heatmap":
        run_heatmap_view(a)
    elif command == "security":
        run_security_view(a, networks, bans, show_unparsed)
    elif command == "documents":
        run_document_view(a)
    elif command == "front":
        print(f"FRONT SERVERS {RELEASE}: {window.exact_label}")
        print("\n".join(["", *render_bypass_section(a, 25), "", *render_front_section(a, 25, bans),
                          "", *render_ssh_section(bans, 25), "", BAN_TAG_LEGEND]))
    elif command == "fleets":
        print(f"Client correlations {RELEASE}: {window.exact_label}")
        print("\n".join([*render_fleet_section(detect_fleets(a, networks), 20), *geoip_coverage_notes()]))
    if command not in {"report", "custom", "security"}:
        for warning in a.warnings:
            print("WARNING: " + warning)
    if json_path:
        atomic_write_text(json_path, json.dumps(analysis_document(a, lookups, networks, bans), indent=2)+"\n")
        print("JSON saved to: " + json_path)


def run_report(name: str, show_unparsed: int = 0) -> None:
    _run_window("report", period_window(name), show_unparsed=show_unparsed)


def run_custom(start_text: str, end_text: str, show_unparsed: int = 0) -> None:
    _run_window("custom", custom_window(start_text, end_text), show_unparsed=show_unparsed)


def run_heatmap(name: str = "weekly") -> None:
    _run_window("heatmap", period_window(name))


def run_security(name: str = "24h", show_unparsed: int = 0) -> None:
    _run_window("security", period_window(name), show_unparsed=show_unparsed)


def run_trends(*, json_path: str = "", bundle: bool = False) -> None:
    lookups, networks = load_runtime()
    now = AS_OF or utc_now()
    windows = [period_window(name, now) for name in ("24h", "weekly", "monthly")]
    result = analyze_windows(windows, lookups, networks, cutoff=now)
    lines = [f"{PROGRAM} {RELEASE}: common-snapshot comparison", f"Snapshot cutoff: {now.isoformat()}", hr(),
             f"{'Period':<15} {'Requests':>12} {'Browser pages':>14} {'Page+image':>12} {'Hosted+image':>14} {'Probe context':>14} {'Provisional':>12}"]
    for window in windows:
        a = result.analyses[window.key]
        counts = evidence_counts(a)
        lines.append(f"{window.key:<15} {a.total:>12,} {a.browser_page_requests:>14,} {counts['PAGE_IMAGE']:>12,} "
                     f"{counts['HOSTED_PAGE_IMAGE']:>14,} {counts['PROBE_ASSOCIATED']:>14,} {counts['PROVISIONAL']:>12,}")
    lines.extend(["Page+image means no hosting match, not verified people. Counts are assigned per page before window projection.",
                  "Daily/weekly/monthly windows overlap. Compare like-for-like intervals, not their sum.",
                  ])
    warnings = sorted({w for a in result.analyses.values() for w in a.warnings})
    lines.extend("WARNING: " + w for w in warnings)
    if json_path != "-":
        print("\n".join(lines))
    output = {"release": RELEASE, "snapshot_cutoff": now.isoformat(), "periods": {}}
    for window in windows:
        a = result.analyses[window.key]
        if bundle or json_path:
            bans = load_ban_data(window)
            doc = analysis_document(a, lookups, networks, bans)
            output["periods"][window.key] = doc
            if bundle:
                path = save_report(render_report(a, bans, networks, lookups), window.key)
                atomic_write_text(str(Path(path).with_suffix(".json")), json.dumps(doc, indent=2)+"\n")
                print("Saved " + path + " and matching JSON")
    if bundle:
        print("Saved " + save_report("\n".join(lines), "trends"))
    if json_path:
        text = json.dumps(output, indent=2)+"\n"
        if json_path == "-":
            print(text, end="")
        else:
            atomic_write_text(json_path, text)
            print("JSON saved to: " + json_path)


def run_self_test() -> None:
    """Offline smoke tests. All changed globals/environment are restored."""
    from unittest.mock import patch
    checks = 0

    def require(condition: bool, message: str) -> None:
        nonlocal checks
        if not condition:
            raise AssertionError(message)
        checks += 1

    end = datetime(2026, 9, 10, 12, tzinfo=timezone.utc)
    window = TimeWindow("self-test", "Self-test", end-timedelta(days=1), end)
    with tempfile.TemporaryDirectory(prefix="wte-selftest-") as folder, \
            tempfile.TemporaryDirectory(prefix="wte-selftest-empty-") as empty:
        with patch.dict(os.environ, {}, clear=True), patch.multiple(
            sys.modules[__name__], LOG_DIR=folder, EDGE_LOG_DIR=empty, NETBLOCK_FILE="", GEOIP_CMD="",
            FRONT_PEERS=frozenset(), CHROME_ASSETS=frozenset(), DEFAULT_SITE_ALIASES={}, FAIL2BAN_JAIL="", BAN_LOG="",
            GEOIP_DB="", WINDOW_ANCHOR="calendar", AS_OF=None, HOST_FIELD_SINCE_TEXT="",
            _HOST_FIELD_SINCE=None, EVIDENCE_SECONDS=120, PROBE_CONTEXT_SECONDS=300):
            sites = {"example.com": {"siteurl": "https://www.example.com",
                       "attachments": ["2026/09/test.webp"], "uploads_prefix": "/wp-content/uploads/"}}
            lookups = manifest_from_payload({"sites": sites})
            networks = NetworkClassifier()
            stamp = end-timedelta(hours=1)
            log = Path(folder)/"example.com_access.log"
            browser = "Mozilla/5.0 AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
            log.write_text("".join([
                _selftest_log_line("8.8.8.8", stamp, "GET /story/ HTTP/1.1", "200", browser),
                _selftest_log_line("8.8.8.8", stamp+timedelta(seconds=1), "GET /wp-content/uploads/2026/09/test.webp HTTP/1.1", "200", browser),
                _selftest_log_line("9.9.9.9", stamp, "GET /.env HTTP/1.1", "304", browser),
                _selftest_log_line("8.8.4.4", stamp, "GET /comments/feed/ HTTP/1.1", "200", browser),
                _selftest_log_line("8.8.4.4", stamp, "POST /?rest_route=/batch/v1 HTTP/1.1", "207", browser),
                _selftest_log_line("34.250.1.2", stamp, "GET / HTTP/1.1", "200", "Googlebot/2.1"),
            ]), encoding="utf-8")
            a = analyze_window(window, lookups, networks, quiet=True, cutoff=end)
            require(a.total == 6, "request count")
            require(sum(a.status.values())+a.status_missing == a.total, "status accounting")
            require(sum(a.disposition.values()) == a.total, "disposition accounting")
            require(evidence_counts(a)["PAGE_IMAGE"] == 1, "site-scoped per-page evidence")
            require(len(a.page_evidence) == a.browser_page_requests == 1, "page evidence reconciliation")
            require(a.probe_terminal_status["not-modified"] == 1, "304 containment")
            require(a.surfaces["REST_BATCH"] == 1 and a.signals["SECURITY_PROBE"] == 1, "ordinary API exclusion")
            require(not classify_target("GET", "/?s=rest_route%3Dexample", "").probe, "structural query parsing")
            require(classify_target("GET", "/%252eenv", "").probe, "repeated decoding")
            require(target_path("//.env") == "//.env", "origin form preservation")
            require(lookups.resolve("unrelated.test") is None, "cross-host isolation")
            require(not manifest_from_payload({"sites": {}}).available, "empty manifest")
            require(networks.classify("34.250.1.2").provider == "AWS", "network longest prefix")
            require(parse_ban_timestamp("2026-09-10T11:00:00+02:00 Ban 8.8.8.8", end).hour == 9, "ban offset")
            today = custom_window("09/Sep/2026", "10/Sep/2026", now=end)
            require((today.start, today.end) == (end - timedelta(days=1, hours=12), end),
                    "custom range ending today is clamped to the cutoff")
            past = custom_window("01/Sep/2026", "02/Sep/2026", now=end)
            require(past.end == datetime(2026, 9, 3, tzinfo=timezone.utc), "past custom range keeps its full last day")
            try:
                custom_window("11/Sep/2026", "12/Sep/2026", now=end)
                require(False, "custom range starting after the cutoff is rejected")
            except ValueError:
                require(True, "custom range starting after the cutoff is rejected")
            with patch.object(sys.modules[__name__], "AS_OF", end):
                require(custom_window("10/Sep/2026", "10/Sep/2026").end == end, "custom range honours --as-of")
            before = WINDOW_ANCHOR
            set_window_anchor("sliding")
            set_window_anchor(before)
            text = render_report(a, BanData(), networks, lookups)
            require("MISMATCH" not in text, "report rendering")
            # No manifest: a browser's same-site referrer must still pair the image
            # with its page (UNVERIFIED_IMAGE); a foreign-site referrer must not.
            image = "GET /wp-content/uploads/2026/09/test.webp HTTP/1.1"
            log.write_text("".join([
                _selftest_log_line("8.8.8.8", stamp, "GET /story/ HTTP/1.1", "200", browser),
                _selftest_log_line("8.8.8.8", stamp+timedelta(seconds=1), image, "200", browser,
                                   "https://www.example.com/story/"),
                _selftest_log_line("8.8.4.4", stamp, "GET /other/ HTTP/1.1", "200", browser),
                _selftest_log_line("8.8.4.4", stamp+timedelta(seconds=1), image, "200", browser,
                                   "https://elsewhere.test/other/"),
            ]), encoding="utf-8")
            bare = manifest_from_payload({"sites": {}})
            b = analyze_window(window, bare, networks, quiet=True, cutoff=end)
            buckets = {p.event.target: p.bucket for p in b.page_evidence}
            require(buckets.get("/story/") == "UNVERIFIED_IMAGE", "no-manifest same-site referrer pairing")
            require(buckets.get("/other/") == "TEXT_ONLY", "no-manifest foreign referrer isolation")

            # Match an actual file label to a referrer even if the manifest file is missing.
            log = log.rename(Path(folder) / "blog-access.log")
            manifest_path = Path(folder) / "manifest.json"
            with patch.dict(os.environ, {"WTE_SITE_ALIASES": '{"blog":"www.example.com:443"}'}), \
                    patch.object(sys.modules[__name__], "MANIFEST", str(manifest_path)):
                missing = load_manifest()
                require(not missing.available and missing.resolve("blog") is None
                        and missing.context_id("blog") == "unresolved:example.com", "alias without a manifest")
                b = analyze_window(window, missing, networks, quiet=True, cutoff=end)
                require({p.event.target: p.bucket for p in b.page_evidence}
                        == {"/story/": "UNVERIFIED_IMAGE", "/other/": "TEXT_ONLY"}, "alias referrer isolation")
                manifest_path.write_text("{", encoding="utf-8")
                require(load_manifest().context_id("blog") == missing.context_id("blog"), "alias with invalid manifest")
                manifest_path.write_text(json.dumps({"sites": sites}), encoding="utf-8")
                b = analyze_window(window, load_manifest(), networks, quiet=True, cutoff=end)
                require({p.event.target: p.bucket for p in b.page_evidence}
                        == {"/story/": "PAGE_IMAGE", "/other/": "TEXT_ONLY"}, "alias with verified attachment")
            chain = manifest_from_payload({"sites": {}}, {"old": "blog", "blog": "example.com"})
            require(chain.context_id("old") == chain.context_id("example.com"), "chained site aliases")
            cycle = manifest_from_payload(None, {"a": "b", "b": "a"})
            require(cycle.context_id("a") != cycle.context_id("b") and bool(cycle.warnings), "cyclic alias isolation")
            partial = manifest_from_payload({"sites": {"blog": sites["example.com"]}}, {"blog": "elsewhere.test"})
            require(partial.resolve("blog") is None and partial.context_id("blog") == "unresolved:elsewhere.test",
                    "an explicit alias cannot inherit a different site's attachments")

            # Same client and path on two IPv6 virtual hosts. Only the first referrer matches.
            v6a, v6b = "2001:db8::1", "2001:db8::2"
            ref = "https://[2001:0db8:0:0:0:0:0:1]:443/story/"
            log.write_text("".join(
                f"[{host}]:443 " + _selftest_log_line("8.8.8.8", stamp + timedelta(seconds=offset),
                                                     request, "200", browser, referer)
                for host in (v6a, v6b)
                for offset, request, referer in ((0, "GET /story/ HTTP/1.1", "-"), (1, image, ref))
            ), encoding="utf-8")
            b = analyze_window(window, bare, networks, quiet=True, cutoff=end)
            require({p.event.log_domain: p.bucket for p in b.page_evidence}
                    == {v6a: "UNVERIFIED_IMAGE", v6b: "TEXT_ONLY"}, "IPv6 referrer isolation without manifest")
            literal_sites = {host: {"siteurl": f"https://[{host}]", "attachments": ["2026/09/test.webp"]}
                             for host in (v6a, v6b)}
            b = analyze_window(window, manifest_from_payload({"sites": literal_sites}), networks, quiet=True, cutoff=end)
            require({p.event.log_domain: p.bucket for p in b.page_evidence}
                    == {v6a: "PAGE_IMAGE", v6b: "TEXT_ONLY"}, "IPv6 referrer isolation with manifest")

            # An undated line is placed in a period by the dated line next to it.
            earlier = TimeWindow("earlier", "Earlier", window.start - timedelta(days=1), window.start)
            old = window.start - timedelta(hours=2)
            log.write_text("".join([
                "not a log line, ahead of every dated line\n",
                _selftest_log_line("8.8.8.8", old, "GET /a/ HTTP/1.1", "200", browser),
                "not a log line, after the earlier request\n",
                _selftest_log_line("8.8.8.8", stamp, "GET /b/ HTTP/1.1", "200", browser),
                "not a log line, after the recent request\n",
            ]), encoding="utf-8")
            both = analyze_windows([window, earlier], bare, networks, quiet=True, cutoff=end).analyses
            recent, past = both[window.key], both[earlier.key]
            require((recent.undated_lines_near, past.undated_lines_near) == (1, 2)
                    and recent.undated_lines_seen == past.undated_lines_seen == 3
                    and recent.undated_lines_unplaced == 0, "undated lines are placed per period")
            log.write_text("no dated line anywhere\n" + _selftest_log_line("8.8.8.8", old, "GET /a/ HTTP/1.1", "200", browser),
                           encoding="utf-8")
            c = analyze_window(window, bare, networks, quiet=True, cutoff=end)
            require(c.undated_lines_seen == 1 and c.undated_lines_near == 0
                    and not any("undated" in w for w in c.warnings), "another period's undated line raises no warning here")
            log.write_text("no dated line anywhere\n", encoding="utf-8")
            c = analyze_window(window, bare, networks, quiet=True, cutoff=end)
            require(c.undated_lines_unplaced == 1 and any("undated" in w for w in c.warnings),
                    "an undated line that cannot be placed warns in every period")
    _self_test_config(require)
    _self_test_wp_config(require)
    _self_test_front(window, require)
    _self_test_parsing(window, require)
    _self_test_threads(require)
    _self_test_azure(require)
    print(f"{PROGRAM} {RELEASE} self-test passed ({checks} offline checks).")


def _self_test_azure(require) -> None:
    """Azure list lookup order and errors, with every download mocked."""
    from unittest.mock import patch
    good = json.dumps({"changeNumber": 1, "cloud": "Public", "values": [
        {"name": "AzureCloud", "properties": {"addressPrefixes": ["20.0.0.0/8", "2603:1000::/24"]}}]}).encode()
    today = date(2026, 12, 21)
    calls: list[str] = []

    def not_found(url: str) -> urllib.error.HTTPError:
        return urllib.error.HTTPError(url, 404, "Not Found", None, None)

    def weekly(url: str, timeout: int = 30) -> bytes:
        calls.append(url)
        if url.endswith("ServiceTags_Public_20261214.json"):
            return good
        raise not_found(url)

    with patch.dict(os.environ, {"WTE_AZURE_SERVICE_TAGS": ""}), patch(f"{__name__}._http_bytes", weekly):
        payload, url = _fetch_azure(today=today)
    require(url.startswith(AZURE_SERVICE_TAGS_FOLDER) and url.endswith("_20261214.json") and len(calls) == 8
            and _prefixes_azure(payload)[0] == ("20.0.0.0/8", "Microsoft Azure"),
            "Azure: newest dated file found in the download folder without the page")

    calls.clear()
    linked = AZURE_SERVICE_TAGS_FOLDER.replace("/", "\\u002f") + "ServiceTags_Public_20261130.json"
    page = f'<script>{{"files":[{{"url":"{linked}"}}]}}</script>'.encode()

    def folder_down(url: str, timeout: int = 30) -> bytes:
        calls.append(url)
        if url == AZURE_SERVICE_TAGS_PAGE:
            return page
        if url.endswith("_20261130.json") and len(calls) > 2:
            return good
        raise urllib.error.URLError("connection refused")

    with patch.dict(os.environ, {"WTE_AZURE_SERVICE_TAGS": ""}), patch(f"{__name__}._http_bytes", folder_down):
        payload, url = _fetch_azure(today=today)
    require(url.endswith("_20261130.json") and len(calls) == 3,
            "Azure: a network error stops date probing at once and falls back to the page's escaped link")

    def all_down(url: str, timeout: int = 30) -> bytes:
        raise urllib.error.URLError("no route to host") if url == AZURE_SERVICE_TAGS_PAGE else not_found(url)

    with patch.dict(os.environ, {"WTE_AZURE_SERVICE_TAGS": ""}), patch(f"{__name__}._http_bytes", all_down):
        try:
            _fetch_azure(today=today)
            message = ""
        except ValueError as exc:
            message = str(exc)
    require("last 35 days" in message and "no route to host" in message and "WTE_AZURE_SERVICE_TAGS" in message,
            "Azure: total failure names each attempt and the manual fix")

    with tempfile.TemporaryDirectory(prefix="wte-selftest-azure-") as folder:
        saved = Path(folder, "tags.json")
        saved.write_bytes(good)
        with patch.dict(os.environ, {"WTE_AZURE_SERVICE_TAGS": str(saved)}), patch(f"{__name__}._http_bytes", all_down):
            payload, url = _fetch_azure(today=today)
        require(url == str(saved) and payload["changeNumber"] == 1, "Azure: WTE_AZURE_SERVICE_TAGS reads a saved file")
        saved.write_bytes(good.replace(b'"Public"', b'"AzureGovernment"'))
        with patch.dict(os.environ, {"WTE_AZURE_SERVICE_TAGS": str(saved)}):
            try:
                _fetch_azure(today=today)
                rejected = False
            except ValueError as exc:
                rejected = "not Public" in str(exc)
        require(rejected, "Azure: a non-public cloud's file is refused")


def _self_test_config(require) -> None:
    """Exercise the loader without touching the user's environment or system config."""
    from unittest.mock import Mock, patch

    def config_loaded(path: Path) -> bool:
        with patch.dict(os.environ, {"WTE_EXISTING": "env"}, clear=True), \
                contextlib.redirect_stderr(io.StringIO()):
            _load_config_file(str(path))
            return os.environ.get("WTE_TEST") == "loaded" and os.environ["WTE_EXISTING"] == "env"

    with tempfile.TemporaryDirectory(prefix="wte-selftest-conf-") as folder:
        conf = Path(folder) / "wte.conf"
        conf.write_text("WTE_TEST=loaded\nWTE_EXISTING=file\n", encoding="utf-8")
        os.chmod(folder, 0o700)
        conf.chmod(0o644)
        with patch.object(os, "fstat", wraps=os.fstat) as checked, \
                patch.object(os, "fdopen", wraps=os.fdopen) as opened:
            require(config_loaded(conf), "trusted config loads and environment wins")
            require(opened.call_count == 1 and opened.call_args.args[0] == checked.call_args.args[0],
                    "config read from the checked file descriptor")
        conf.chmod(0o664)
        require(not config_loaded(conf), "config refused when group-writable")
        conf.chmod(0o644)
        os.chmod(folder, 0o770)
        require(not config_loaded(conf), "config refused in group-writable folder")
        os.chmod(folder, 0o700)
        link = Path(folder) / "link.conf"
        link.symlink_to(conf.name)
        require(not config_loaded(link), "config symlink refused")
        parent_link = Path(folder) / "linked-dir"
        parent_link.symlink_to(".", target_is_directory=True)
        require(not config_loaded(parent_link / conf.name), "config parent symlink refused")
        require(not config_loaded(Path(folder)), "config must be a regular file")
        # Exercise the root owner policy on unprivileged CI workers too.
        foreign = Mock(st_uid=65534, st_mode=stat.S_IFREG | 0o644)
        with patch.object(os, "geteuid", return_value=0):
            require(_config_file_problem(foreign) is not None, "foreign-owned config refused")


def _self_test_wp_config(require) -> None:
    """build-manifest reads wp-config.php the way PHP would, comments included."""
    php = "\n".join([
        "<?php",
        "/* Old server:",
        "define( 'DB_PASSWORD', 'block-comment' );",
        "*/",
        "define( 'DB_NAME', 'wp' );",
        "define( 'DB_USER', '/*not-a-comment' );",
        "define( 'DB_PASSWORD', 'live//pass#1' );",
        "// define( 'DB_PASSWORD', 'line-comment' );",
        "# define( 'DB_PASSWORD', 'hash-comment' );",
        "define( 'DB_PASSWORD', 'second-define' ); // PHP keeps the first",
        "define( 'DB_HOST', 'localhost' ); ?>",
        "<?php",
        "$table_prefix = 'old_';",
        "// $table_prefix = 'bad-';",
        "$table_prefix = 'wp2_';",
        "",
    ])
    with tempfile.TemporaryDirectory(prefix="wte-selftest-wp-") as folder:
        config = Path(folder) / "wp-config.php"
        config.write_text(php, encoding="utf-8")
        creds = _read_wp_config(str(config))
        require(creds["DB_PASSWORD"] == "live//pass#1", "wp-config: commented-out and repeated defines ignored")
        require(creds["DB_USER"] == "/*not-a-comment" and creds["DB_HOST"] == "localhost",
                "wp-config: comment markers inside strings kept")
        require(creds["prefix"] == "wp2_", "wp-config: last live table prefix wins")
        config.write_text("<?php\n// define('DB_NAME','wp'); define('DB_USER','u'); define('DB_PASSWORD','p');\n",
                          encoding="utf-8")
        try:
            _read_wp_config(str(config))
            refused = False
        except ValueError:
            refused = True
        require(refused, "wp-config: settings only in comments are refused")


def _self_test_front(window: TimeWindow, require) -> None:
    """Proxy layout: one host-prefixed origin log, front-server logs, forwarded SSH lines."""
    from unittest.mock import patch
    end = window.end
    stamp = end - timedelta(hours=1)
    apache = f"{stamp:%d/%b/%Y:%H:%M:%S %z}"
    browser = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
    with tempfile.TemporaryDirectory(prefix="wte-origin-") as origin, \
            tempfile.TemporaryDirectory(prefix="wte-edge-") as edge:
        with patch.dict(os.environ, {"WTE_INTERNAL_CIDRS": "10.20.0.0/16"}, clear=True), patch.multiple(
                sys.modules[__name__], LOG_DIR=origin, EDGE_LOG_DIR=edge, FRONT_PEERS=frozenset({"10.20.1.1", "10.20.2.1"}), NETBLOCK_FILE="", GEOIP_CMD="",
                CHROME_ASSETS=frozenset(), DEFAULT_SITE_ALIASES={}, FAIL2BAN_JAIL="", EDGE_FRONTENDS=frozenset({"http_in", "https_in"}),
                GEOIP_DB="", WINDOW_ANCHOR="calendar", AS_OF=None, BAN_LOG=os.path.join(edge, "none.log"),
                HOST_FIELD_SINCE_TEXT=(stamp - timedelta(minutes=30)).isoformat(), _HOST_FIELD_SINCE=None,
                EVIDENCE_SECONDS=120, PROBE_CONTEXT_SECONDS=300):
            legacy = stamp - timedelta(minutes=45)
            Path(origin, "sites-access.log").write_text("".join([
                f'WWW.Example.com:443 8.8.8.8 - - [{apache}] "GET /story/ HTTP/1.1" 200 900 "-" "{browser}"\n',
                f'example.com 8.8.8.8 - - [{(stamp+timedelta(seconds=2)):%d/%b/%Y:%H:%M:%S %z}] '
                f'"GET /wp-content/uploads/sites/2/2026/09/cover.webp HTTP/1.1" 200 5000 '
                f'"https://example.com/story/" "{browser}"\n',
                f'example.com 10.20.1.1 - - [{apache}] "HEAD / HTTP/1.1" 200 - "-" "-"\n',
            ]), encoding="utf-8")
            with gzip.open(Path(origin, "sites-access.log-20260910.gz"), "wt", encoding="utf-8") as handle:
                handle.write(f'example.net 8.8.4.4 - - [{legacy:%d/%b/%Y:%H:%M:%S %z}] '
                             f'"GET /old/ HTTP/1.1" 200 700 "-" "{browser}"\n')
            Path(edge, "front1-access.log").write_text("".join([
                f' example.com 203.0.113.10 - - [{apache}] "GET /wp-login.php HTTP/2.0" 404 0 "-" "{browser}" https_in/<NOSRV> PR-- 0\n',
                f' example.com 8.8.8.8 - - [{apache}] "GET /story/ HTTP/2.0" 200 900 "-" "{browser}" origin/web1 ---- 12\n',
                f' example.org 8.8.4.4 - - [{apache}] "GET / HTTP/1.1" 301 0 "-" "curl/8.5 \\"x\\" y" http_in/<NOSRV> LR-- 0\n',
            ]), encoding="utf-8")
            Path(edge, "front2-access.log").write_text(
                f'example.com 203.0.113.4 - - [{apache}] "GET /x/ HTTP/1.1" 503 217 "-" "{browser}" origin/<NOSRV> SC-- 3\n'
                f'example.com 203.0.113.4 - - [{apache}] "GET /y/ HTTP/1.1" 200 217 "-" "{browser}"\n'
                f'- 203.0.113.44 - - [{apache}] "- - -" - 0 "-" "SSL handshake failure" https_in/<CONNERR> ----\n', encoding="utf-8")
            iso = stamp.isoformat()
            Path(edge, "front1-system.log").write_text("".join([
                f"{iso} 10.20.1.1 sshd-session[99]: Failed password for invalid user admin from 198.51.100.7 port 4444 ssh2\n",
                f"{iso} 10.20.1.1 sshd-session[99]: Invalid user admin from 198.51.100.7 port 4444\n",
                f"{iso} 10.20.1.1 sshd-session[98]: Accepted password for alice from 198.51.100.9 port 5555 ssh2\n",
                f"{iso} 10.20.1.1 fail2ban.actions[1]: NOTICE [sshd] Ban 198.51.100.7\n",
                f"{iso} 10.20.1.1 haproxy[12]: Server origin/web1 is DOWN, reason: Layer4 timeout\n",
                f"{(end+timedelta(days=2)).isoformat()} 10.20.1.1 sshd-session[1]: Failed password for root from 198.51.100.77 port 1 ssh2\n",
            ]), encoding="utf-8")
            sites = {"example.com": {"siteurl": "https://example.com", "attachments": ["2026/09/cover.webp"],
                                     "uploads_prefix": "/wp-content/uploads/sites/2/"}}
            lookups = manifest_from_payload({"sites": sites})
            networks = NetworkClassifier()
            a = analyze_window(window, lookups, networks, quiet=True, cutoff=end)
            require(a.origin_files == 2 and a.edge_files == 2, "sites-access.log + rotated .gz + front logs discovered")
            require(a.total == 7, f"request count with front-answered lines ({a.total})")
            require(a.edge_answered == 3 and a.edge_forwarded == 1 and a.edge_unknown == 1, "forwarded lines not double counted")
            require(set(a.domain) == {"example.com", LEGACY_SITE, "example.org"}, f"host field normalisation {set(a.domain)}")
            require(a.disposition["INTERNAL"] == 1, "tunnel health check is internal")
            require(evidence_counts(a)["PAGE_IMAGE"] == 1, "multisite uploads path evidence")
            require(a.wplogin_total == 1 and a.edge_refused_ip["203.0.113.10"] == 1, "admin lock refusals")
            require(a.origin_unreachable == 1 and a.edge_redirect_site["example.org"] == 1, "front-only statuses")
            require(a.edge_conn_errors["203.0.113.44"] == 1 and a.undated_lines_seen == 0, "TLS errors are not requests")
            bans = load_ban_data(window)
            require(bans.ssh_failed["198.51.100.7"] == 1 and bans.ssh_invalid["198.51.100.7"] == 1, "SSH failures")
            require(len(bans.ssh_accepted) == 1 and bans.ssh_accepted[0][2:4] == ("alice", "198.51.100.9"), "SSH logins")
            require(bans.f2b_jails["sshd"] == 1 and bans.events_in_window["198.51.100.7"] == 1, "fail2ban bans")
            require(len(bans.proxy_notices) == 1 and "198.51.100.77" not in bans.ssh_failed, "notices and window bounds")
            text = render_report(a, bans, networks, lookups)
            require("MISMATCH" not in text and "SSH, FAIL2BAN" in text, "front-server report rendering")
            held = BanData(current={"2001:db8::1"})
            require(ban_tag("2001:0db8:0::1", held) == " [CURRENTLY BANNED]" and ban_tag("192.0.2.9", bans) == ""
                    and "198.51.100.7 [BAN EVENT]" in text and BAN_TAG_LEGEND in text, "banned sources are marked in the lists")
            require(site_from_host("[2001:db8::1]:443", end) == "2001:db8::1", "bracketed IPv6 host")
            for kind in ("processes", "threads"):
                with patch.multiple(sys.modules[__name__], WORKERS=3, PARALLEL_MIN_BYTES=0, PARALLEL_CHUNK_LINES=2,
                                    PARALLEL_MODE=kind):
                    c = analyze_window(window, lookups, networks, quiet=True, cutoff=end)
                same = (c.total, dict(c.disposition), evidence_counts(c), c.edge_answered, c.edge_forwarded,
                        dict(c.edge_conn_errors), c.wplogin_total, len(c.page_evidence), c.files_scanned)
                require(same == (a.total, dict(a.disposition), evidence_counts(a), a.edge_answered, a.edge_forwarded,
                                 dict(a.edge_conn_errors), a.wplogin_total, len(a.page_evidence), a.files_scanned),
                        f"worker {kind} give the same results")
            sample = Path(edge, "sample.log.gz")
            with gzip.open(sample, "wt", encoding="utf-8") as handle:
                handle.write("".join(f"line {i} caf\u00e9\n" for i in range(5000)))
            data = sample.read_bytes()
            Path(edge, "broken.log.gz").write_bytes(data[: len(data) // 2])
            for tool in ("igzip", "pigz"):
                if shutil.which(tool):
                    with patch.multiple(sys.modules[__name__], GZIP_TOOL=tool):
                        with open_log(str(sample)) as handle:
                            lines = list(handle)
                        broken: list[str] = []
                        failed = False
                        try:
                            with open_log(str(Path(edge, "broken.log.gz"))) as handle:
                                broken = list(handle)
                        except (OSError, EOFError):
                            failed = True
                    with gzip.open(sample, "rt", encoding="utf-8") as handle:
                        expected = list(handle)
                    require(lines == expected and failed and len(broken) < len(expected),
                            f"{tool}: same lines as Python's gzip; a damaged file is reported")
            sample.unlink()
            Path(edge, "broken.log.gz").unlink()
            old = Path(origin, "sites-access.log-20260910.gz")
            os.utime(old, (window.start.timestamp() - 3600, window.start.timestamp() - 3600))
            d = analyze_window(window, lookups, networks, quiet=True, cutoff=end)
            require(d.files_skipped == 1 and d.total == a.total - 1, "files last written before the period are skipped")
            require(a.origin_with_peer == 0 and "not in the origin log yet" in "\n".join(render_bypass_section(a)),
                    "origin lines without a connecting address")
            env = LogEnvelope("1.1.1.1", end, '"GET https://www.example.com/a/?b=1 HTTP/2.0" 404 0 "-" "x" https_in/<NOSRV> PR--',
                              "example.com")
            require(parse_record(env, "-", "front1-access.log", "edge")[0].target == "/a/?b=1", "HTTP/2 absolute form")
            peer_lines = [
                f'example.com 203.0.113.11 - - [{apache}] "POST //wp-login.php HTTP/1.1" 403 300 "-" "{browser}" 172.16.5.1',
                f'example.com 8.8.8.8 - - [{apache}] "GET /story/ HTTP/1.1" 200 900 "-" "{browser}" ::ffff:10.20.2.1',
                f'example.com 10.20.1.2 - - [{apache}] "POST /wp-login.php HTTP/1.1" 302 0 "-" "{browser}" 10.20.1.1',
            ]
            global _LOCAL_PEERS
            _LOCAL_PEERS = frozenset({"127.0.0.1", "::1"})
            b = Analysis(window)
            for raw in peer_lines:
                record = parse_record(extract_envelope(raw)[0], "-", "sites-access.log")[0]
                process_record(b, record, lookups, networks, owned_domains=set())
            require(b.origin_with_peer == 3 and b.bypass_total == 1 and b.bypass_peer["172.16.5.1"] == 1,
                    "requests that skipped the front servers")
            require(len(b.wplogin_accepted) == 1 and b.wplogin_accepted[0][1] == "10.20.1.2", "accepted logins")
            _LOCAL_PEERS = None
            require(not is_external_referrer("https://example.com/x", {"example.com"})
                    and not is_external_referrer("https://www.example.com/", {"example.com"})
                    and not is_external_referrer("https://blog.example.com/", {"example.com"})
                    and not is_external_referrer("http://192.168.1.1/", {"192.168.1.1"}),
                    "owned hosts and their subdomains are internal referrers")
            require(is_external_referrer("https://example.net/x", {"example.com"})
                    and is_external_referrer("https://evil-example.net/", {"example.com"})
                    and is_external_referrer("https://sub.example.co.uk/x", {"sub.example.com"})
                    and is_external_referrer("https://www.example.com.au/", {"example.co.uk"})
                    and is_external_referrer("https://other.example.co.uk/", {"example.com"})
                    and is_external_referrer("https://example.evil.net/", {"example.com"})
                    and is_external_referrer("https://notexample.com/", {"example.com"})
                    and is_external_referrer("http://192.168.1.9/", {"192.168.1.1"}),
                    "look-alike hosts under another ending are outside referrers")


def _self_test_parsing(window: TimeWindow, require) -> None:
    """Quoted fields, sign-ins, subdirectory multisites, wp-config strings, addresses."""
    stamp = f"{window.end - timedelta(hours=1):%d/%b/%Y:%H:%M:%S %z}"
    browser = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"

    def record(line: str, source: str = "origin") -> Optional[LogRecord]:
        envelope, _ = extract_envelope(line)
        return parse_record(envelope, "example.com", "front1-access.log", source)[0] if envelope else None

    escaped = record(f'example.com 192.0.2.1 - - [{stamp}] "GET /.env HTTP/1.1" 404 0 "a\\" 200 99 \\"b" "{browser}"')
    require(escaped is not None and escaped.status == 404 and escaped.target == "/.env",
            "escaped quotes stay inside their field")
    bare = record(f'example.com 192.0.2.1 - - [{stamp}] "GET /.env HTTP/1.1" 403 0 "a" 200 99 "b" "{browser}" '
                  f'https_in/<NOSRV> PR-- 0', "edge")
    require(bare is None, "bare quotes cannot shift the status of a front-server line")
    trailing = record(f'example.com 192.0.2.1 - - [{stamp}] "GET / HTTP/1.1" 200 5 "-" "ends with \\\\"')
    require(trailing is not None and trailing.ua == "ends with \\\\", "escaped backslash before a closing quote")

    a = Analysis(window)
    lookups, networks = manifest_from_payload(None), NetworkClassifier()
    for query in ("", "?action=lostpassword", "?action=postpass", "?action=login", "?redirect_to=%2F"):
        line = f'example.com 192.0.2.2 - - [{stamp}] "POST /wp-login.php{query} HTTP/1.1" 302 0 "-" "{browser}"'
        process_record(a, record(line), lookups, networks, set())
    require(a.wplogin_accepted_total == 3 and dict(a.wplogin_redirected_actions) == {"lostpassword": 1, "postpass": 1},
            "only sign-ins count as accepted logins")

    sub = manifest_from_payload({"sites": {
        "main": {"siteurl": "https://example.com", "attachments": ["2026/09/a.jpg"]},
        "sub": {"siteurl": "https://example.com/sub/", "base_path": "/sub/",
                "uploads_prefix": "/wp-content/uploads/sites/2/", "attachments": ["2026/09/photo.jpg"]}}})
    for path in ("/sub/wp-content/uploads/sites/2/2026/09/photo-300x200.jpg", "/wp-content/uploads/sites/2/2026/09/photo.jpg"):
        flags = classify_target("GET", path, "")
        require(classify_manifest_asset(flags, path, sub, "example.com")[0] == "LIBRARY_IMAGE"
                and sub.context_id("example.com", path) == sub.context_id("example.com", "/sub/story/"),
                f"subdirectory multisite upload {path}")
    require(classify_manifest_asset(classify_target("GET", "/sub/wp-content/uploads/2026/09/a.jpg", ""),
                                    "/sub/wp-content/uploads/2026/09/a.jpg", sub, "example.com")[0] == "NONMANIFEST_IMAGE",
            "a subsite cannot borrow the main site's attachments")

    with tempfile.TemporaryDirectory(prefix="wte-selftest-wp-") as folder:
        config = Path(folder) / "wp-config.php"
        config.write_text("<?php\ndefine('DB_NAME', 'wp');\ndefine('DB_USER', \"u\");\n"
                          "define('DB_PASSWORD', 'p\\'a\"ss\\\\');\n", encoding="utf-8")
        require(_read_wp_config(str(config))["DB_PASSWORD"] == 'p\'a"ss\\', "wp-config: PHP single-quoted escapes")
        config.write_text("<?php\ndefine('DB_NAME', 'wp');\ndefine('DB_USER', 'u');\n"
                          "define('DB_PASSWORD', \"pa$word\");\n", encoding="utf-8")
        try:
            _read_wp_config(str(config))
            refused = False
        except ValueError:
            refused = True
        require(refused, "wp-config: interpolated double-quoted value refused")

    require(_address_set("test", "2001:DB8::1, ::ffff:192.0.2.5 [2001:db8:0:0::2]", warn=False)
            == {"2001:db8::1", "192.0.2.5", "2001:db8::2"}, "address spellings normalised")

    checks = Analysis(window)
    for method in ("HEAD", "GET"):
        line = f'example.com 192.0.2.3 - - [{stamp}] "{method} / HTTP/1.1" 200 0 "-" "{browser}"'
        process_record(checks, record(line), lookups, networks, set())
    require(checks.disposition["HEAD_CHECK"] == 1 and checks.disposition["PAGE_CANDIDATE"] == 1
            and not checks.disposition["OTHER"], "a HEAD for a page has its own disposition")
    require(classify_target("GET", "/wp-admin/admin-ajax.php?action=x", "").category == "ADMIN"
            and classify_target("GET", "/wp-json/wp/v2/posts", "").category == "API"
            and classify_target("GET", "/robots.txt", "").category == "AUXILIARY", "admin-ajax is ADMIN, never AUXILIARY")

    from unittest.mock import patch
    command = shutil.which("true") or sys.executable  # any executable: only the budget is under test
    with patch.multiple(sys.modules[__name__], GEOIP_CMD=command, GEOIP_DB="", GEOIP_COMMAND_BUDGET=1, GEO_CACHE={},
                        _GEOIP_READER=None, _GEOIP_READER_TRIED=True, _GEOIP_COMMAND_CALLS=0, _GEOIP_SKIPPED=0):
        require(not geoip_coverage_notes() and geoip("192.0.2.10") != GEOIP_SKIPPED_LABEL
                and not geoip_coverage_notes(), "GeoIP lookups inside the command budget carry no note")
        require(geoip("192.0.2.11") == geoip("192.0.2.11") == GEOIP_SKIPPED_LABEL
                and len(geoip_coverage_notes()) == 1 and "1 further" in geoip_coverage_notes()[0],
                "GeoIP lookups past the command budget are counted once and reported")


def _self_test_threads(require) -> None:
    """Parser threads share no cache, and importing the module never reads the config file."""
    for function in (parse_apache_timestamp, _normal_site, _peer_address, classify_ua, classify_target):
        require(not hasattr(function.__wrapped__, "cache_info"), f"{function.__name__}: one cache layer")
    memos: list[int] = []

    def worker() -> None:
        _identity("https://example.com/")
        memos.append(id(_IDENTITY_MEMO.memo))
    _identity("https://example.com/")
    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()
    require(memos and memos[0] != id(_IDENTITY_MEMO.memo), "each thread keeps its own identity memo")

    with tempfile.TemporaryDirectory(prefix="wte-selftest-import-") as folder:
        os.chmod(folder, 0o700)
        conf = Path(folder) / "wte.conf"
        conf.write_text("WTE_EVIDENCE_SECONDS=60\n", encoding="utf-8")
        conf.chmod(0o600)
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import wp_traffic_evidence as w; "
                "before = w.EVIDENCE_SECONDS; w._load_config_file(sys.argv[2]); w.configure(); "
                "print(before, w.EVIDENCE_SECONDS)")
        env = {k: v for k, v in os.environ.items() if not k.startswith("WTE_")}
        env["WTE_CONFIG"] = str(conf)
        run = subprocess.run([sys.executable, "-I", "-c", code, os.path.dirname(os.path.abspath(__file__)), str(conf)],
                             capture_output=True, text=True, timeout=60, env=env, check=False)
        require(run.stdout.split() == ["120", "60"], f"config file read by the command, not on import ({run.stderr.strip()})")


def build_menu() -> str:
    return f"""
{'='*72}
       {PROGRAM} {RELEASE} - traffic analysis dashboard
{'='*72}
  1) Last 24 Hours Analysis
  2) Weekly Analysis (Last 7 Days)
  3) Monthly Analysis (Last 30 Days)
  4) Custom Date Range (UTC calendar days)
  5) Domain Traffic Map
  6) Security Overview
  7) Traffic Trend Comparison
  8) Bounded Page Evidence (/24 and /64 view)
  9) Client Correlations
  d) Document Request View
  f) Front Servers: refused requests, SSH, fail2ban
  b) Save Common-Snapshot Report Bundle
  m) Rebuild Media-Library Manifest
  s) Manifest Stats and Site Aliases
  n) Netblock Classifier Stats
  u) Update Cloud Netblocks
  w) Toggle Window Anchor (now: {WINDOW_ANCHOR})
  t) Run Built-in Self-Test
  0) Exit
"""


def pause() -> None:
    try:
        input("\nPress Enter to continue...")
    except (EOFError, KeyboardInterrupt):
        pass


def menu() -> None:
    while True:
        print(build_menu())
        try:
            choice = input("Select option: ").strip().lower()
            if choice == "0":
                return
            if choice in {"1", "2", "3"}:
                run_report({"1": "24h", "2": "weekly", "3": "monthly"}[choice])
            elif choice == "4":
                run_custom(input("Start date (DD/Mon/YYYY): "), input("End date (DD/Mon/YYYY): "))
            elif choice == "5":
                run_heatmap()
            elif choice == "6":
                run_security()
            elif choice == "7":
                run_trends()
            elif choice in {"8", "9", "d", "f"}:
                period = input("Period [24h/weekly/monthly] (weekly): ").strip() or "weekly"
                if period not in PERIOD_SPECS:
                    raise ValueError("invalid period")
                _run_window({"8": "verify", "9": "fleets", "d": "documents", "f": "front"}[choice],
                            period_window(period))
            elif choice == "b":
                run_trends(bundle=True)
            elif choice == "m":
                run_build_manifest(DOCROOTS_DEFAULT)
            elif choice == "s":
                run_manifest_stats()
            elif choice == "n":
                run_netblock_stats()
            elif choice == "u":
                run_update_netblocks()
            elif choice == "w":
                set_window_anchor("calendar" if WINDOW_ANCHOR == "sliding" else "sliding")
            elif choice == "t":
                run_self_test()
            else:
                continue
            pause()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        except (OSError, ValueError) as exc:
            print("ERROR: " + str(exc), file=sys.stderr)


def main() -> int:
    global AS_OF
    _load_config_file(os.environ.get("WTE_CONFIG", DEFAULT_CONFIG_FILE))
    configure()
    parser = argparse.ArgumentParser(prog=PROGRAM, description=f"{PROGRAM} {RELEASE}: read-only web-log traffic and security analysis")
    def runtime_args(p, *, root=False):
        p.add_argument("--anchor", choices=["sliding", "calendar"], default=WINDOW_ANCHOR if root else argparse.SUPPRESS)
        p.add_argument("--as-of", metavar="ISO8601", default=None if root else argparse.SUPPRESS,
                       help="UTC snapshot cutoff; freezes reporting end and evidence availability")
    runtime_args(parser, root=True)
    parser.add_argument("--version", action="version", version=RELEASE)
    parser.add_argument("--workers", metavar="N", default=None,
                        help="parsing workers (default: CPUs-1, at most 6; 1 = none). Same as WTE_WORKERS")
    parser.add_argument("--runtime-info", action="store_true",
                        help="print the Python build, CPU count and worker settings, then exit")
    sub = parser.add_subparsers(dest="cmd")
    for command in ("report", "verify", "heatmap", "security", "fleets", "documents", "front"):
        p = sub.add_parser(command)
        runtime_args(p)
        default = "24h" if command in ("security", "front") else "weekly"
        if command == "report":
            p.add_argument("period", choices=list(PERIOD_SPECS))
        else:
            p.add_argument("period", choices=list(PERIOD_SPECS), nargs="?", default=default)
        p.add_argument("--show-unparsed", type=int, default=0, metavar="N")
        p.add_argument("--json", default="", metavar="PATH", help="private JSON export; '-' emits JSON only")
        p.add_argument("--no-save", action="store_true", help="do not auto-save the text report")
    p = sub.add_parser("custom")
    runtime_args(p)
    p.add_argument("start")
    p.add_argument("end")
    p.add_argument("--show-unparsed", type=int, default=0)
    p.add_argument("--json", default="")
    p.add_argument("--no-save", action="store_true")
    for command in ("trends", "bundle"):
        p = sub.add_parser(command)
        runtime_args(p)
        p.add_argument("--json", default="")
    p = sub.add_parser("build-manifest")
    p.add_argument("--docroots", nargs="+", default=DOCROOTS_DEFAULT)
    p = sub.add_parser("update-netblocks")
    p.add_argument("--output", default="")
    for command in ("manifest-stats", "netblock-stats", "self-test"):
        sub.add_parser(command)
    args = parser.parse_args()
    global WORKERS
    if args.workers is not None:
        WORKERS = _default_workers(args.workers)
    if args.runtime_info:
        print(json.dumps(runtime_info(), indent=2))
        return 0
    try:
        set_window_anchor(args.anchor)
        AS_OF = parse_iso(args.as_of) if args.as_of else None
        if args.cmd is None:
            menu()
        elif args.cmd == "build-manifest":
            return 0 if run_build_manifest(args.docroots) else 1
        elif args.cmd == "update-netblocks":
            return 0 if run_update_netblocks(args.output) else 1
        elif args.cmd == "manifest-stats":
            run_manifest_stats()
        elif args.cmd == "netblock-stats":
            run_netblock_stats()
        elif args.cmd == "self-test":
            run_self_test()
        elif args.cmd in {"trends", "bundle"}:
            if args.cmd == "bundle" and args.json == "-":
                parser.error("bundle cannot combine file progress output with --json -; use trends --json -")
            run_trends(json_path=args.json, bundle=args.cmd == "bundle")
        else:
            window = custom_window(args.start, args.end) if args.cmd == "custom" else period_window(args.period)
            _run_window(args.cmd, window, show_unparsed=args.show_unparsed, json_path=args.json, no_save=args.no_save)
        return 0
    except (OSError, ValueError, AssertionError) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 1


def cli() -> None:
    """Console entry point (also used by the installed wp-traffic-evidence command)."""
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print(file=sys.stderr)
        raise SystemExit(130) from None
    except BrokenPipeError:
        with contextlib.suppress(OSError):
            sys.stdout.close()
        raise SystemExit(0) from None


if __name__ == "__main__":
    cli()
