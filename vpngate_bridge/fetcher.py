"""Fetch VPNGate's public OpenVPN candidates with mirror failover and dual-protocol extraction."""
import base64
import binascii
import csv
import html
import io
import ipaddress
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from dataclasses import dataclass, replace
from typing import Dict, Iterable, List, Optional, Tuple

from . import __version__

PRIMARY_ORIGIN = "https://www.vpngate.net"
API = PRIMARY_ORIGIN + "/api/iphone/"
# Known public mirrors listed on vpngate.net/cn/sites.aspx; used when
# www.vpngate.net itself is unreachable and sites.aspx cannot be fetched.
FALLBACK_MIRRORS = (
    "http://150.40.105.3:24869",
    "http://150.40.105.4:48555",
    "http://133.18.161.231:45457",
    "http://153.221.144.97:14157",
    "http://178.32.222.148:18609",
)
MAX_RESPONSE = 32 * 1024 * 1024
MAX_HTML_RESPONSE = 4 * 1024 * 1024
MAX_CONFIG = 256 * 1024
USER_AGENT = f"vpngate-bridge/{__version__}"

_PROTO_RE = re.compile(r"(?im)^(\s*proto\s+)(udp|tcp(?:-client)?)\b.*$")
_REMOTE_RE = re.compile(r"(?im)^(\s*remote\s+)(\S+)\s+(\d+)\b.*$")
_DO_OPENVPN_RE = re.compile(r"do_openvpn\.aspx\?([^'\"\s<>]+)")
_SITE_MIRROR_RE = re.compile(r"""href=['"](https?://[^'"\s<>]+?)/(?:cn|en)/['"]""")


@dataclass(frozen=True)
class Candidate:
    ip: str
    country: str
    uptime_ms: int
    advertised_speed_bps: int
    config: str
    alt_configs: Tuple[str, ...] = ()


def _normalize_origin(url: str, *, allow_private: bool = False) -> Optional[str]:
    if not isinstance(url, str):
        return None
    text = url.strip()
    if not text:
        return None
    try:
        parts = urllib.parse.urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if parts.username or parts.password or parts.query or parts.fragment:
        return None
    host = parts.hostname.lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if host == "localhost" and not allow_private:
            return None
    else:
        if not address.is_global and not allow_private:
            return None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return f"{parts.scheme}://{netloc}"


def parse_sites_mirrors(html_text: str) -> List[str]:
    """Extract mirror base URLs from VPNGate's sites.aspx page."""
    seen = set()
    mirrors = []
    for raw in _SITE_MIRROR_RE.findall(html_text):
        origin = _normalize_origin(html.unescape(raw))
        if origin and origin != PRIMARY_ORIGIN and origin not in seen:
            seen.add(origin)
            mirrors.append(origin)
    return mirrors


def parse_dual_proto_html(html_text: str) -> Dict[str, Tuple[Optional[int], Optional[int]]]:
    """Parse server IP -> (tcp_port, udp_port) from VPNGate /cn/ HTML links."""
    ports: Dict[str, Tuple[Optional[int], Optional[int]]] = {}
    for raw_query in _DO_OPENVPN_RE.findall(html_text):
        query = urllib.parse.parse_qs(html.unescape(raw_query), keep_blank_values=False)
        ip_raw = (query.get("ip") or [""])[0].strip()
        try:
            ip = str(ipaddress.ip_address(ip_raw))
        except ValueError:
            continue
        tcp_port = _parse_port((query.get("tcp") or ["0"])[0])
        udp_port = _parse_port((query.get("udp") or ["0"])[0])
        if tcp_port is None and udp_port is None:
            continue
        prev_tcp, prev_udp = ports.get(ip, (None, None))
        ports[ip] = (tcp_port or prev_tcp, udp_port or prev_udp)
    return ports


def _parse_port(value: str) -> Optional[int]:
    if not isinstance(value, str) or not value.isdigit():
        return None
    port = int(value)
    return port if 1 <= port <= 65535 else None


def with_protocol(config: str, server_ip: str, proto: str, port: int) -> str:
    """Return a copy of an OpenVPN config switched to the given protocol and port."""
    if proto not in ("tcp", "tcp-client", "udp"):
        raise ValueError("unsupported protocol")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid port")
    ip = str(ipaddress.ip_address(server_ip))
    target_proto = "tcp" if proto == "tcp-client" else proto
    proto_count = 0
    remote_count = 0
    lines = []
    for raw in config.splitlines():
        if _PROTO_RE.match(raw):
            lines.append(f"proto {target_proto}")
            proto_count += 1
        elif _REMOTE_RE.match(raw):
            lines.append(f"remote {ip} {port}")
            remote_count += 1
        else:
            lines.append(raw)
    if proto_count != 1 or remote_count != 1:
        raise ValueError("config must contain exactly one proto and one remote directive")
    suffix = "\n" if config.endswith("\n") else ""
    return "\n".join(lines) + suffix


def enrich_dual_protocol(
    grouped: Dict[str, List[Candidate]],
    html_text: str,
) -> Dict[str, List[Candidate]]:
    """Attach alternate TCP/UDP OpenVPN configs extracted from VPNGate web table."""
    ports_by_ip = parse_dual_proto_html(html_text)
    if not ports_by_ip:
        return grouped
    enriched: Dict[str, List[Candidate]] = {}
    for country, candidates in grouped.items():
        updated = []
        for candidate in candidates:
            pair = ports_by_ip.get(candidate.ip)
            if pair is None:
                updated.append(candidate)
                continue
            tcp_port, udp_port = pair
            match = _PROTO_RE.search(candidate.config)
            current_proto = match.group(2).lower() if match else ""
            alts = list(candidate.alt_configs)
            targets = []
            if current_proto.startswith("tcp") and udp_port is not None:
                targets.append(("udp", udp_port))
            elif current_proto == "udp" and tcp_port is not None:
                targets.append(("tcp", tcp_port))
            for alt_proto, alt_port in targets:
                try:
                    alt_cfg = with_protocol(candidate.config, candidate.ip, alt_proto, alt_port)
                except ValueError:
                    continue
                if alt_cfg != candidate.config and alt_cfg not in alts:
                    alts.append(alt_cfg)
            updated.append(replace(candidate, alt_configs=tuple(alts)))
        enriched[country] = updated
    return enriched


def parse_csv(data: str) -> Dict[str, List[Candidate]]:
    lines = data.splitlines()
    header = next((i for i, line in enumerate(lines) if line.startswith("#HostName,")), None)
    if header is None:
        raise ValueError("VPNGate CSV header missing")
    lines[header] = lines[header][1:]
    grouped = defaultdict(list)
    for row in csv.DictReader(io.StringIO("\n".join(lines[header:]))):
        try:
            ip = str(ipaddress.ip_address(row["IP"]))
            country = row["CountryShort"].upper()
            if not re.fullmatch(r"[A-Z]{2}", country):
                continue
            uptime = int(row["Uptime"])
            speed = int(row["Speed"])
            if uptime < 0 or speed < 0:
                continue
            raw = base64.b64decode(row["OpenVPN_ConfigData_Base64"], validate=True)
            if not raw or len(raw) > MAX_CONFIG:
                continue
            config = raw.decode("utf-8-sig")
            if "\x00" in config or not re.search(r"(?im)^\s*remote\s+\S+", config):
                continue
        except (KeyError, ValueError, TypeError, UnicodeError, binascii.Error):
            continue
        grouped[country].append(Candidate(ip, country, uptime, speed, config))
    return dict(grouped)


def _read_url(url: str, *, timeout: int, max_bytes: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = response.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("VPNGate response exceeds size limit")
    return data


def _build_origins(mirrors: Optional[Iterable[str]]) -> List[str]:
    if mirrors is not None:
        origins = []
        for item in mirrors:
            origin = _normalize_origin(item, allow_private=True)
            if origin and origin not in origins:
                origins.append(origin)
        if not origins:
            raise ValueError("no valid VPNGate mirror URLs configured")
        return origins
    origins = [PRIMARY_ORIGIN]
    env_mirrors = os.environ.get("VGB_VPNGATE_MIRRORS", "")
    for item in env_mirrors.split(","):
        origin = _normalize_origin(item)
        if origin and origin not in origins:
            origins.append(origin)
    for item in FALLBACK_MIRRORS:
        if item not in origins:
            origins.append(item)
    return origins


def fetch(
    *,
    mirrors: Optional[Iterable[str]] = None,
    timeout: int = 10,
    include_dual_proto: bool = True,
) -> Dict[str, List[Candidate]]:
    queue = _build_origins(mirrors)
    tried = set()
    discovered_sites = False
    last_error: Optional[Exception] = None

    while queue:
        origin = queue.pop(0)
        if origin in tried:
            continue
        tried.add(origin)
        try:
            payload = _read_url(origin + "/api/iphone/", timeout=timeout, max_bytes=MAX_RESPONSE)
            grouped = parse_csv(payload.decode("utf-8-sig"))
        except (OSError, urllib.error.URLError, ValueError, UnicodeError) as exc:
            last_error = exc
            logging.warning("VPNGate feed %s failed (%s); trying fallback", origin, type(exc).__name__)
            if mirrors is None and not discovered_sites:
                discovered_sites = True
                try:
                    sites_html = _read_url(
                        PRIMARY_ORIGIN + "/cn/sites.aspx",
                        timeout=min(timeout, 5),
                        max_bytes=MAX_HTML_RESPONSE,
                    ).decode("utf-8", "replace")
                    for found in reversed(parse_sites_mirrors(sites_html)):
                        if found not in tried and found not in queue:
                            queue.insert(0, found)
                except (OSError, urllib.error.URLError, ValueError, UnicodeError):
                    pass
            continue

        if include_dual_proto:
            try:
                page = _read_url(
                    origin + "/cn/",
                    timeout=min(timeout, 10),
                    max_bytes=MAX_HTML_RESPONSE,
                ).decode("utf-8", "replace")
                grouped = enrich_dual_protocol(grouped, page)
            except (OSError, urllib.error.URLError, ValueError, UnicodeError) as exc:
                logging.debug("VPNGate dual-protocol enrichment skipped for %s: %s", origin, exc)
        return grouped

    assert last_error is not None
    raise last_error
