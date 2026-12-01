"""Scan through disposable gateways and return measured winners only."""
import ipaddress
import logging
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace

from .docker_gateway import DirectGateway
from .probe import ClassificationError, ExitRejected, ProbeError, probe
from .selection import choose, score, score_with_longevity

_PROTO_RE = re.compile(r'(?im)^\s*proto\s+(udp|tcp(?:-client)?)\b')
_REMOTE_RE = re.compile(r'(?im)^\s*remote\s+(\S+)\s+(\d+)\b')


def _parse_tcp_target(config):
    proto_match = _PROTO_RE.search(config)
    remote_match = _REMOTE_RE.search(config)
    if proto_match is None or remote_match is None:
        return None
    if not proto_match.group(1).lower().startswith('tcp'):
        return None
    port_str = remote_match.group(2)
    if not port_str.isdigit() or not 1 <= int(port_str) <= 65535:
        return None
    return remote_match.group(1), int(port_str)


def _tcp_connect(host, port, timeout):
    with socket.create_connection((host, port), timeout=timeout):
        return True


def prescreen_tcp(candidates, *, timeout=3.0, max_workers=16, stop_event=None, connector=None):
    """Concurrently drop unreachable TCP OpenVPN configs before slow Docker probes."""
    if not candidates:
        return []
    connect = _tcp_connect if connector is None else connector
    parsed = []
    targets = set()
    for candidate in candidates:
        configs = (candidate.config, *getattr(candidate, 'alt_configs', ()))
        items = [(cfg, _parse_tcp_target(cfg)) for cfg in configs]
        parsed.append((candidate, items))
        for _, target in items:
            if target is not None:
                targets.add(target)
    if not targets:
        return list(candidates)

    reachable = {}

    def check(target):
        if stop_event is not None and stop_event.is_set():
            return False
        host, port = target
        try:
            connect(host, port, timeout)
            return True
        except OSError:
            return False

    workers = min(max_workers, len(targets))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(check, target): target for target in sorted(targets)}
        for future in as_completed(futures):
            target = futures[future]
            try:
                reachable[target] = bool(future.result())
            except Exception:
                reachable[target] = False
            if stop_event is not None and stop_event.is_set():
                return []

    verified_list = []
    unverified_list = []
    for candidate, items in parsed:
        kept = []
        has_verified_tcp = False
        for cfg, target in items:
            if target is None:
                kept.append(cfg)
            elif reachable.get(target, False):
                kept.append(cfg)
                has_verified_tcp = True
        if not kept:
            logging.info('candidate %s (%s) skipped: TCP OpenVPN port unreachable', candidate.ip, candidate.country)
            continue
        if len(kept) == 1 and kept[0] == candidate.config and not getattr(candidate, 'alt_configs', ()):
            updated = candidate
        elif kept == [candidate.config, *getattr(candidate, 'alt_configs', ())]:
            updated = candidate
        else:
            updated = replace(candidate, config=kept[0], alt_configs=tuple(kept[1:]))
        if has_verified_tcp:
            verified_list.append(updated)
        else:
            unverified_list.append(updated)
    return verified_list + unverified_list


def filter_countries(grouped, countries):
    """Keep only the requested country groups; no request keeps everything."""
    if not countries:
        return dict(grouped)
    allowed = {code.strip().upper() for code in countries if code.strip()}
    if not allowed or any(not re.fullmatch(r'[A-Z]{2}', code) for code in allowed):
        raise ValueError('invalid country filter')
    return {code: candidates for code, candidates in grouped.items() if code in allowed}


def scan(grouped, gateways, api_key, blocked, max_countries, *, exclude_exits=(), blacklist=None, now=None, stop_event=None):
    if type(max_countries) is not int or max_countries < 1:
        raise ValueError('max_countries must be positive')
    ranked = scan_ranked(grouped, gateways, api_key, blocked, exclude_exits=exclude_exits,
                         blacklist=blacklist, now=now, stop_event=stop_event)
    sources = {id(result): candidate for candidate, result in ranked}
    winners = choose([result for _, result in ranked], ())
    ordered = sorted(winners.items(), key=lambda item: (-score(item[1]), item[0]))[:max_countries]
    return {country: (sources[id(result)], result) for country, result in ordered}


def _finalise(pairs, source_ips, networks, stop_event=None):
    """Drop results whose source or exit IP fell in a blocked network; sort by score."""
    if stop_event is not None and stop_event.is_set():
        return []
    kept = [(source, result) for source, result in pairs
            if not any(ipaddress.ip_address(address) in network for network in networks
                       for address in (source_ips[id(result)], result.exit_ip))]
    kept.sort(key=lambda item: (-score(item[1]), item[1].expected_country, item[1].exit_ip))
    return kept


def scan_ranked(grouped, gateways, api_key, blocked, *, exclude_exits=(), blacklist=None, now=None, stop_event=None, prescreen=True):
    """Keep qualified runners-up so a stale scan winner does not abort activation."""
    if now is None:
        now = time.time()
    blocked = set(blocked)
    if blacklist is not None:
        blocked.update(blacklist.active(now))
    networks = [ipaddress.ip_network(item) for item in blocked]

    def reject(candidate):
        address = ipaddress.ip_address(candidate.ip)
        network = ipaddress.ip_network(f'{address}/{24 if address.version == 4 else 64}', strict=False)
        if blacklist is not None:
            blacklist.add(candidate.ip, 'candidate failed eligibility probe', now)
        blocked.add(str(network))
        networks.append(network)

    excluded = {str(ipaddress.ip_address(ip)) for ip in exclude_exits}
    results, sources = [], {}
    for country, candidates in sorted(grouped.items()):
        eligible = []
        for candidate in candidates:
            if candidate.country != country:
                raise ValueError('candidate country does not match group')
            address = ipaddress.ip_address(candidate.ip)
            if not any(address in network for network in networks):
                eligible.append(candidate)
        if prescreen:
            eligible = prescreen_tcp(eligible, stop_event=stop_event)
        for candidate in eligible:
            if stop_event is not None and stop_event.is_set():
                return []
            address = ipaddress.ip_address(candidate.ip)
            if any(address in network for network in networks):
                continue
            alts = getattr(candidate, 'alt_configs', ())
            configs = [candidate.config, *alts]
            accepted = None
            classification_failed = False
            for idx, cfg in enumerate(configs):
                if stop_event is not None and stop_event.is_set():
                    return []
                probe_candidate = candidate if (idx == 0 and not alts) else replace(candidate, config=cfg, alt_configs=())
                try:
                    with gateways.open(probe_candidate) as proxy:
                        result = probe(probe_candidate.country, probe_candidate.uptime_ms, proxy, api_key)
                except ProbeError as exc:
                    if stop_event is not None and stop_event.is_set():
                        return []
                    logging.info('candidate in %s rejected: %s', country, exc)
                    if isinstance(exc, ClassificationError):
                        classification_failed = True
                        break
                    continue
                if result.expected_country != country or score(result) is None:
                    continue
                accepted = (probe_candidate, result)
                break
            if accepted is None:
                if not classification_failed:
                    reject(candidate)
                continue
            winning_candidate, result = accepted
            if result.exit_ip in excluded:
                continue
            results.append(result)
            sources[id(result)] = winning_candidate
    # A later failure invalidates earlier results from the same relay subnet too.
    pairs = [(sources[id(result)], result) for result in results]
    source_ips = {id(result): sources[id(result)].ip for result in results}
    return _finalise(pairs, source_ips, networks, stop_event=stop_event)


def scan_socks5(exits, api_key, blocked, *, exclude_exits=(), blacklist=None, now=None,
                stop_event=None, ledger=None, require_proven=False, min_rounds=3):
    """Probe static SOCKS5 exits; rank with longevity ledger when provided."""
    if now is None:
        now = time.time()
    blocked = set(blocked)
    if blacklist is not None:
        blocked.update(blacklist.active(now))
    networks = [ipaddress.ip_network(item) for item in blocked]

    def reject(exit):
        if not exit.hint_exit_ip:
            return
        address = ipaddress.ip_address(exit.hint_exit_ip)
        network = ipaddress.ip_network(f'{address}/{24 if address.version == 4 else 64}', strict=False)
        if blacklist is not None:
            blacklist.add(exit.hint_exit_ip, 'SOCKS5 exit failed eligibility probe', now)
        blocked.add(str(network))
        networks.append(network)

    excluded = {str(ipaddress.ip_address(ip)) for ip in exclude_exits}
    gateway = DirectGateway()
    pairs, source_ips = [], {}
    for exit in exits:
        if stop_event is not None and stop_event.is_set():
            return []
        if exit.hint_exit_ip:
            address = ipaddress.ip_address(exit.hint_exit_ip)
            if any(address in network for network in networks):
                continue
            if ledger is not None and ledger.is_stale_cold_candidate(exit.hint_exit_ip, exit.exit_id):
                continue
        try:
            with gateway.open(exit) as proxy:
                kwargs = {'proxy_auth': (exit.username, exit.password)}
                scheme = getattr(exit, 'proxy_scheme', 'socks5h')
                if scheme != 'socks5h':
                    kwargs['proxy_scheme'] = scheme
                result = probe(exit.country, 0, proxy, api_key, **kwargs)
        except ProbeError as exc:
            if stop_event is not None and stop_event.is_set():
                return []
            logging.info('SOCKS5 exit %s rejected: %s', exit.exit_id, exc)
            # Only an ineligible exit condemns its /24 for a day. A connection or
            # speed-test failure is usually the proxy being briefly down; it is
            # retried on the next scan instead of blacklisting good neighbours.
            if isinstance(exc, ExitRejected):
                reject(exit)
            continue
        if result.expected_country != exit.country or score(result) is None:
            reject(exit)
            continue
        if result.exit_ip in excluded:
            continue
        if ledger is not None:
            ledger.record_alive(
                result.exit_ip, exit.exit_id, kind='socks5', country=exit.country,
                now=now, region=getattr(exit, 'region', ''), city=getattr(exit, 'city', ''),
                increment_round=True,
            )
            if require_proven and not ledger.is_proven(result.exit_ip, exit.exit_id, min_rounds=min_rounds):
                continue
        pairs.append((exit, result))
        source_ips[id(result)] = exit.hint_exit_ip or result.exit_ip
    # A later failure invalidates earlier results from the same exit subnet too.
    kept = _finalise(pairs, source_ips, networks, stop_event=stop_event)
    if ledger is not None:
        kept.sort(key=lambda item: (
            -(score_with_longevity(item[1], ledger.get(item[1].exit_ip, item[0].exit_id), now=now) or 0.0),
            sum(item[1].latencies_ms) / 3,
            item[1].expected_country,
            item[1].exit_ip,
        ))
    return kept
