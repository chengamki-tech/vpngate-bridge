"""Scan through disposable gateways and return measured winners only."""
import ipaddress
import logging
import re
import time

from .docker_gateway import DirectGateway
from .probe import ClassificationError, ProbeError, probe
from .selection import choose, score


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


def scan_ranked(grouped, gateways, api_key, blocked, *, exclude_exits=(), blacklist=None, now=None, stop_event=None):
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
        for candidate in candidates:
            if stop_event is not None and stop_event.is_set():
                return []
            if candidate.country != country:
                raise ValueError('candidate country does not match group')
            address = ipaddress.ip_address(candidate.ip)
            if any(address in network for network in networks):
                continue
            try:
                with gateways.open(candidate) as proxy:
                    result = probe(candidate.country, candidate.uptime_ms, proxy, api_key)
            except ProbeError as exc:
                if stop_event is not None and stop_event.is_set():
                    return []
                logging.info('candidate in %s rejected: %s', country, exc)
                if not isinstance(exc, ClassificationError):
                    reject(candidate)
                continue
            if result.expected_country != country or score(result) is None:
                reject(candidate)
                continue
            if result.exit_ip in excluded:
                continue
            results.append(result)
            sources[id(result)] = candidate
    # A later failure invalidates earlier results from the same relay subnet too.
    pairs = [(sources[id(result)], result) for result in results]
    source_ips = {id(result): sources[id(result)].ip for result in results}
    return _finalise(pairs, source_ips, networks, stop_event=stop_event)


def scan_socks5(exits, api_key, blocked, *, exclude_exits=(), blacklist=None, now=None, stop_event=None):
    """Probe static SOCKS5 exits; uptime is always zero because no feed reports it."""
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
        try:
            with gateway.open(exit) as proxy:
                result = probe(exit.country, 0, proxy, api_key,
                               proxy_auth=(exit.username, exit.password))
        except ProbeError as exc:
            if stop_event is not None and stop_event.is_set():
                return []
            logging.info('SOCKS5 exit %s rejected: %s', exit.exit_id, exc)
            if not isinstance(exc, ClassificationError):
                reject(exit)
            continue
        if result.expected_country != exit.country or score(result) is None:
            reject(exit)
            continue
        if result.exit_ip in excluded:
            continue
        pairs.append((exit, result))
        source_ips[id(result)] = exit.hint_exit_ip or result.exit_ip
    # A later failure invalidates earlier results from the same exit subnet too.
    return _finalise(pairs, source_ips, networks, stop_event=stop_event)
