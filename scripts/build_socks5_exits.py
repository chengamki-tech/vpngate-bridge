"""Convert a ur.io pool export (JSONL) into the service's SOCKS5 exits config.

Usage: python3 scripts/build_socks5_exits.py --input us-pool.jsonl --output socks5-exits.json

Records are kept only when they carry a usable socks5h proxy URL and a
global exit IP. Cloud-ASN records (Akamai/Microsoft/Amazon) are dropped:
they are not residential exits. Region is normalised to the 2-letter state
code and city to its slug, so the exit id (us-<state>-<city>-<nn>) and the
stored region/city always agree. Exits are ordered by latency, fastest
first, and a duplicate exit IP or proxy URL keeps only its fastest record.

Proxy URLs and exit IPs are credentials: they are never printed, logged,
or included in the summary counts below.
"""
import argparse
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vpngate_bridge.socks5 import parse_exit_proxy_url  # noqa: E402

CLOUD_ASN_MARKERS = ('akamai', 'microsoft', 'amazon')

STATE_CODES = {
    'Alabama': 'AL', 'Alaska': 'AK', 'Arizona': 'AZ', 'Arkansas': 'AR',
    'California': 'CA', 'Colorado': 'CO', 'Connecticut': 'CT', 'Delaware': 'DE',
    'District of Columbia': 'DC', 'Florida': 'FL', 'Georgia': 'GA', 'Hawaii': 'HI',
    'Idaho': 'ID', 'Illinois': 'IL', 'Indiana': 'IN', 'Iowa': 'IA', 'Kansas': 'KS',
    'Kentucky': 'KY', 'Louisiana': 'LA', 'Maine': 'ME', 'Maryland': 'MD',
    'Massachusetts': 'MA', 'Michigan': 'MI', 'Minnesota': 'MN', 'Mississippi': 'MS',
    'Missouri': 'MO', 'Montana': 'MT', 'Nebraska': 'NE', 'Nevada': 'NV',
    'New Hampshire': 'NH', 'New Jersey': 'NJ', 'New Mexico': 'NM', 'New York': 'NY',
    'North Carolina': 'NC', 'North Dakota': 'ND', 'Ohio': 'OH', 'Oklahoma': 'OK',
    'Oregon': 'OR', 'Pennsylvania': 'PA', 'Rhode Island': 'RI',
    'South Carolina': 'SC', 'South Dakota': 'SD', 'Tennessee': 'TN', 'Texas': 'TX',
    'Utah': 'UT', 'Vermont': 'VT', 'Virginia': 'VA', 'Washington': 'WA',
    'West Virginia': 'WV', 'Wisconsin': 'WI', 'Wyoming': 'WY',
}


def slugify_city(city):
    slug = re.sub(r'[^a-z0-9]+', '-', str(city).lower()).strip('-')
    return re.sub(r'-+', '-', slug)


def state_code(region):
    region = str(region).strip()
    if re.fullmatch(r'[A-Z]{2}', region):
        return region
    return STATE_CODES.get(region)


def _pick_proxy_url(record, protocol):
    if protocol == 'socks5':
        return record.get('socks_proxy_url') or ''
    if protocol == 'https':
        return record.get('https_proxy_url') or ''
    return record.get('socks_proxy_url') or record.get('https_proxy_url') or ''


def build_exits(records, *, protocol='socks5'):
    """Return (exits, stats) for pool records; exits are latency-ordered."""
    if protocol not in ('socks5', 'https', 'auto'):
        raise ValueError('protocol must be socks5, https or auto')
    stats = {'read': 0, 'kept': 0, 'cloud_asn': 0, 'invalid': 0, 'duplicate': 0}
    candidates = []
    for record in records:
        stats['read'] += 1
        if not isinstance(record, dict):
            stats['invalid'] += 1
            continue
        if any(marker in str(record.get('asn_org') or '').lower() for marker in CLOUD_ASN_MARKERS):
            stats['cloud_asn'] += 1
            continue
        url = _pick_proxy_url(record, protocol)
        try:
            parse_exit_proxy_url(url)
        except ValueError:
            stats['invalid'] += 1
            continue
        try:
            address = ipaddress.ip_address(record.get('exit_ip') or '')
            if not address.is_global:
                raise ValueError('exit IP is not global')
        except ValueError:
            stats['invalid'] += 1
            continue
        code = state_code(record.get('region') or '')
        city = slugify_city(record.get('city') or '')
        if code is None or not city:
            stats['invalid'] += 1
            continue
        latency = record.get('latency_ms')
        if type(latency) not in (int, float) or latency != latency or latency < 0:
            latency = float('inf')
        candidates.append((latency, code, city, url, str(address)))
    candidates.sort(key=lambda item: item[0])
    seen_ips, seen_urls, counters = set(), set(), {}
    exits = []
    for _, code, city, url, exit_ip in candidates:
        if exit_ip in seen_ips or url in seen_urls:
            stats['duplicate'] += 1
            continue
        seen_ips.add(exit_ip)
        seen_urls.add(url)
        key = (code, city)
        counters[key] = counters.get(key, 0) + 1
        exits.append({'id': f'us-{code.lower()}-{city}-{counters[key]:02d}',
                      'country': 'US', 'region': code, 'city': city,
                      'proxy_url': url, 'hint_exit_ip': exit_ip})
    stats['kept'] = len(exits)
    return exits, stats


def main(argv=None):
    parser = argparse.ArgumentParser(description='Build a SOCKS5/HTTPS exits config from a ur.io pool export')
    parser.add_argument('--input', required=True, type=Path, help='pool JSONL file, one proxy record per line')
    parser.add_argument('--output', required=True, type=Path, help='0600 JSON config file to write')
    parser.add_argument('--protocol', choices=('socks5', 'https', 'auto'), default='socks5',
                        help='proxy URL field to extract (default: socks5)')
    args = parser.parse_args(argv)
    records = []
    with args.input.open() as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    exits, stats = build_exits(records, protocol=args.protocol)
    descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, 'w') as output:
        output.write(json.dumps(exits, indent=2) + '\n')
    os.chmod(args.output, 0o600)
    print(f"read {stats['read']} pool records; kept {stats['kept']} exits; "
          f"dropped {stats['cloud_asn']} cloud-ASN, {stats['invalid']} invalid, "
          f"{stats['duplicate']} duplicate")
    return 0


if __name__ == '__main__':
    sys.exit(main())
