"""Print the public HTTPS subscription URL of every client.

access.json holds bearer paths only while the service is ready; this joins
them with the public hostname. The output is a secret: anyone holding a
URL can use that client's quota.
"""
import argparse
import json
import sys
from pathlib import Path


def subscription_urls(access, origin=None):
    if access.get('status') != 'ready':
        raise ValueError('service is not ready')
    origin = (origin or 'https://' + access['hostname']).rstrip('/')
    return {name: origin + path for name, path in sorted(access['subscriptions'].items())}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Print client subscription URLs (secret)')
    parser.add_argument('--state-dir', type=Path, default=Path('/var/lib/vpngate-bridge'))
    parser.add_argument('--origin', help='public origin, default https://<hostname>')
    args = parser.parse_args(argv)
    path = args.state_dir / 'access.json'
    try:
        urls = subscription_urls(json.loads(path.read_text()), args.origin)
    except FileNotFoundError:
        print('not ready yet: the first scan can take several minutes '
              '(follow it with "vgb logs"); a roster change also briefly hides links', file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'cannot read {path}: {type(exc).__name__}', file=sys.stderr)
        return 1
    if not urls:
        print('service is ready but the panel has no active client; add one with "vgb add-user NAME"',
              file=sys.stderr)
        return 1
    for name, url in urls.items():
        print(f'{name}\t{url}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
