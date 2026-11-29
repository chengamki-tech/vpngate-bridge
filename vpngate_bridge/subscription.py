"""Generate client links from an already authorized sing-box configuration."""
import base64
import re
import uuid
from urllib.parse import quote, urlencode

from .socks5 import is_exit_id, label_from_slug


def tag_exit_id(tag):
    """Return the exit id carried by a vless-/hy2- inbound tag, or None."""
    for prefix in ('vless-', 'hy2-'):
        if isinstance(tag, str) and tag.startswith(prefix):
            return tag[len(prefix):] or None
    return None


def subscription_hostname(hostname):
    try:
        host = hostname.encode('idna').decode('ascii').lower()
    except (AttributeError, UnicodeError) as exc:
        raise ValueError('invalid subscription hostname') from exc
    labels = host.split('.')
    if (len(host) > 253 or len(labels) < 2 or
            any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels)):
        raise ValueError('invalid subscription hostname')
    return host


def subscription(config, client_name, hostname):
    host = subscription_hostname(hostname)
    links, protocols = [], {}
    for inbound in config['inbounds']:
        kind, tag = inbound.get('type'), inbound.get('tag', '')
        if kind not in ('vless', 'hysteria2'):
            continue
        exit_id = tag_exit_id(tag)
        if exit_id is None or not is_exit_id(exit_id):
            raise ValueError('invalid exit inbound')
        label = label_from_slug(exit_id)
        users = [user for user in inbound.get('users', []) if user.get('name') == client_name]
        port = inbound.get('listen_port')
        if len(users) != 1 or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('client is not authorized for all inbounds')
        protocols.setdefault(exit_id, set())
        if kind in protocols[exit_id]:
            raise ValueError('duplicate inbound')
        protocols[exit_id].add(kind)
        if kind == 'vless':
            try:
                credential = str(uuid.UUID(users[0]['uuid']))
            except (KeyError, ValueError, TypeError, AttributeError) as exc:
                raise ValueError('invalid client UUID') from exc
            query = urlencode({'encryption': 'none', 'security': 'tls', 'type': 'ws', 'host': host, 'sni': host, 'path': '/ws'})
            links.append(f'vless://{credential}@{host}:{port}?{query}#{label}-VLESS')
        else:
            password = users[0].get('password')
            if not isinstance(password, str) or not password:
                raise ValueError('invalid client password')
            query = urlencode({'sni': host})
            links.append(f'hysteria2://{quote(password, safe="")}@{host}:{port}/?{query}#{label}-Hysteria2')
    if not links or any(kinds != {'vless', 'hysteria2'} for kinds in protocols.values()):
        raise ValueError('subscription requires both protocols per exit')
    return base64.b64encode(('\n'.join(links) + '\n').encode()).decode('ascii')
