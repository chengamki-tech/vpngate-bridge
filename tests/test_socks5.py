import json
import os
import tempfile
import unittest
from pathlib import Path
from vpngate_bridge.socks5 import (
    SocksExit,
    is_exit_id,
    is_hostname,
    label_from_slug,
    load_exits,
    parse_exit_proxy_url,
    parse_proxy_url,
)


def write_config(directory, records, mode=0o600):
    path = Path(directory) / 'socks5-exits.json'
    path.write_text(json.dumps(records))
    os.chmod(path, mode)
    return path


def record(exit_id='us-wa-tukwila-01', proxy_url='socks5h://user:pass@proxy.example.com:1080', **overrides):
    value = {'id': exit_id, 'country': 'US', 'region': 'Washington', 'city': 'Tukwila',
             'proxy_url': proxy_url, 'hint_exit_ip': '8.8.4.4'}
    value.update(overrides)
    return value


class Socks5Tests(unittest.TestCase):
    def test_exit_id_and_label_grammar(self):
        self.assertTrue(is_exit_id('US'))
        self.assertTrue(is_exit_id('us-wa-tukwila-01'))
        self.assertTrue(is_exit_id('us-ca-los-angeles-01'))
        for bad in ('USA', 'us_', 'US-wa', 'us--wa', '', '-us', 'us-', None, 42):
            self.assertFalse(is_exit_id(bad))
        self.assertEqual(label_from_slug('US'), 'US')
        self.assertEqual(label_from_slug('us-wa-tukwila-01'), 'US-WA-Tukwila-01')
        self.assertEqual(label_from_slug('us-ca-los-angeles-01'), 'US-CA-Los-Angeles-01')
        with self.assertRaises(ValueError):
            label_from_slug('USA')
        self.assertTrue(is_hostname('proxy.example.com'))
        self.assertTrue(is_hostname('localhost'))
        self.assertFalse(is_hostname('bad host'))
        self.assertFalse(is_hostname(''))
        self.assertFalse(is_hostname('a' * 64 + '.example.com'))

    def test_parse_proxy_url_requires_socks5h_and_credentials(self):
        self.assertEqual(parse_proxy_url('socks5h://user:pass@proxy.example.com:1080'),
                         ('proxy.example.com', 1080, 'user', 'pass'))
        self.assertEqual(parse_proxy_url('socks5h://user:p%40ss@203.0.113.10:1080'),
                         ('203.0.113.10', 1080, 'user', 'p@ss'))
        for bad in ('socks5://user:pass@proxy.example.com:1080',
                    'https://user:pass@proxy.example.com:1080',
                    'socks5h://proxy.example.com:1080',
                    'socks5h://user:@proxy.example.com:1080',
                    'socks5h://:pass@proxy.example.com:1080',
                    'socks5h://user:pass@proxy.example.com',
                    'socks5h://user:pass@proxy.example.com:0',
                    'socks5h://user:pass@proxy.example.com:65536',
                    'socks5h://user:pass@proxy.example.com:1080/path',
                    'socks5h://user:pass@proxy.example.com:1080?x=1',
                    '', None):
            with self.subTest(url=bad), self.assertRaises(ValueError):
                parse_proxy_url(bad)

    def test_load_exits_validates_records_and_rejects_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory, [record(), record('us-or-portland-01',
                                'socks5h://user:pass@proxy2.example.com:1080', city='Portland',
                                region='Oregon', hint_exit_ip='1.0.0.1')])
            exits = load_exits(path)
            self.assertEqual([e.exit_id for e in exits], ['us-wa-tukwila-01', 'us-or-portland-01'])
            self.assertEqual(exits[0].proxy_host, 'proxy.example.com')
            self.assertEqual(exits[0].proxy_port, 1080)
            self.assertEqual(exits[0].hint_exit_ip, '8.8.4.4')
            self.assertIsInstance(exits[0], SocksExit)
            for bad in ([record(), record()],  # duplicate id
                        [record(), record('us-or-portland-01', hint_exit_ip='1.0.0.1')],  # duplicate endpoint
                        [record(), record('us-or-portland-01', 'socks5h://user:pass@proxy2.example.com:1080',
                                          hint_exit_ip='8.8.4.4')],  # duplicate hint IP
                        [record(exit_id='USA')],
                        [record(country='USA')],
                        [record(proxy_url='socks5://user:pass@proxy.example.com:1080')],
                        [record(hint_exit_ip='10.0.0.1')],
                        [record(hint_exit_ip='not-an-ip')],
                        [record(region=42)],
                        ['not-a-record'],
                        {'id': 'us-wa-tukwila-01'}):
                with self.subTest(records=bad):
                    with self.assertRaises(ValueError):
                        load_exits(write_config(directory, bad))

    def test_load_exits_allows_shared_gateway_with_different_credentials(self):
        # ur.io shares one gateway host:port across many proxy clients; the
        # username (token) selects the client. Same host:port with different
        # usernames and different hint IPs are distinct exits, not duplicates.
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory, [
                record('us-mn-hutchinson-01', 'socks5h://token-a:x@gateway.example.com:1080',
                       region='Minnesota', city='Hutchinson', hint_exit_ip='8.8.4.4'),
                record('us-id-boise-01', 'socks5h://token-b:x@gateway.example.com:1080',
                       region='Idaho', city='Boise', hint_exit_ip='1.0.0.1'),
            ])
            exits = load_exits(path)
            self.assertEqual([e.exit_id for e in exits], ['us-mn-hutchinson-01', 'us-id-boise-01'])

    def test_load_exits_requires_private_config_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory, [record()], mode=0o644)
            with self.assertRaisesRegex(ValueError, 'group- or world-accessible'):
                load_exits(path)
            os.chmod(path, 0o600)
            self.assertEqual(len(load_exits(path)), 1)
            path.unlink()
            with self.assertRaises(ValueError):
                load_exits(path)
            link = Path(directory) / 'link.json'
            target = write_config(directory, [record()])
            os.symlink(target, link)
            with self.assertRaisesRegex(ValueError, 'regular file'):
                load_exits(link)

    def test_load_exits_and_parse_exit_proxy_url_support_https_exits(self):
        self.assertEqual(
            parse_exit_proxy_url('https://user:p%40ss@proxy.example.com:8443'),
            ('https', 'proxy.example.com', 8443, 'user', 'p@ss'),
        )
        with self.assertRaises(ValueError):
            parse_exit_proxy_url('http://user:pass@proxy.example.com:8080')
        with tempfile.TemporaryDirectory() as directory:
            path = write_config(directory, [
                record('us-ca-la-01', 'https://user:pass@proxy.example.com:8443', region='CA', city='LA'),
            ])
            exits = load_exits(path)
            self.assertEqual(exits[0].proxy_scheme, 'https')
            self.assertEqual(exits[0].proxy_port, 8443)
