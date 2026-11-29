import base64
import unittest
from dataclasses import replace
from vpngate_bridge.bridge import Client, Country, Exit, build_config
from vpngate_bridge.subscription import subscription, tag_exit_id


def socks_exit(exit_id='us-wa-tukwila-01', vless_port=20000, hy2_port=20001):
    return Exit(exit_id, 'US', 'US-WA-Tukwila-01', 'proxy.example.com', 1080, vless_port, hy2_port, 'user', 'pass')


class SubscriptionTests(unittest.TestCase):
    def test_generates_authenticated_country_links(self):
        user = Client('alice', 'bf000d23-0752-40b4-affe-68f7707a9661', 'special-password-+/')
        config = build_config([Country('JP', '172.18.0.3', 1080, 20000, 20001)], [user], '/cert', '/key')
        links = base64.b64decode(subscription(config, 'alice', 'vpn.example.com')).decode().splitlines()
        self.assertEqual(len(links), 2)
        self.assertIn('vless://bf000d23-0752-40b4-affe-68f7707a9661@vpn.example.com:20000', links[0])
        self.assertIn('path=%2Fws', links[0])
        self.assertIn('hysteria2://special-password-%2B%2F@vpn.example.com:20001', links[1])

    def test_rejects_unknown_client_and_invalid_host(self):
        user = Client('alice', 'bf000d23-0752-40b4-affe-68f7707a9661', 'long-random-password')
        config = build_config([Country('JP', '172.18.0.3', 1080, 20000, 20001)], [user], '/cert', '/key')
        for name, host in [('bob', 'vpn.example.com'), ('alice', 'vpn.example.com@evil.example'), ('alice', 'bad/path')]:
            with self.subTest(name=name, host=host), self.assertRaises(ValueError): subscription(config, name, host)

    def test_socks5_exits_get_location_labels_and_require_both_protocols(self):
        user = Client('alice', 'bf000d23-0752-40b4-affe-68f7707a9661', 'long-random-password')
        config = build_config([socks_exit(), socks_exit('us-or-portland-01', 20002, 20003)], [user], '/cert', '/key')
        links = base64.b64decode(subscription(config, 'alice', 'vpn.example.com')).decode().splitlines()
        self.assertEqual(len(links), 4)
        self.assertTrue(links[0].endswith('#US-WA-Tukwila-01-VLESS'))
        self.assertTrue(links[1].endswith('#US-WA-Tukwila-01-Hysteria2'))
        self.assertTrue(links[2].endswith('#US-OR-Portland-01-VLESS'))
        # A VPNGate country keeps its plain code label.
        config = build_config([Country('JP', '172.18.0.3', 1080, 20000, 20001)], [user], '/cert', '/key')
        links = base64.b64decode(subscription(config, 'alice', 'vpn.example.com')).decode().splitlines()
        self.assertTrue(links[0].endswith('#JP-VLESS'))
        # One protocol missing for an exit is rejected, not silently skipped.
        partial = dict(config)
        partial['inbounds'] = config['inbounds'][:1]
        with self.assertRaises(ValueError):
            subscription(partial, 'alice', 'vpn.example.com')

    def test_tag_exit_id_parses_both_protocols(self):
        self.assertEqual(tag_exit_id('vless-us-wa-tukwila-01'), 'us-wa-tukwila-01')
        self.assertEqual(tag_exit_id('hy2-JP'), 'JP')
        self.assertIsNone(tag_exit_id('socks-JP'))
        self.assertIsNone(tag_exit_id('vless-'))
        self.assertIsNone(tag_exit_id(None))
