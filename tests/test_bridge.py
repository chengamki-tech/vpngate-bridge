import unittest
from dataclasses import replace
from vpngate_bridge.bridge import Client, Country, Exit, build_config


def socks_exit(exit_id='us-wa-tukwila-01', host='proxy.example.com'):
    return Exit(exit_id, 'US', 'US-WA-Tukwila-01', host, 1080, 20000, 20001, 'user', 'pass')


class BridgeTests(unittest.TestCase):
    def test_routes_each_protocol_to_its_gateway(self):
        user = Client('alice', 'bf000d23-0752-40b4-affe-68f7707a9661', 'long-random-password')
        countries = [Country('JP', '172.18.0.3', 1080, 20000, 20001), Country('US', '172.18.0.4', 1080, 20002, 20003)]
        config = build_config(countries, [user], '/cert.pem', '/key.pem')
        self.assertEqual(len(config['inbounds']), 4)
        self.assertEqual(config['experimental']['v2ray_api']['listen'], '127.0.0.1:10085')
        self.assertEqual(config['experimental']['v2ray_api']['stats']['users'], ['alice'])
        self.assertEqual(config['route']['rules'][0], {'inbound': ['vless-JP', 'hy2-JP'], 'outbound': 'socks-JP'})
        self.assertEqual(config['route']['rules'][-1], {'action': 'reject'})
        self.assertEqual(config['outbounds'][0]['server'], '172.18.0.3')
        self.assertEqual(config['inbounds'][0]['users'][0]['uuid'], user.uuid)
        self.assertTrue(config['inbounds'][1]['tls']['enabled'])

    def test_rejects_unauthenticated_or_conflicting_configuration(self):
        country = Country('JP', '172.18.0.3', 1080, 20000, 20001)
        user = Client('alice', 'bf000d23-0752-40b4-affe-68f7707a9661', 'long-random-password')
        for countries, users in [([country], []), ([country, country], [user]), ([replace(country, hy2_port=20000)], [user]), ([replace(country, code='../')], [user]), ([country], [replace(user, uuid='bad')]), ([country], [replace(user, password='')])]:
            with self.subTest(countries=countries, users=users), self.assertRaises(ValueError):
                build_config(countries, users, '/cert.pem', '/key.pem')

    def test_rejects_stats_listener_collision(self):
        user = Client('alice', 'bf000d23-0752-40b4-affe-68f7707a9661', 'long-random-password')
        with self.assertRaises(ValueError):
            build_config([Country('JP', '172.18.0.3', 1080, 10085, 20001)], [user], '/cert', '/key')

    def test_socks5_exits_share_a_country_with_per_exit_tags_and_credentials(self):
        user = Client('alice', 'bf000d23-0752-40b4-affe-68f7707a9661', 'long-random-password')
        exits = [socks_exit(), replace(socks_exit('us-or-portland-01', '8.8.4.4'), vless_port=20002, hy2_port=20003)]
        config = build_config(exits, [user], '/cert.pem', '/key.pem')
        self.assertEqual(len(config['inbounds']), 4)
        self.assertEqual(config['route']['rules'][0],
                         {'inbound': ['vless-us-wa-tukwila-01', 'hy2-us-wa-tukwila-01'],
                          'outbound': 'socks-us-wa-tukwila-01'})
        self.assertEqual(config['outbounds'][0]['server'], 'proxy.example.com')
        self.assertEqual(config['outbounds'][0]['username'], 'user')
        self.assertEqual(config['outbounds'][0]['password'], 'pass')
        self.assertEqual(config['outbounds'][1]['server'], '8.8.4.4')
        self.assertEqual(config['outbounds'][1]['username'], 'user')
        self.assertEqual(config['outbounds'][1]['password'], 'pass')
        # A VPNGate country and a SOCKS5 exit can share the bridge config.
        mixed = build_config([Country('JP', '172.18.0.3', 1080, 20000, 20001),
                              replace(socks_exit('us-wa-tukwila-01', 'proxy.example.com'),
                                      vless_port=20002, hy2_port=20003)],
                             [user], '/cert.pem', '/key.pem')
        self.assertEqual([row['tag'] for row in mixed['inbounds']],
                         ['vless-JP', 'hy2-JP', 'vless-us-wa-tukwila-01', 'hy2-us-wa-tukwila-01'])
        self.assertNotIn('username', mixed['outbounds'][0])

    def test_socks5_rejects_private_host_missing_password_and_duplicate_exit(self):
        user = Client('alice', 'bf000d23-0752-40b4-affe-68f7707a9661', 'long-random-password')
        for bad in ([replace(socks_exit(), socks_host='10.0.0.1')],
                    [replace(socks_exit(), socks_host='bad host')],
                    [replace(socks_exit(), socks_pass='')],
                    [socks_exit(), socks_exit()],
                    [replace(socks_exit(), exit_id='USA')],
                    [replace(socks_exit(), country='USA')]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                build_config(bad, [user], '/cert.pem', '/key.pem')
