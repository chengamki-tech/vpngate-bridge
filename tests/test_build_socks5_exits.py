import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'build_socks5_exits', Path(__file__).resolve().parent.parent / 'scripts' / 'build_socks5_exits.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def record(asn_org='RCN', city='Tukwila', region='Washington',
           url='socks5h://user:pass@proxy.example.com:1080', exit_ip='8.8.4.4', latency_ms=1100):
    return {'asn': 1234, 'asn_org': asn_org, 'city': city, 'client_id': '00000000-0000-0000-0000-000000000000',
            'create_time': '2026-11-29T00:00:00Z', 'description': 'synthetic',
            'exit_ip': exit_ip, 'https_proxy_url': 'https://proxy.example.com:8443',
            'latency_ms': latency_ms, 'region': region, 'socks_proxy_url': url}


class BuildSocks5ExitsTests(unittest.TestCase):
    def test_drops_cloud_asns_invalid_records_and_duplicates(self):
        records = [
            record(),
            record(url='socks5h://user:pass@proxy2.example.com:1080', exit_ip='1.0.0.1', latency_ms=900),
            record(asn_org='Akamai Technologies', url='socks5h://user:pass@proxy3.example.com:1080', exit_ip='1.0.0.2'),
            record(asn_org='Microsoft Corporation', url='socks5h://user:pass@proxy4.example.com:1080', exit_ip='1.0.0.3'),
            record(asn_org='Amazon.com, Inc.', url='socks5h://user:pass@proxy5.example.com:1080', exit_ip='1.0.0.4'),
            record(url='socks5://user:pass@proxy6.example.com:1080', exit_ip='1.0.0.5'),
            record(exit_ip=''),
            record(exit_ip='10.0.0.1'),
            record(region='Nowhere', url='socks5h://user:pass@proxy7.example.com:1080', exit_ip='1.0.0.6'),
            record(url='socks5h://user:pass@proxy2.example.com:1080', exit_ip='1.0.0.1', latency_ms=100),
        ]
        exits, stats = module.build_exits(records)
        self.assertEqual(stats, {'read': 10, 'kept': 2, 'cloud_asn': 3, 'invalid': 4, 'duplicate': 1})
        self.assertEqual([exit['id'] for exit in exits], ['us-wa-tukwila-01', 'us-wa-tukwila-02'])
        self.assertEqual(exits[0]['hint_exit_ip'], '1.0.0.1')
        self.assertEqual(exits[0]['proxy_url'], 'socks5h://user:pass@proxy2.example.com:1080')
        self.assertEqual(exits[0]['region'], 'WA')
        self.assertEqual(exits[0]['country'], 'US')

    def test_state_names_map_and_two_letter_regions_pass_through(self):
        records = [record(city='Los Angeles', region='CA', url='socks5h://user:pass@proxy.example.com:1080',
                          exit_ip='8.8.4.4', latency_ms=100),
                   record(city='New York', region='New York', url='socks5h://user:pass@proxy2.example.com:1080',
                          exit_ip='1.0.0.1', latency_ms=200),
                   record(city='Buffalo', region='New York', url='socks5h://user:pass@proxy3.example.com:1080',
                          exit_ip='1.0.0.2', latency_ms=None)]
        exits, _ = module.build_exits(records)
        self.assertEqual([exit['id'] for exit in exits],
                         ['us-ca-los-angeles-01', 'us-ny-new-york-01', 'us-ny-buffalo-01'])
        self.assertEqual(exits[2]['city'], 'buffalo')

    def test_main_writes_0600_config_and_prints_counts_only(self):
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / 'pool.jsonl'
            output_path = Path(directory) / 'socks5-exits.json'
            input_path.write_text('\n'.join(json.dumps(record()) for _ in range(2)) + '\n')
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(module.main(['--input', str(input_path), '--output', str(output_path)]), 0)
            self.assertEqual(output_path.stat().st_mode & 0o777, 0o600)
            written = json.loads(output_path.read_text())
            self.assertEqual(len(written), 1)
            self.assertEqual(written[0]['id'], 'us-wa-tukwila-01')
            self.assertNotIn('proxy.example.com', stdout.getvalue())
            self.assertNotIn('8.8.4.4', stdout.getvalue())
            self.assertIn('read 2 pool records; kept 1 exits', stdout.getvalue())

    def test_protocol_https_and_auto_select_https_proxy_url(self):
        records = [
            {
                'asn': 1234, 'asn_org': 'RCN', 'city': 'Seattle', 'region': 'WA',
                'exit_ip': '8.8.4.4', 'latency_ms': 50,
                'https_proxy_url': 'https://user:pass@proxy.example.com:8443',
                'socks_proxy_url': '',
            },
        ]
        self.assertEqual(module.build_exits(records, protocol='socks5')[0], [])
        https_exits, _ = module.build_exits(records, protocol='https')
        self.assertEqual(https_exits[0]['proxy_url'], 'https://user:pass@proxy.example.com:8443')
        auto_exits, _ = module.build_exits(records, protocol='auto')
        self.assertEqual(auto_exits[0]['proxy_url'], 'https://user:pass@proxy.example.com:8443')
