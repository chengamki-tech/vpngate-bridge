import base64
import csv
import io
import unittest
import urllib.error
from unittest.mock import patch

from vpngate_bridge.fetcher import (
    enrich_dual_protocol,
    fetch,
    parse_csv,
    parse_dual_proto_html,
    parse_sites_mirrors,
    parse_web_rows,
    with_protocol,
)


def _csv_payload(rows):
    output = io.StringIO()
    output.write('*vpn_servers\n')
    writer = csv.writer(output, lineterminator='\n')
    writer.writerow(['#HostName', 'IP', 'CountryShort', 'Uptime', 'Speed', 'OpenVPN_ConfigData_Base64'])
    for row in rows:
        writer.writerow(row)
    output.write('*\n')
    return output.getvalue()


class _Resp:
    def __init__(self, body):
        self.body = body if isinstance(body, bytes) else body.encode('utf-8')

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit):
        return self.body[:limit]


class FetcherTests(unittest.TestCase):
    def test_dynamic_grouping_and_invalid_rows(self):
        encoded = base64.b64encode(b'client\nremote 1.2.3.4 443\n').decode()
        payload = _csv_payload([
            ['a', '1.2.3.4', 'JP', '100', '200', encoded],
            ['b', '2.3.4.5', 'ZZ', '1', '2', encoded],
            ['c', 'bad', 'JP', '1', '2', encoded],
            ['d', '3.4.5.6', '../', '1', '2', encoded],
            ['e', '3.4.5.6', 'US', '1', '2', '%%%'],
        ])
        grouped = parse_csv(payload)
        self.assertEqual(set(grouped), {'JP', 'ZZ'})
        self.assertEqual(grouped['JP'][0].ip, '1.2.3.4')
        self.assertEqual(grouped['JP'][0].uptime_ms, 100)

    def test_rejects_missing_header_and_unusable_configuration(self):
        with self.assertRaises(ValueError):
            parse_csv('not csv')
        encoded = base64.b64encode(b'client\n').decode()
        data = '#HostName,IP,CountryShort,Uptime,Speed,OpenVPN_ConfigData_Base64\nx,1.2.3.4,US,1,2,' + encoded
        self.assertEqual(parse_csv(data), {})

    def test_parse_sites_mirrors_filters_non_mirrors_and_private_hosts(self):
        html = """
        <a href='http://150.40.105.3:24869/cn/'>m1</a>
        <a href="http://127.0.0.1:8080/cn/">local</a>
        <a href="http://mirror.example.org:1234/en/">m2</a>
        <a href="http://www.softether.org/">softether</a>
        <a href="https://www.vpngate.net/cn/">primary</a>
        """
        self.assertEqual(
            parse_sites_mirrors(html),
            ['http://150.40.105.3:24869', 'http://mirror.example.org:1234'],
        )

    def test_dual_protocol_html_extraction_and_config_synthesis(self):
        base_cfg = "client\ndev tun\nproto tcp\nremote 8.8.8.8 1442\n<ca>\nCERT\n</ca>\n"
        encoded = base64.b64encode(base_cfg.encode()).decode()
        grouped = parse_csv(_csv_payload([['host', '8.8.8.8', 'JP', '100', '200', encoded]]))
        html = (
            "<a href='do_openvpn.aspx?fqdn=a.opengw.net&amp;ip=8.8.8.8&amp;tcp=1442&amp;"
            "udp=1645&amp;sid=1&amp;hid=2'>OpenVPN</a>"
        )
        self.assertEqual(parse_dual_proto_html(html), {'8.8.8.8': (1442, 1645)})
        enriched = enrich_dual_protocol(grouped, html)
        cand = enriched['JP'][0]
        self.assertEqual(len(cand.alt_configs), 1)
        self.assertIn('proto udp\n', cand.alt_configs[0])
        self.assertIn('remote 8.8.8.8 1645\n', cand.alt_configs[0])
        self.assertEqual(
            with_protocol(base_cfg, '8.8.8.8', 'udp', 1645),
            cand.alt_configs[0],
        )

    def test_fetch_fails_over_to_sites_mirror_and_enriches_dual_proto(self):
        base_cfg = "client\ndev tun\nproto udp\nremote 8.8.8.8 1645\n"
        csv_body = _csv_payload([
            ['host', '8.8.8.8', 'JP', '100', '200', base64.b64encode(base_cfg.encode()).decode()]
        ])
        sites_html = "<a href='http://mirror1.example.com:24869/cn/'>mirror</a>"
        cn_html = "<a href='do_openvpn.aspx?fqdn=x&ip=8.8.8.8&tcp=1442&udp=1645&sid=1&hid=2'>x</a>"
        calls = []

        def fake_urlopen(request, timeout=10):
            calls.append(request.full_url)
            if request.full_url in (
                'https://www.vpngate.net/api/iphone/',
                'https://www.vpngate.net/cn/',
            ):
                raise urllib.error.URLError('primary blocked')
            if request.full_url == 'https://www.vpngate.net/cn/sites.aspx':
                return _Resp(sites_html)
            if request.full_url == 'http://mirror1.example.com:24869/api/iphone/':
                return _Resp(csv_body)
            if request.full_url == 'http://mirror1.example.com:24869/cn/':
                return _Resp(cn_html)
            raise AssertionError('unexpected url: ' + request.full_url)

        with patch('vpngate_bridge.fetcher.urllib.request.urlopen', side_effect=fake_urlopen):
            grouped = fetch()
        self.assertEqual(
            calls,
            [
                'https://www.vpngate.net/api/iphone/',
                'https://www.vpngate.net/cn/',
                'https://www.vpngate.net/cn/sites.aspx',
                'http://mirror1.example.com:24869/api/iphone/',
                'http://mirror1.example.com:24869/cn/',
            ],
        )
        self.assertEqual(len(grouped['JP'][0].alt_configs), 1)
        self.assertIn('proto tcp\n', grouped['JP'][0].alt_configs[0])

    def test_fetch_tolerates_missing_cn_page_on_working_mirror(self):
        base_cfg = "client\ndev tun\nproto udp\nremote 8.8.8.8 1645\n"
        csv_body = _csv_payload([
            ['host', '8.8.8.8', 'JP', '100', '200', base64.b64encode(base_cfg.encode()).decode()]
        ])

        def fake_urlopen(request, timeout=10):
            if request.full_url == 'http://127.0.0.1:9001/api/iphone/':
                return _Resp(csv_body)
            raise urllib.error.URLError('no cn html')

        with patch('vpngate_bridge.fetcher.urllib.request.urlopen', side_effect=fake_urlopen):
            grouped = fetch(mirrors=['http://127.0.0.1:9001'])
        self.assertEqual(grouped['JP'][0].alt_configs, ())

    def test_fetch_merges_web_only_servers_and_falls_back_to_web_list(self):
        csv_cfg = "client\ndev tun\nproto udp\nremote 8.8.8.8 1645\n"
        csv_body = _csv_payload([
            ['host', '8.8.8.8', 'JP', '100', '200', base64.b64encode(csv_cfg.encode()).decode()]
        ])
        web_only_cfg = "client\ndev tun\nproto udp\nremote 1.1.1.1 1195\n"
        cn_html = """
        <table>
          <tr>
            <td><img src="../images/flags/JP.png"></td>
            <td>1 天</td><td>100.50 Mbps</td>
            <td><a href="do_openvpn.aspx?fqdn=a&amp;ip=8.8.8.8&amp;tcp=0&amp;udp=1645&amp;sid=1&amp;hid=2">x</a></td>
          </tr>
          <tr>
            <td><img src="../images/flags/RU.png"></td>
            <td>2 小时</td><td>93.81 Mbps</td>
            <td><a href="do_openvpn.aspx?fqdn=b&amp;ip=1.1.1.1&amp;tcp=443&amp;udp=1195&amp;sid=10&amp;hid=20">y</a></td>
          </tr>
        </table>
        """
        self.assertEqual(len(parse_web_rows(cn_html)), 2)

        def fake_union(request, timeout=10):
            url = request.full_url
            if url == 'http://127.0.0.1:9001/api/iphone/':
                return _Resp(csv_body)
            if url == 'http://127.0.0.1:9001/cn/':
                return _Resp(cn_html)
            if url == 'http://127.0.0.1:9001/common/openvpn_download.aspx?sid=10&udp=1&host=1.1.1.1&port=1195&hid=20':
                return _Resp(web_only_cfg)
            raise AssertionError('unexpected url: ' + url)

        with patch('vpngate_bridge.fetcher.urllib.request.urlopen', side_effect=fake_union):
            grouped = fetch(mirrors=['http://127.0.0.1:9001'])
        self.assertEqual(set(grouped), {'JP', 'RU'})
        ru = grouped['RU'][0]
        self.assertEqual(ru.ip, '1.1.1.1')
        self.assertEqual(ru.uptime_ms, 7_200_000)
        self.assertEqual(ru.advertised_speed_bps, 93_810_000)
        self.assertEqual(len(ru.alt_configs), 1)
        self.assertIn('proto tcp\n', ru.alt_configs[0])

        # Also works from /cn/ alone when /api/iphone/ fails on that mirror
        def fake_web_only(request, timeout=10):
            url = request.full_url
            if url == 'http://127.0.0.1:9001/api/iphone/':
                raise urllib.error.URLError('csv down')
            if url == 'http://127.0.0.1:9001/cn/':
                return _Resp(cn_html)
            if 'openvpn_download.aspx' in url and 'host=1.1.1.1' in url:
                return _Resp(web_only_cfg)
            if 'openvpn_download.aspx' in url and 'host=8.8.8.8' in url:
                return _Resp(csv_cfg)
            raise AssertionError('unexpected url: ' + url)

        with patch('vpngate_bridge.fetcher.urllib.request.urlopen', side_effect=fake_web_only):
            grouped_web = fetch(mirrors=['http://127.0.0.1:9001'])
        self.assertEqual(set(grouped_web), {'JP', 'RU'})


if __name__ == '__main__':
    unittest.main()
