import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from vpngate_bridge.docker_gateway import DockerGateway


class DockerGatewayTests(unittest.TestCase):
    def test_lifecycle_cleans_up_on_downstream_error(self):
        fake_connection = MagicMock()
        calls = []
        def docker(*args, **kwargs):
            calls.append(args)
            if args[0] == 'network': return 'bridge'
            if args[0] == 'inspect' and 'IPAddress' in args[2]: return '172.18.0.2'
            if args[0] == 'inspect': return args[-1]
            return ''
        with patch('vpngate_bridge.docker_gateway._docker', side_effect=docker), patch('vpngate_bridge.docker_gateway.safe_config'), patch('vpngate_bridge.docker_gateway.socket.create_connection', return_value=fake_connection):
            gateway = DockerGateway('private-net')
            with self.assertRaisesRegex(OSError, 'probe broke'):
                with gateway.open(SimpleNamespace(ip='8.8.8.8', config='client')) as address:
                    self.assertEqual(address, '172.18.0.2:1080')
                    raise OSError('probe broke')
        self.assertEqual(sum(call[0] == 'rm' for call in calls), 1)
        args = next(call for call in calls if call[0] == 'run')
        self.assertNotIn('-p', args)
        self.assertIn('--pids-limit', args)

    def test_unsafe_candidate_is_rejected_without_starting_container(self):
        from vpngate_bridge.probe import ProbeError
        with patch('vpngate_bridge.docker_gateway._docker', return_value='bridge') as docker, patch('vpngate_bridge.docker_gateway.safe_config', side_effect=ValueError('bad configuration')):
            gateway = DockerGateway('private-net')
            with self.assertRaises(ProbeError):
                with gateway.open(SimpleNamespace(ip='8.8.8.8', config='invalid')):
                    pass
        self.assertEqual(docker.call_count, 1)

    def test_open_labels_gateway_with_instance_id(self):
        calls = []
        def docker(*args, **kwargs):
            calls.append(args)
            if args[0] == 'network': return 'bridge'
            if args[0] == 'inspect' and 'IPAddress' in args[2]: return '172.18.0.2'
            if args[0] == 'inspect': return args[-1]
            return ''
        with patch('vpngate_bridge.docker_gateway._docker', side_effect=docker), patch('vpngate_bridge.docker_gateway.safe_config'), patch('vpngate_bridge.docker_gateway.socket.create_connection', return_value=MagicMock()):
            gateway = DockerGateway('private-net', instance_id='instance-1')
            with gateway.open(SimpleNamespace(ip='8.8.8.8', config='client')):
                pass
        run = next(call for call in calls if call[0] == 'run')
        self.assertIn('org.vpngate-bridge.instance=instance-1', run)
        with patch('vpngate_bridge.docker_gateway._docker', side_effect=docker), patch('vpngate_bridge.docker_gateway.safe_config'), patch('vpngate_bridge.docker_gateway.socket.create_connection', return_value=MagicMock()):
            gateway = DockerGateway('private-net')
            with gateway.open(SimpleNamespace(ip='8.8.8.8', config='client')):
                pass
        run = [call for call in calls if call[0] == 'run'][-1]
        self.assertNotIn('org.vpngate-bridge.instance=', ' '.join(run))

    def test_cleanup_orphans_removes_only_matching_instance_containers(self):
        calls = []
        def docker(*args, **kwargs):
            calls.append(args)
            if args[0] == 'network': return 'bridge'
            if args[0] == 'ps': return 'vgb-probe-aaa\nvgb-probe-bbb\n'
            if args[0] == 'inspect' and 'org.vpngate-bridge.instance' in args[2]:
                return 'instance-1' if args[-1] == 'vgb-probe-aaa' else 'other-instance'
            if args[0] == 'inspect': return args[-1]
            return ''
        with patch('vpngate_bridge.docker_gateway._docker', side_effect=docker):
            gateway = DockerGateway('private-net', instance_id='instance-1')
            self.assertEqual(gateway.cleanup_orphans(), 1)
        removed = [call for call in calls if call[0] == 'rm']
        self.assertEqual(len(removed), 1)
        self.assertEqual(removed[0][-1], 'vgb-probe-aaa')

    def test_cleanup_orphans_without_instance_id_does_nothing(self):
        with patch('vpngate_bridge.docker_gateway._docker', return_value='bridge') as docker:
            gateway = DockerGateway('private-net')
            self.assertEqual(gateway.cleanup_orphans(), 0)
        self.assertEqual(docker.call_count, 1)

    def test_cleanup_orphans_logs_legacy_containers_without_deleting_them(self):
        calls = []
        def docker(*args, **kwargs):
            calls.append(args)
            if args[0] == 'network': return 'bridge'
            if args[0] == 'ps':
                if any('org.vpngate-bridge.instance=' in arg for arg in args):
                    return ''
                return 'vgb-probe-legacy\n'
            if args[0] == 'inspect' and 'org.vpngate-bridge.instance' in args[2]:
                return '<no value>'
            if args[0] == 'inspect': return args[-1]
            return ''
        with patch('vpngate_bridge.docker_gateway._docker', side_effect=docker):
            gateway = DockerGateway('private-net', instance_id='instance-1')
            with self.assertLogs(level='WARNING') as logs:
                self.assertEqual(gateway.cleanup_orphans(), 0)
        self.assertTrue(any('legacy' in record for record in logs.output))
        self.assertEqual([call for call in calls if call[0] == 'rm'], [])

    def test_missing_container_ignored_for_either_error_case(self):
        # Docker 29 prints "error: no such object: ..." (lowercase); older
        # releases print "Error: No such object: ...". Both must be treated
        # as "container is gone", not as a Docker failure.
        import subprocess
        from vpngate_bridge.docker_gateway import GatewayError, _label, _remove_owned
        for stderr in ('error: no such object: vgb-bridge-abc\n',
                       'Error: No such object: vgb-bridge-abc\n',
                       'Error: No such container: vgb-bridge-abc\n'):
            def run(cmd, **kwargs):
                raise subprocess.CalledProcessError(1, cmd, stderr=stderr)
            with patch('vpngate_bridge.docker_gateway.subprocess.run', side_effect=run):
                _remove_owned('vgb-bridge-abc')
                self.assertIsNone(_label('vgb-bridge-abc', 'org.vpngate-bridge.instance'))

    def test_other_docker_inspect_errors_still_raise(self):
        import subprocess
        from vpngate_bridge.docker_gateway import GatewayError, _label, _remove_owned
        def run(cmd, **kwargs):
            raise subprocess.CalledProcessError(1, cmd, stderr='Error: cannot connect to the Docker daemon\n')
        with patch('vpngate_bridge.docker_gateway.subprocess.run', side_effect=run):
            with self.assertRaises(GatewayError):
                _remove_owned('vgb-bridge-abc')
            with self.assertRaises(GatewayError):
                _label('vgb-bridge-abc', 'org.vpngate-bridge.instance')
