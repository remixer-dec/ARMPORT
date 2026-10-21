"""Transport recovery must preserve the selected device and child execution."""
import importlib.util
from pathlib import Path
import types
import unittest
from unittest.mock import Mock, patch


spec = importlib.util.spec_from_file_location('sr_adb_forward_guard',
    Path(__file__).resolve().parents[1]/'tools/sr_adb_forward_guard.py')
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class DeviceRelayTests(unittest.TestCase):
    def setUp(self):
        self.args = types.SimpleNamespace(host='adb-host', port=5037,
            worker_interface='wlan0', device_port=49322, worker_port=49321)
        self.relay = guard.DeviceRelay(self.args)

    def test_live_shell_survives_checks_and_rebinds_after_address_change(self):
        first, second = Mock(), Mock()
        with patch.object(guard, 'shell_output', side_effect=[
                '1: wlan0 inet 192.0.2.1/24', '1: wlan0 inet 192.0.2.1/24',
                '1: wlan0 inet 192.0.2.2/24']), \
                patch.object(guard.socket, 'create_connection', side_effect=[first, second]) as connect, \
                patch.object(guard, 'receive', return_value=b'OKAY'), \
                patch.object(guard.select, 'select', return_value=([], [], [])):
            self.relay.ensure('selected-device')
            first.close.assert_not_called()
            self.relay.ensure('selected-device')
            self.assertEqual(connect.call_count, 1)
            self.relay.ensure('selected-device')
            first.close.assert_called_once()
            commands = [call.args[0].decode() for call in second.sendall.call_args_list]
            self.assertTrue(any('host:transport:selected-device' in cmd for cmd in commands))
            self.assertTrue(any('-s 127.0.0.1 -p 49322' in cmd and
                                '192.0.2.2 49321' in cmd for cmd in commands))
            self.relay.close()
            second.close.assert_called_once()

    def test_dead_adb_shell_restarts_relay(self):
        old, new = Mock(), Mock()
        self.relay.stream, self.relay.binding = old, ('selected-device', '192.0.2.1')
        with patch.object(guard, 'shell_output', return_value='1: wlan0 inet 192.0.2.1/24'), \
                patch.object(guard.select, 'select', return_value=([old], [], [])), \
                patch.object(guard.socket, 'create_connection', return_value=new), \
                patch.object(guard, 'receive', return_value=b'OKAY'):
            self.relay.ensure('selected-device')
        old.close.assert_called_once()
        self.assertIs(self.relay.stream, new)

    def test_ambiguous_interface_fails_before_opening_relay(self):
        with patch.object(guard, 'shell_output', return_value=
                '1: wlan0 inet 192.0.2.1/24\n1: wlan0 inet 192.0.2.2/24'), \
                patch.object(guard.socket, 'create_connection') as connect:
            with self.assertRaisesRegex(OSError, 'exactly one IPv4'):
                self.relay.ensure('selected-device')
            connect.assert_not_called()

    def test_failed_shell_handshake_closes_socket(self):
        stream = Mock()
        with patch.object(guard, 'shell_output', return_value='1: wlan0 inet 192.0.2.1/24'), \
                patch.object(guard.socket, 'create_connection', return_value=stream), \
                patch.object(guard, 'receive', return_value=b'nope'):
            with self.assertRaisesRegex(OSError, 'relay response'):
                self.relay.ensure('selected-device')
        stream.close.assert_called_once()
        self.assertIsNone(self.relay.stream)

    def test_disabled_relay_never_touches_device(self):
        self.args.worker_interface = None
        with patch.object(guard, 'shell_output') as shell:
            self.relay.ensure('selected-device')
            shell.assert_not_called()


if __name__ == '__main__':
    unittest.main()
