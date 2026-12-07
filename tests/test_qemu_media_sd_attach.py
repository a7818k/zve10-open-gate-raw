"""sd-attach: add the checked SD node after start-up and insert it into the empty slot."""

import tempfile
import unittest
from pathlib import Path

from tools.research.inventory import digest
from tools.research.qemu_media import SD_DRIVE, SD_NODE, sd_attach


class FakeQmp:
    """Records requests and models one empty removable a6400-sd slot."""

    def __init__(self, nodes=()):
        self.requests = []
        self.nodes = list(nodes)
        self.inserted = None

    def request(self, command, arguments=None):
        self.requests.append((command, arguments))
        if command == 'query-named-block-nodes':
            return [{'node-name': name} for name in self.nodes]
        if command == 'blockdev-add':
            self.nodes.append(arguments['node-name'])
            return {}
        if command == 'query-block':
            drive = {'device': SD_DRIVE, 'qdev': '/machine/sd-card', 'removable': True}
            if self.inserted:
                drive['inserted'] = {'node-name': self.inserted}
            return [drive]
        if command == 'blockdev-insert-medium':
            if arguments['node-name'] not in self.nodes:
                raise RuntimeError('unknown node')
            self.inserted = arguments['node-name']
            return {}
        raise AssertionError(f'unexpected QMP command {command}')


class SdAttachTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.inputs = root / 'inputs'
        self.run_dir = root / 'run'
        self.inputs.mkdir()
        self.run_dir.mkdir()
        self.card = root / 'card.img'
        self.card.write_bytes(b'\0' * (2 * 2**20))

    def tearDown(self):
        self.tmp.cleanup()

    def test_adds_checked_node_then_inserts(self):
        qmp = FakeQmp()
        result = sd_attach(qmp, self.card, digest(self.card), self.inputs, self.run_dir)
        commands = [command for command, _ in qmp.requests]
        self.assertEqual(commands, ['query-named-block-nodes', 'blockdev-add',
                                    'query-block', 'blockdev-insert-medium'])
        added = qmp.requests[1][1]
        self.assertEqual(added['node-name'], SD_NODE)
        self.assertEqual(added['driver'], 'raw')
        self.assertEqual(added['file']['filename'], str(self.card.resolve()))
        self.assertEqual(qmp.inserted, SD_NODE)
        self.assertEqual(result['sha256'], digest(self.card))

    def test_hash_mismatch_sends_nothing(self):
        qmp = FakeQmp()
        with self.assertRaises(ValueError):
            sd_attach(qmp, self.card, '0' * 64, self.inputs, self.run_dir)
        self.assertEqual(qmp.requests, [])

    def test_existing_node_is_refused(self):
        qmp = FakeQmp(nodes=[SD_NODE])
        with self.assertRaisesRegex(ValueError, 'already exists'):
            sd_attach(qmp, self.card, digest(self.card), self.inputs, self.run_dir)
        self.assertNotIn('blockdev-add', [command for command, _ in qmp.requests])

    def test_card_inside_run_directory_is_refused(self):
        inside = self.run_dir / 'card.img'
        inside.write_bytes(b'\0' * (2 * 2**20))
        with self.assertRaises(ValueError):
            sd_attach(FakeQmp(), inside, digest(inside), self.inputs, self.run_dir)


if __name__ == '__main__':
    unittest.main()
