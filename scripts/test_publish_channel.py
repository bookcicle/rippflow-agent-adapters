import json
from pathlib import Path
import tempfile
import unittest

from publish_channel import BASE, ORIGIN_PREFIX, digest, publish


class Publication(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = "channels/stable/index.json"
        self.objects = {}
        self.writes = []
        self.dir = "adapters/official.codex/0.2.0/"
        release = {"adapterId": "official.codex", "version": "0.2.0"}
        for field, name, data in [
            ("manifest", "adapter.toml", b'[adapter]\nid="official.codex"\nversion="0.2.0"\n'),
            ("artifact", "adapter.wasm", b"fixture"),
        ]:
            (self.root / name).write_bytes(data)
            release[field+"Sha256"] = digest(data)
            release[field+"Uri"] = BASE + "/" + self.dir + name
        self.index = {"sequence": 4, "channel": "stable", "adapters": [release]}
        self.write_index()

    def write_index(self):
        (self.root / "index.json").write_text(json.dumps(self.index))

    def put(self, path, data, mime, etag):
        self.assertEqual(self.objects.get(path, (None, None))[1], etag)
        self.writes.append(path)
        self.objects[path] = (data, "new")

    def send(self, predecessor="bootstrap"):
        publish(self.root, "codex", "stable", "4", predecessor, self.objects.get, self.put)

    def test_cloudfront_origin_path_is_not_in_public_urls(self):
        self.assertEqual(ORIGIN_PREFIX, "prod/rippflow-agent-adapters/v1")
        self.assertEqual(BASE, "https://images.bookcicle.com/rippflow-agent-adapters/v1")

    def test_stable_must_advance_past_bundled_index(self):
        self.index["sequence"] = 3
        self.write_index()
        with self.assertRaisesRegex(ValueError, "bundled"):
            publish(self.root, "codex", "stable", "3", "bootstrap", self.objects.get, self.put)
        self.assertFalse(self.writes)

    def test_create_and_replay(self):
        self.send()
        self.send()
        self.assertEqual(self.writes, [self.dir+"adapter.wasm", self.dir+"adapter.toml", self.key])

    def test_existing_channel_requires_exact_predecessor(self):
        old = b'{"sequence":2}'
        self.objects[self.key] = (old, "previous")
        for value in ["bootstrap", digest(b"stale")]:
            with self.assertRaises(ValueError):
                self.send(value)
        self.assertFalse(self.writes)
        self.send(digest(old))
        self.assertEqual(self.writes[-1], self.key)

    def test_version_collision_never_advances_index(self):
        self.objects[self.dir+"adapter.wasm"] = (b"different", "previous")
        with self.assertRaises(ValueError):
            self.send()
        self.assertFalse(self.writes)

    def test_changed_artifact_never_publishes(self):
        (self.root / "adapter.wasm").write_bytes(b"bad")
        with self.assertRaises(ValueError):
            self.send()
        self.assertFalse(self.writes)

    def test_wrong_uri_and_sequence_do_not_publish(self):
        self.objects[self.key] = (b'{"sequence":4}', "newer")
        with self.assertRaises(ValueError):
            self.send(digest(self.objects[self.key][0]))
        self.index["adapters"][0]["manifestUri"] = "elsewhere"
        self.write_index()
        self.objects.clear()
        with self.assertRaises(ValueError):
            self.send()
        self.assertFalse(self.writes)
