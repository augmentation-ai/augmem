"""Run against the actual 0.3.1 release binary supplied by the release gate."""
import os
from pathlib import Path
import tempfile
import unittest

import augmem
from augmem.client import EngineError


class ReleaseCommands(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("AUGMEM_RELEASE_BIN"), "requires the shipped release engine")
    def test_unsupported_helpers(self):
        binary = os.environ["AUGMEM_RELEASE_BIN"]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = root / "example.store"
            source = root / "one.md"
            source.write_text("# Example\nBody\n")
            calls = [
                ("record save", lambda: augmem.save_record(store, kind="rule", slug="sample",
                                                          title="Sample", body="Sample body", binary=binary)),
                ("record list", lambda: augmem.list_records(store, binary=binary)),
                ("record match", lambda: augmem.match_records(store, "sample", binary=binary)),
                ("record rate", lambda: augmem.rate_record(store, 1, "helpful", binary=binary)),
                ("import-md", lambda: augmem.import_markdown(store, source, binary=binary)),
                ("export-md", lambda: augmem.export_markdown(store, binary=binary)),
                ("init --shim", lambda: augmem.init_shim(root, dry_run=True, binary=binary)),
            ]
            for cmd, call in calls:
                with self.subTest(command=cmd):
                    with self.assertRaises(EngineError) as raised:
                        call()
                    self.assertEqual(str(raised.exception),
                                     f"this augmem engine does not support {cmd}; typed records need an engine "
                                     f"that provides the augmem {cmd} command (see https://augmentationai.com/download/)")
