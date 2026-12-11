"""Public Python entry points present in the published 0.3.0 wheel."""
import unittest

import augmem
from augmem import client


class PublishedAPI(unittest.TestCase):
    def test_published_exports_are_importable(self):
        names = {
            "EngineError", "Memory", "Hit", "Receipt", "Record", "TypedRecord", "TypedMatch",
            "TYPED_KINDS", "FEEDBACK_OUTCOMES", "save_record", "list_records", "match_records",
            "rate_record", "import_markdown", "export_markdown", "init_shim",
        }
        self.assertFalse(names.difference(augmem.__all__), names.difference(augmem.__all__))
        for name in names:
            self.assertIs(getattr(augmem, name), getattr(client, name))
