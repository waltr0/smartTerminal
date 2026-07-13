import json
import tempfile
import unittest
from pathlib import Path

from cybershell.cache import PrefixCache
from cybershell.models import Suggestion


def _suggestion(command: str) -> Suggestion:
    return Suggestion(
        suggested_command=command,
        completion="",
        source="test",
        confidence=0.9,
        explanation="test",
        retrieved_id=None,
    )


class PrefixCacheTests(unittest.TestCase):
    def test_roundtrip_persists_and_reloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cache.json"
            cache = PrefixCache(path=path)
            cache.update("jour", _suggestion("journalctl -xe"))
            cache.save()

            reloaded = PrefixCache(path=path)
            hit = reloaded.lookup("jour")
            self.assertIsNotNone(hit)
            self.assertEqual(hit.suggested_command, "journalctl -xe")

    def test_save_is_atomic_and_leaves_no_temp_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cache.json"
            cache = PrefixCache(path=path)
            cache.update("ss", _suggestion("ss -tulpn"))
            cache.save()
            # A clean save leaves exactly the cache file, no leftover *.tmp sidecars.
            leftovers = [p.name for p in Path(tmp).iterdir() if p.name != "cache.json"]
            self.assertEqual(leftovers, [], f"unexpected temp files: {leftovers}")
            stored = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(stored["items"]["ss"]["suggested_command"], "ss -tulpn")

    def test_corrupt_cache_file_starts_fresh_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cache.json"
            path.write_text("{ this is not valid json", encoding="utf-8")
            cache = PrefixCache(path=path)  # must not raise
            self.assertIsNone(cache.lookup("anything"))

    def test_non_dict_cache_file_starts_fresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cache.json"
            path.write_text("[1, 2, 3]", encoding="utf-8")
            cache = PrefixCache(path=path)
            self.assertIsNone(cache.lookup("anything"))

    def test_lru_eviction_respects_max_entries(self) -> None:
        cache = PrefixCache(max_entries=2)
        cache.update("a", _suggestion("alpha"))
        cache.update("b", _suggestion("bravo"))
        cache.update("c", _suggestion("charlie"))  # evicts least-recently-used "a"
        self.assertIsNone(cache.lookup("a"))
        self.assertIsNotNone(cache.lookup("b"))
        self.assertIsNotNone(cache.lookup("c"))


if __name__ == "__main__":
    unittest.main()
