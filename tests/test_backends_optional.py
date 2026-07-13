import importlib.util
import unittest

from cybershell.backends import (
    OPTIONAL_BACKENDS,
    LocalGgufGenerator,
    optional_backend_status,
)
from cybershell.models import ShellContext


def _have(module: str) -> bool:
    return importlib.util.find_spec(module) is not None


class BackendStatusTests(unittest.TestCase):
    def test_status_lists_every_optional_backend(self) -> None:
        statuses = {s.name for s in optional_backend_status()}
        self.assertEqual(statuses, set(OPTIONAL_BACKENDS))

    def test_status_availability_matches_import_probe(self) -> None:
        for status in optional_backend_status():
            self.assertEqual(status.available, _have(status.import_name))


class FaissBackendSmokeTests(unittest.TestCase):
    def setUp(self) -> None:
        for module in ("faiss", "numpy", "sentence_transformers"):
            if not _have(module):
                self.skipTest(f"optional dependency {module!r} not installed")

    def test_faiss_retrieval_smoke(self) -> None:
        from cybershell.backends import FaissHnswKnowledgeBase

        kb = FaissHnswKnowledgeBase.packaged()
        ctx = ShellContext(partial_command="git status", cwd="/repo")
        self.assertIsInstance(kb.retrieve(ctx, top_k=3), list)


class GgufGuardTests(unittest.TestCase):
    def test_missing_llama_cpp_raises_clear_runtime_error(self) -> None:
        if _have("llama_cpp"):
            self.skipTest("llama_cpp installed; import-guard path not exercised")
        with self.assertRaises(RuntimeError):
            LocalGgufGenerator("nonexistent-model.gguf")


if __name__ == "__main__":
    unittest.main()
