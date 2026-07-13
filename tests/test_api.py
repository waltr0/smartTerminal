import unittest
from importlib.resources import files

import cybershell
from cybershell import Decision, GuardrailEngine, RiskAssessment, ShellContext, assess_command
from cybershell.kb import CommandKnowledgeBase
from cybershell.text import tokenize


class PublicApiTests(unittest.TestCase):
    def test_assess_command_facade_blocks_root_delete(self) -> None:
        verdict = assess_command("rm -rf /")
        self.assertIsInstance(verdict, RiskAssessment)
        self.assertEqual(verdict.decision, Decision.BLOCK)
        self.assertGreater(verdict.score, 0)

    def test_assess_command_allows_read_only(self) -> None:
        self.assertEqual(assess_command("ss -tulpn").decision, Decision.ALLOW)

    def test_assess_command_respects_mode(self) -> None:
        recon = "nmap -sV --top-ports 100 127.0.0.1"
        self.assertEqual(assess_command(recon, mode="soc").decision, Decision.WARN)
        self.assertEqual(assess_command(recon, mode="lab").decision, Decision.ALLOW)

    def test_assess_command_uses_context(self) -> None:
        ctx = ShellContext(partial_command="env", cwd="/tmp", env={"API_TOKEN": "x"})
        verdict = assess_command("env", context=ctx)
        self.assertEqual(verdict.decision, Decision.WARN)

    def test_public_symbols_are_exported(self) -> None:
        for name in ("assess_command", "GuardrailEngine", "RiskAssessment", "Decision", "SuggestionEngine"):
            self.assertIn(name, cybershell.__all__)
            self.assertTrue(hasattr(cybershell, name))


class TypedMarkerTests(unittest.TestCase):
    def test_py_typed_marker_is_packaged(self) -> None:
        # PEP 561: without this marker, importers get no type information.
        self.assertTrue(files("cybershell").joinpath("py.typed").is_file())


class DeterminismTests(unittest.TestCase):
    def test_packaged_engine_is_deterministic_across_instances(self) -> None:
        a = GuardrailEngine.packaged().assess("rm -rf /etc")
        b = GuardrailEngine.packaged().assess("rm -rf /etc")
        self.assertEqual((a.decision, a.score), (b.decision, b.score))
        self.assertEqual(
            [f.rule_id for f in a.findings], [f.rule_id for f in b.findings]
        )

    def test_search_text_matches_token_index(self) -> None:
        kb = CommandKnowledgeBase.packaged()
        for record in kb.records:
            # The extracted search_text() must reproduce the token set the index
            # was built from — the guarantee that kept retrieval byte-identical.
            self.assertEqual(
                set(tokenize(record.search_text())), kb._record_tokens[record.id]
            )

    def test_retrieval_order_is_stable(self) -> None:
        kb = CommandKnowledgeBase.packaged()
        ctx = ShellContext(partial_command="ssh failed logins", cwd=".")
        first = [hit.record.id for hit in kb.retrieve(ctx, top_k=5)]
        second = [hit.record.id for hit in kb.retrieve(ctx, top_k=5)]
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
