import unittest

from cybershell.data_loader import load_json_resource


class DataLoaderTests(unittest.TestCase):
    def test_loads_packaged_resource(self) -> None:
        data = load_json_resource("policies.json")
        self.assertIn("policies", data)

    def test_missing_resource_raises_clear_error(self) -> None:
        with self.assertRaises(FileNotFoundError) as ctx:
            load_json_resource("does_not_exist.json")
        message = str(ctx.exception)
        self.assertIn("does_not_exist.json", message)
        self.assertIn("reinstall", message.lower())


if __name__ == "__main__":
    unittest.main()
