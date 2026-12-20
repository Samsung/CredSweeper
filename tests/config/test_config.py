from unittest import TestCase

from credsweeper.paths import DEFAULT_CONFIG_PATH
from credsweeper.utils.util import Util


class ConfigTest(TestCase):

    def test_extension_check_p(self):
        config = Util.json_load(DEFAULT_CONFIG_PATH)
        self.assertIsNotNone(config)
        self.assertTrue(isinstance(config, dict))
        self.assertIn("exclude", config.keys())
        self.assertTrue(isinstance(config["exclude"], dict))
        self.assertIn("containers", config["exclude"].keys())
        self.assertTrue(isinstance(config["exclude"]["containers"], list))
        self.assertIn("extension", config["exclude"].keys())
        self.assertTrue(isinstance(config["exclude"]["extension"], list))
        container_set = set(config["exclude"]["containers"])
        extension_set = set(config["exclude"]["extension"])
        # the sets MUST have no intersection
        self.assertFalse(container_set.intersection(extension_set))
        # all extensions MUST be in lower
        self.assertTrue(all(i.islower() for i in container_set))
        self.assertTrue(all(i.islower() for i in extension_set))
