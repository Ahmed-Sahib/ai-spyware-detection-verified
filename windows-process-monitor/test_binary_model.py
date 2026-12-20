import sys
import types
import unittest
from unittest.mock import patch

from binary_model import executable_format, score_binary


def pe32():
    data = bytearray(96)
    data[:2] = b"MZ"
    data[60:64] = (64).to_bytes(4, "little")
    data[64:68] = b"PE\0\0"
    data[88:90] = b"\x0b\x01"
    return bytes(data)


class FakeBooster:
    def predict(self, rows):
        return [0.8]


class BinaryModelTests(unittest.TestCase):
    def test_format_and_ember_v3_scoring(self):
        package = types.ModuleType("thrember")
        package.__path__ = []
        features = types.ModuleType("thrember.features")

        class Extractor:
            def feature_vector(self, body):
                return [1, 2, 3]

        features.PEFeatureExtractor = Extractor
        artifact = {"models": {"Win32": {"booster": FakeBooster(), "threshold": 0.6}}}
        with patch.dict(sys.modules, {"thrember": package, "thrember.features": features}):
            self.assertEqual(executable_format(pe32()), "Win32")
            result = score_binary(pe32(), artifact)
        self.assertEqual(result, {"format": "Win32", "score": 0.8, "threshold": 0.6, "flagged": True})


if __name__ == "__main__":
    unittest.main()
