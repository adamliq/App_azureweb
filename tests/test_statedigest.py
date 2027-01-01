"""webprint/statedigest.py: the canonical encoding is the one of
splunk/ui/src/engine/statedigest.js (the same literals as splunk/ui/test/statedigest.test.mjs)."""
import math

import numpy as np

from webprint import statedigest as SD


def h(v) -> str:
    return SD.encode(v).hex()


def test_encoding_matches_the_js_literals():
    assert h(None) == "4e"
    assert h(1) == h(1.0)
    assert h(-0.0) == h(0)
    assert h(math.nan) == "6e000000000000f87f"
    assert h(SD.f32s(np.array([np.nan], dtype=np.float32))) == "6601000000" + "0000c07f"
    assert h("é") == "7302000000c3a9"
    assert h("\ud800") == "7303000000eda080"
    assert h({"b", "a"}) == h({"a", "b"})
    assert h(["b", "a"]) != h(["a", "b"])
    assert h({"b": 1, "a": 2}) == h({"a": 2, "b": 1})
    assert h(np.array([1, 2], dtype=np.int32)) == h(np.array([1, 2], dtype=np.uint8))
    assert h(SD.ints([1, 300])) == "6902000000020100" + "2c01"
    assert h(SD.ints([-1])) == "690100000008ffffffffffffffff"
    assert h(True) == "54" and h(False) == "46"
    assert h(bytearray(b"\x01\x02")) == h(np.array([1, 2], dtype=np.uint32))


def test_first_diff():
    assert SD.first_diff(["a", "b"], ["a", "b"]) == -1
    assert SD.first_diff(["a", "b"], ["a", "c"]) == 1
    assert SD.first_diff(["a"], ["a", "c"]) == 1
