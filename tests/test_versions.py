import pytest

from kevassets.versions import compare, parse


def test_parse_plain_numbers():
    assert parse("2.14.1") == [2, 14, 1]


@pytest.mark.parametrize("text", ["", None, "1.0.1f", "13.1-48.47", "2019 CU12", "1..2", "v2"])
def test_parse_refuses_anything_else(text):
    assert parse(text) is None


def test_compare_is_numeric_and_pads_with_zeros():
    assert compare([2, 10], [2, 9]) == 1
    assert compare([2, 0], [2, 0, 0]) == 0
    assert compare([2], [2, 0, 1]) == -1
