# SPDX-License-Identifier: Apache-2.0

import pytest

from license_expression import Licensing


@pytest.mark.parametrize("empty", [None, "", "   "])
def test_dedup_empty_expression_returns_none(empty):
    assert Licensing().dedup(empty) is None


@pytest.mark.parametrize("first, second", [("", "mit"), ("mit", ""), ("", "")])
def test_contains_is_false_for_empty_expressions(first, second):
    assert Licensing().contains(first, second) is False
