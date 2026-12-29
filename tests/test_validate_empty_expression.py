#
# Copyright (c) nexB Inc. and others. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/license-expression for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.

import pytest

from license_expression import get_spdx_licensing


@pytest.mark.parametrize("expression", ["", "   ", "\t\n", None])
def test_validate_empty_expression_has_no_normalized_expression(expression):
    # parse() returns None for empty input, so validate() must not report the
    # string "None" as the normalized expression.
    result = get_spdx_licensing().validate(expression)
    assert result.normalized_expression is None
    assert result.errors == []
    assert result.invalid_symbols == []


def test_validate_non_empty_expression_is_still_normalized():
    result = get_spdx_licensing().validate("mit or apache-2.0")
    assert result.normalized_expression == "MIT OR Apache-2.0"
    assert result.errors == []
