"""Disposable failing control for #180. Close the test PR without merging."""

import pytest


def test_required_security_check_blocks_merge() -> None:
    pytest.fail("Intentional #180 negative control for required status enforcement")
