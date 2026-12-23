"""Tells `loglens debug` about failing tests, whose exceptions pytest catches itself."""

import sys


def pytest_exception_interact(node, call, report):
    tell = sys.modules.get("_loglens_report")
    if tell is not None and call.excinfo is not None:
        tell(call.excinfo.value, f"test {node.nodeid}")
