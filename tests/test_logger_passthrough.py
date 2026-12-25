"""Ragnar's Logger wrapper must accept the standard logging call forms.

Its methods were (self, message) only, so the stdlib style
``logger.error("GC9A01 render error: %s", exc)`` raised TypeError, mostly from
inside except blocks, ending the loop the handler was meant to protect.
"""
import logging
import uuid

import pytest

from logger import Logger


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)


@pytest.fixture
def log():
    lg = Logger(name="test-passthrough-%s" % uuid.uuid4().hex,
                level=logging.DEBUG, enable_file_logging=False)
    cap = _Capture()
    lg.logger.addHandler(cap)
    yield lg, cap
    lg.logger.removeHandler(cap)


@pytest.mark.parametrize("method", ["debug", "info", "warning", "error", "critical"])
def test_percent_args_are_formatted(log, method):
    lg, cap = log
    getattr(lg, method)("render error on %s: %s", "gc9a01", ValueError("boom"))
    assert cap.records[-1].getMessage() == "render error on gc9a01: boom"


def test_exc_info_keyword_is_passed_through(log):
    lg, cap = log
    try:
        raise RuntimeError("kaboom")
    except RuntimeError:
        lg.error("failed: %s", "step", exc_info=True)
    assert cap.records[-1].exc_info[0] is RuntimeError


def test_success_takes_args_and_keeps_leading_newline(log):
    lg, cap = log
    lg.success("joined %s", "HomeNet")
    assert cap.records[-1].getMessage() == "\njoined HomeNet"


def test_plain_message_with_percent_sign_is_untouched(log):
    lg, cap = log
    lg.info("CPU at 100% (fan 50%)")
    assert cap.records[-1].getMessage() == "CPU at 100% (fan 50%)"
