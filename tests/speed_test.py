# -*- coding: utf-8 -*-

"""A short message must not keep the caller busy for minutes."""

from __future__ import annotations

import subprocess
import sys

import pytest

# In seconds, start of Python included. Each input takes under a second.
TIME_LIMIT = 20

PLAIN = {
    'on': '"On a, " * 50000',
    'on, header at the end': '"On a, " * 50000 + "wrote:"',
    'on, verbs': '"On a, wrote " * 25000',
    'on, lines': '"On a, b\\n" * 40000',
    'dashes': '"-" * 50000',
    'dashes and spaces': '"- " * 50000',
    'links': '"<http://" * 40000',
    'dates': '"1/1/2026 a@b " * 20000',
    'addresses': '"1/1/2026 " + "a@" * 50000',
    'headers': '"To: a\\n" * 40000',
}
HTML = {
    'nested div': '"<div>" * 50000',
    'nested b': '"<p><b>" * 20000',
    'unmatched end tags': '"<div></b>" * 20000',
    'on in a paragraph': '"<p>" + "On a, " * 20000 + "</p>"',
}


def run(function: str, message: str) -> None:
    # In a process of its own, as nothing else stops a running regex.
    subprocess.run(
        [sys.executable, '-W', 'ignore', '-c',
         'import talon; talon.init(); from talon import quotations; '
         'quotations.%s(%s)' % (function, message)],
        check=True, timeout=TIME_LIMIT)


@pytest.mark.parametrize('message', PLAIN.values(), ids=PLAIN.keys())
def test_plain(message: str) -> None:
    run('extract_from_plain', message)


@pytest.mark.parametrize('message', HTML.values(), ids=HTML.keys())
def test_html(message: str) -> None:
    run('extract_from_html', message)
