"""Shared pytest fixtures.

The socket guard makes "tests run offline" mechanical instead of a convention. A
test that opens an outbound connection fails, unless it is explicitly marked
``live`` (those are excluded by default in pyproject).
"""

from __future__ import annotations

import socket

import pytest


@pytest.fixture(autouse=True)
def _block_network(request, monkeypatch):
    if request.node.get_closest_marker("live"):
        return
    real_connect = socket.socket.connect
    real_create = socket.create_connection

    def deny(self, address, *args, **kwargs):
        raise RuntimeError(f"network access blocked in tests: {address!r}")

    def deny_create(address, *args, **kwargs):
        raise RuntimeError(f"network access blocked in tests: {address!r}")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket, "create_connection", deny_create)
    yield
    monkeypatch.setattr(socket.socket, "connect", real_connect)
    monkeypatch.setattr(socket, "create_connection", real_create)
