"""Shared pytest fixtures for local mock web targets (A3)."""

from __future__ import annotations

import pytest

from tests.fixtures.credibility_servers import (
    AuthRequiredTransport,
    CatchAllSPATransport,
    JsonEchoTransport,
    PublicResourceTransport,
)


@pytest.fixture
def catchall_spa_transport() -> CatchAllSPATransport:
    return CatchAllSPATransport()


@pytest.fixture
def json_echo_transport() -> JsonEchoTransport:
    return JsonEchoTransport()


@pytest.fixture
def auth_required_transport() -> AuthRequiredTransport:
    return AuthRequiredTransport()


@pytest.fixture
def public_resource_transport() -> PublicResourceTransport:
    return PublicResourceTransport()
