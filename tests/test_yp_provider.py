"""Tests for the yp topology provider."""

from unittest.mock import MagicMock, patch

import pytest
import requests

from keep.contextmanager.contextmanager import ContextManager
from keep.providers.models.provider_config import ProviderConfig
from keep.providers.yp_provider.yp_provider import YpProvider

CATALOG = {
    "index": 1797714940073591,
    "instances": [
        {
            "node": "shiva", "dc": "home", "address": "192.168.2.6",
            "service": {"name": "keep-api", "id": "keep-api", "port": 8080,
                        "tags": ["metrics", "depends_on=postgres:tcp", "depends_on=authentik:https",
                                 "application=keep"],
                        "labels": {"environment": "prod", "team": "infra"},
                        "health": "passing"},
        },
        {
            "node": "shiva", "dc": "home", "address": "192.168.2.6",
            "service": {"name": "keep-ui", "id": "keep-ui", "port": 3000,
                        "tags": ["depends_on=keep-api", "application=keep"], "health": "passing"},
        },
        {
            "node": "ifrit", "dc": "home", "address": "192.168.2.162",
            "service": {"name": "postgres", "id": "postgres", "port": 5432,
                        "tags": ["metrics", "depends_on=nothing-here"], "health": "critical"},
        },
        {
            "node": "node-b", "dc": "home", "address": "192.168.2.12",
            "service": {"name": "postgres", "id": "postgres-replica", "port": 5432,
                        "tags": ["metrics", "replica"], "labels": {"depends_on": "authentik:ldap"},
                        "health": "passing"},
        },
        {
            "node": "shiva", "dc": "home", "address": "192.168.2.6",
            "service": {"name": "authentik", "id": "authentik", "port": 9000, "health": "passing"},
        },
    ],
}


def _response(status=200, body=None):
    r = MagicMock(spec=requests.Response)
    r.status_code = status
    r.json.return_value = body if body is not None else {}
    r.raise_for_status.side_effect = (
        requests.HTTPError(f"{status}") if status >= 400 and status != 503 else None
    )
    return r


@pytest.fixture
def provider():
    cm = MagicMock(spec=ContextManager)
    cm.tenant_id = "test-tenant"
    config = ProviderConfig(
        description="yp",
        authentication={"servers": "http://yp1:8500, http://yp2:8500/", "dc": "home"},
    )
    return YpProvider(context_manager=cm, provider_id="yp-test", config=config)


def test_servers_are_parsed_and_trailing_slash_dropped(provider):
    assert provider._servers == ["http://yp1:8500", "http://yp2:8500"]


def test_bad_health_rejected():
    cm = MagicMock(spec=ContextManager)
    with pytest.raises(ValueError):
        YpProvider(cm, "x", ProviderConfig(authentication={"servers": "http://a", "health": "ok"}))


@patch("keep.providers.yp_provider.yp_provider.requests.get")
def test_pull_topology_maps_services_and_tags(mock_get, provider):
    mock_get.return_value = _response(200, CATALOG)

    topology, applications = provider.pull_topology()
    by_name = {s.service: s for s in topology}

    # one Keep service per yp service name
    assert set(by_name) == {"keep-api", "keep-ui", "postgres", "authentik"}

    keep_api = by_name["keep-api"]
    assert keep_api.source_provider_id == "yp-test"
    assert keep_api.dependencies == {"postgres": "tcp", "authentik": "https"}
    assert keep_api.tags == ["metrics"]  # depends_on / application tags stripped
    assert keep_api.environment == "prod" and keep_api.team == "infra"
    assert keep_api.ip_address == "192.168.2.6"

    assert by_name["keep-ui"].dependencies == {"keep-api": "unknown"}
    assert by_name["keep-ui"].environment == "unknown"

    postgres = by_name["postgres"]
    # two instances merged; unknown target dropped; label form of depends_on honoured
    assert postgres.dependencies == {"authentik": "ldap"}
    assert postgres.tags == ["metrics", "replica"]
    assert postgres.ip_address == "192.168.2.162, 192.168.2.12"
    assert "2 instances" in postgres.description and "critical" in postgres.description

    assert applications == {"keep": {"services": ["keep-api", "keep-ui"]}}

    mock_get.assert_called_once()
    args, kwargs = mock_get.call_args
    assert args[0] == "http://yp1:8500/v1/services"
    assert kwargs["params"] == {"health": "any", "dc": "home"}


@patch("keep.providers.yp_provider.yp_provider.requests.get")
def test_falls_back_to_next_server_on_503(mock_get, provider):
    mock_get.side_effect = [_response(503), _response(200, CATALOG)]
    topology, _ = provider.pull_topology()
    assert len(topology) == 4
    assert mock_get.call_args_list[1][0][0] == "http://yp2:8500/v1/services"


@patch("keep.providers.yp_provider.yp_provider.requests.get")
def test_validate_scopes_reports_error(mock_get, provider):
    mock_get.side_effect = requests.ConnectionError("refused")
    scopes = provider.validate_scopes()
    assert scopes["read"] is not True and "refused" in scopes["read"]


@patch("keep.providers.yp_provider.yp_provider.requests.get")
def test_ca_certificate_written_to_file_and_disposed(mock_get):
    cm = MagicMock(spec=ContextManager)
    p = YpProvider(cm, "x", ProviderConfig(authentication={
        "servers": "https://yp:8500", "ca_certificate": "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n"}))
    mock_get.return_value = _response(200, {"instances": []})
    p.pull_topology()
    verify = mock_get.call_args[1]["verify"]
    assert isinstance(verify, str) and open(verify).read().startswith("-----BEGIN")
    p.dispose()
    import os
    assert not os.path.exists(verify)
