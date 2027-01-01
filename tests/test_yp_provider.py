"""Tests for the yp topology provider."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from uuid import UUID as UUIDType, uuid4

import pytest
import requests

from keep.api.core.db import DestinationIncidentNotFound
from keep.api.core.dependencies import SINGLE_TENANT_UUID
from keep.api.models.action_type import ActionType
from keep.api.models.db.incident import Incident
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
def test_ignore_tag_prefixes_are_left_off_the_service(mock_get):
    cm = MagicMock(spec=ContextManager)
    p = YpProvider(cm, "x", ProviderConfig(authentication={
        "servers": "http://yp:8500", "ignore_tag_prefixes": "traefik., prometheus."}))
    mock_get.return_value = _response(200, {"instances": [{
        "node": "n", "dc": "home", "address": "10.0.0.1",
        "service": {"name": "keep-api", "id": "keep-api", "port": 8080, "health": "passing",
                    "tags": ["traefik.enable=true", "traefik.http.routers.k.rule=Host(`k`)",
                             "prometheus.enable=true", "metrics", "depends_on=postgres:tcp",
                             "application=keep"]},
    }, {
        "node": "n", "dc": "home", "address": "10.0.0.2",
        "service": {"name": "postgres", "id": "postgres", "port": 5432, "health": "passing"},
    }]})
    topology, applications = p.pull_topology()
    by_name = {s.service: s for s in topology}
    assert by_name["keep-api"].tags == ["metrics"]
    # the convention tags are still interpreted, only the copy is suppressed
    assert by_name["keep-api"].dependencies == {"postgres": "tcp"}
    assert applications == {"keep": {"services": ["keep-api"]}}


def test_ignore_tag_prefixes_default_keeps_every_tag(provider):
    assert provider._ignore_tag_prefixes == ()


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


# --- Nomad task group -> namespace ----------------------------------------------------

UUID = "0123abcd-4567-89ef-0123-456789abcdef"


def _bridge_inst(name, group_and_port, tags=None, labels=None, node="n1", bridge=True, sid=None):
    """An instance the way the Nomad bridge registers it: service.id is
    _nomad-task-<alloc>-group-<group>-<service>-<port label>, service.labels carries
    external-source=nomad."""
    all_labels = dict(labels or {})
    if bridge:
        all_labels["external-source"] = "nomad"
    return {
        "node": node, "dc": "home", "address": "10.0.0.1",
        "service": {
            "name": name,
            "id": sid if sid is not None else f"_nomad-task-{UUID}-group-{group_and_port}",
            "port": 80, "tags": tags or [], "labels": all_labels, "health": "passing",
        },
    }


def _pull(provider, *instances):
    with patch("keep.providers.yp_provider.yp_provider.requests.get") as mock_get, \
            patch.object(provider, "logger") as logger:
        mock_get.return_value = _response(200, {"instances": list(instances)})
        topology, _ = provider.pull_topology()
    return {s.service: s for s in topology}, logger


@pytest.mark.parametrize(
    "name, suffix, expected",
    [
        ("keep-api", "keep-keep-api-api", "keep"),
        ("ergo-api", "ergo-ergo-api-api", "ergo"),
        ("home-assistant", "home_assistant-home-assistant-home_assistant", "home_assistant"),
        ("govee2mqtt", "govee2mqtt-govee2mqtt-", "govee2mqtt"),
    ],
)
def test_namespace_parsed_from_bridge_id(provider, name, suffix, expected):
    by_name, logger = _pull(provider, _bridge_inst(name, suffix))
    assert by_name[name].namespace == expected
    logger.warning.assert_not_called()


def test_nomad_group_tag_overrides_parse_and_is_stripped(provider):
    by_name, logger = _pull(
        provider,
        _bridge_inst("keep-api", "keep-keep-api-api", tags=["metrics", "nomad_group=x"]),
    )
    assert by_name["keep-api"].namespace == "x"
    assert by_name["keep-api"].tags == ["metrics", f"nomad_alloc={UUID}"]
    logger.warning.assert_not_called()


def test_bridge_instances_add_one_nomad_alloc_tag_each(provider):
    """Every bridge instance contributes `nomad_alloc=<alloc id>`; a hand-registered
    instance contributes none; the alloc is known even when the group tail does not
    parse (the alloc id is the fixed-width prefix)."""
    other = "fedcba98-7654-3210-fedc-ba9876543210"
    inst_a = _bridge_inst("postgres", "postgres-postgres-db", tags=["metrics"], node="n1")
    inst_b = _bridge_inst("postgres", "postgres-postgres-db", node="n2")
    inst_b["service"]["id"] = f"_nomad-task-{other}-group-postgres-postgres-db"
    inst_c = _bridge_inst("postgres", "", bridge=False, sid="postgres-hand", node="n3")
    inst_d = _bridge_inst("postgres", "garbage", node="n4")
    by_name, _ = _pull(provider, inst_a, inst_b, inst_c, inst_d)
    assert by_name["postgres"].tags == [
        "metrics",
        f"nomad_alloc={UUID}",  # inst_a and inst_d share the fixture alloc id
        f"nomad_alloc={other}",
    ]
    assert by_name["postgres"].namespace == "postgres"


def test_non_bridge_service_has_no_nomad_alloc_tag(provider):
    by_name, _ = _pull(provider, _bridge_inst("hand", "", bridge=False, sid="hand", tags=["a"]))
    assert by_name["hand"].tags == ["a"]


def test_nomad_group_tag_works_without_bridge_label(provider):
    by_name, _ = _pull(
        provider, _bridge_inst("hand", "", tags=["nomad_group=x"], bridge=False, sid="hand")
    )
    assert by_name["hand"].namespace == "x"
    assert by_name["hand"].tags is None


def test_non_bridge_instance_has_no_namespace_and_no_warning(provider):
    by_name, logger = _pull(provider, _bridge_inst("keep-api", "", bridge=False, sid="keep-api"))
    assert by_name["keep-api"].namespace is None
    logger.warning.assert_not_called()


def test_unparsable_bridge_id_warns_and_leaves_namespace_unset(provider):
    by_name, logger = _pull(provider, _bridge_inst("keep-api", "", sid="_nomad-task-not-an-id"))
    assert by_name["keep-api"].namespace is None
    assert logger.warning.call_count == 1


def test_bridge_id_without_service_name_warns(provider):
    by_name, logger = _pull(provider, _bridge_inst("keep-api", "keep-other-api"))
    assert by_name["keep-api"].namespace is None
    assert logger.warning.call_count == 1


def test_instances_with_different_groups_warn_once_and_leave_namespace_unset(provider):
    by_name, logger = _pull(
        provider,
        _bridge_inst("keep-api", "keep-keep-api-api", node="n1"),
        _bridge_inst("keep-api", "other-keep-api-api", node="n2"),
    )
    assert by_name["keep-api"].namespace is None
    assert logger.warning.call_count == 1


def test_instances_with_same_group_keep_it(provider):
    by_name, logger = _pull(
        provider,
        _bridge_inst("keep-api", "keep-keep-api-api", node="n1"),
        _bridge_inst("keep-api", "keep-keep-api-api", node="n2"),
    )
    assert by_name["keep-api"].namespace == "keep"
    logger.warning.assert_not_called()


def test_partial_parse_uses_parsed_groups_and_warns_for_the_bad_id(provider):
    by_name, logger = _pull(
        provider,
        _bridge_inst("keep-api", "keep-keep-api-api", node="n1"),
        _bridge_inst("keep-api", "", sid="_nomad-task-bad", node="n2"),
    )
    assert by_name["keep-api"].namespace == "keep"
    assert logger.warning.call_count == 1


def test_explicit_namespace_label_wins_over_tag_and_id(provider):
    by_name, logger = _pull(
        provider,
        _bridge_inst(
            "keep-api", "keep-keep-api-api",
            tags=["nomad_group=x"], labels={"namespace": "explicit"},
        ),
    )
    assert by_name["keep-api"].namespace == "explicit"
    assert by_name["keep-api"].tags is None
    logger.warning.assert_not_called()

# --- correlate_incident ------------------------------------------------------------------

MODULE = "keep.providers.yp_provider.yp_provider"
TENANT = "test-tenant"
ROOT_CAUSE_COMMENT = "merged into HL root cause: {}"


class World:
    """In-memory stand-in for the DB functions the action calls."""

    def __init__(self):
        self.incidents = {}
        self.alerts = {}
        self.edges = {}
        self.now = datetime.now(timezone.utc).replace(tzinfo=None)

    def incident(
        self,
        *services,
        age=timedelta(minutes=1),
        status="firing",
        rule_fingerprint="",
        alerts=None,
    ):
        """Add an incident created `age` ago whose alerts carry `services`."""
        inc = SimpleNamespace(
            id=uuid4(),
            status=status,
            creation_time=self.now - age,
            rule_fingerprint=rule_fingerprint,
            merged_into_incident_id=None,
            is_candidate=False,
        )
        self.incidents[inc.id] = inc
        self.alerts[inc.id] = (
            alerts
            if alerts is not None
            else [SimpleNamespace(event={"service": s}) for s in services]
        )
        return inc

    # fakes for the patched functions
    def get_incident_by_id(self, tenant_id, incident_id):
        return self.incidents.get(UUIDType(str(incident_id)))

    def get_incident_alerts_by_incident_id(self, tenant_id, incident_id, **kwargs):
        alerts = self.alerts.get(UUIDType(str(incident_id)), [])
        return alerts, len(alerts)

    def open_incidents(self, tenant_id, exclude_id, created_after, rule_fingerprint=None):
        return [
            i
            for i in self.incidents.values()
            if i.id != exclude_id
            and i.status in ("firing", "acknowledged")
            and i.creation_time >= created_after
            and (not rule_fingerprint or i.rule_fingerprint == rule_fingerprint)
        ]

    def topology(self, tenant_id, session, **kwargs):
        services = set(self.edges) | {d for deps in self.edges.values() for d in deps}
        return [
            SimpleNamespace(
                service=s,
                dependencies=[SimpleNamespace(serviceName=d) for d in self.edges.get(s, [])],
            )
            for s in sorted(services)
        ]

    def merge(self, tenant_id, source_ids, destination_id, merged_by=None):
        for sid in source_ids:
            self.incidents[sid].status = "merged"
            self.incidents[sid].merged_into_incident_id = destination_id
            self.alerts[destination_id] += self.alerts.pop(sid)
        return list(source_ids), []


@pytest.fixture
def world(provider):
    w = World()
    with patch(f"{MODULE}.Session"), patch(f"{MODULE}.engine"), patch(
        f"{MODULE}.get_incident_by_id", side_effect=w.get_incident_by_id
    ), patch(
        f"{MODULE}.get_incident_alerts_by_incident_id",
        side_effect=w.get_incident_alerts_by_incident_id,
    ), patch.object(
        YpProvider, "_open_incidents", side_effect=w.open_incidents
    ), patch(
        f"{MODULE}.TopologiesService.get_all_topology_data", side_effect=w.topology
    ) as topology, patch(
        f"{MODULE}.merge_incidents_to_id", side_effect=w.merge
    ) as merge, patch(
        f"{MODULE}.add_audit"
    ) as audit:
        w.provider, w.topology_mock, w.merge_mock, w.audit_mock = (
            provider,
            topology,
            merge,
            audit,
        )
        w.correlate = lambda inc, **kw: provider._notify(
            action="correlate_incident", incident_id=str(inc.id), **kw
        )
        yield w


def assert_merged(world, source, destination, service):
    world.merge_mock.assert_any_call(TENANT, [source.id], destination.id, "yp-provider")
    world.audit_mock.assert_any_call(
        TENANT,
        str(destination.id),
        "yp-provider",
        ActionType.INCIDENT_COMMENT,
        ROOT_CAUSE_COMMENT.format(service),
    )


def test_root_with_two_dependents_leaves_one_open_incident(world):
    world.edges = {"authentik": ["postgres"], "keep-api": ["postgres"], "postgres": []}
    root = world.incident("postgres", age=timedelta(minutes=5))
    a = world.incident("authentik", age=timedelta(minutes=2))
    b = world.incident("keep-api", age=timedelta(minutes=1))

    ra, rb, rr = world.correlate(a), world.correlate(b), world.correlate(root)

    assert_merged(world, a, root, "postgres")
    assert_merged(world, b, root, "postgres")
    assert world.merge_mock.call_count == 2
    assert world.audit_mock.call_count == 2
    assert ra["merged"] and ra["merged_into_incident_id"] == str(root.id)
    assert rb["merged"] and rb["root_cause"] == "postgres"
    assert not rr["merged"]  # the root is left alone
    assert [i.id for i in world.incidents.values() if i.status == "firing"] == [root.id]
    # postgres has no dependencies of its own: it is only visible with include_empty_deps
    assert world.topology_mock.call_args.kwargs["include_empty_deps"] is True


def test_dependent_merges_into_most_upstream_incident(world):
    world.edges = {"keep-ui": ["keep-api"], "keep-api": ["postgres"], "postgres": []}
    mid = world.incident("keep-api", age=timedelta(minutes=5))
    root = world.incident("postgres", age=timedelta(minutes=1))  # newer, but upstream
    ui = world.incident("keep-ui")

    world.correlate(ui)

    assert_merged(world, ui, root, "postgres")
    assert world.merge_mock.call_count == 1
    assert mid.status == "firing"


def test_same_depth_candidates_tie_break_on_oldest(world):
    world.edges = {"app": ["db1", "db2"], "db1": [], "db2": []}
    world.incident("db1", age=timedelta(minutes=2))
    older = world.incident("db2", age=timedelta(minutes=6))
    app = world.incident("app")

    world.correlate(app)

    assert_merged(world, app, older, "db2")


def test_two_independent_roots_stay_two_incidents(world):
    world.edges = {"authentik": ["postgres"], "immich": ["redis"], "postgres": [], "redis": []}
    pg = world.incident("postgres")
    redis = world.incident("redis")

    world.correlate(pg)
    world.correlate(redis)

    world.merge_mock.assert_not_called()
    world.audit_mock.assert_not_called()
    assert pg.status == redis.status == "firing"

    # and a dependent of one goes to that one only
    imm = world.incident("immich")
    world.correlate(imm)
    assert_merged(world, imm, redis, "redis")
    assert world.merge_mock.call_count == 1


def test_dependent_alone_is_untouched(world):
    world.edges = {"authentik": ["postgres"], "postgres": []}
    alone = world.incident("authentik")
    unrelated = world.incident("immich")

    result = world.correlate(alone)

    world.merge_mock.assert_not_called()
    world.audit_mock.assert_not_called()
    assert result["merged"] is False
    assert alone.status == unrelated.status == "firing"


def test_cycle_terminates_and_merges_into_oldest(world):
    world.edges = {"a": ["b"], "b": ["a"], "c": ["a"], "loop": ["loop"]}
    a = world.incident("a", age=timedelta(minutes=10))
    world.incident("b", age=timedelta(minutes=5))
    c = world.incident("c")
    loop = world.incident("loop", age=timedelta(minutes=2))

    result = world.correlate(c)  # must not hang or raise

    assert_merged(world, c, a, "a")
    assert result["root_cause"] == "a"
    assert world.correlate(loop)["merged"] is False  # self-loop: nothing upstream


def test_services_not_in_topology_are_ignored(world):
    world.edges = {"postgres": []}
    world.incident("postgres")
    other = world.incident("nobody-knows-me")

    assert world.correlate(other)["merged"] is False
    world.merge_mock.assert_not_called()


def test_lookback_defaults_to_15_minutes_and_is_configurable(world):
    world.edges = {"authentik": ["postgres"], "postgres": []}
    root = world.incident("postgres", age=timedelta(minutes=20))
    dep = world.incident("authentik")

    assert world.correlate(dep)["merged"] is False
    assert world.correlate(dep, lookback_minutes=10)["merged"] is False

    assert world.correlate(dep, lookback_minutes="30")["merged"] is True  # string from a workflow
    assert_merged(world, dep, root, "postgres")


def test_acknowledged_root_counts_as_open_but_resolved_does_not(world):
    world.edges = {"authentik": ["postgres"], "postgres": []}
    world.incident("postgres", status="resolved")
    a = world.incident("authentik")
    assert world.correlate(a)["merged"] is False

    acked = world.incident("postgres", status="acknowledged")
    assert world.correlate(a)["merged"] is True
    assert_merged(world, a, acked, "postgres")


DUP_KEY = "host-shiva"


def test_duplicate_rule_key_within_60s_is_merged_into_the_older(world):
    first = world.incident(age=timedelta(seconds=40), rule_fingerprint=DUP_KEY, alerts=[SimpleNamespace(event={})])
    second = world.incident(age=timedelta(seconds=5), rule_fingerprint=DUP_KEY, alerts=[SimpleNamespace(event={})])

    result = world.correlate(second)

    world.merge_mock.assert_called_once_with(TENANT, [second.id], first.id, "yp-provider")
    assert result["merged"] and result["merged_into_incident_id"] == str(first.id)
    assert world.audit_mock.call_args.args[1] == str(first.id)
    # the older incident is not pulled into the newer one
    world.merge_mock.reset_mock()
    assert world.correlate(first)["merged"] is False
    world.merge_mock.assert_not_called()


def test_duplicate_rule_key_beyond_60s_is_not_merged(world):
    world.incident(age=timedelta(seconds=100), rule_fingerprint=DUP_KEY, alerts=[SimpleNamespace(event={})])
    second = world.incident(age=timedelta(seconds=5), rule_fingerprint=DUP_KEY, alerts=[SimpleNamespace(event={})])

    assert world.correlate(second, lookback_minutes=15)["merged"] is False
    world.merge_mock.assert_not_called()


def test_duplicate_rule_needs_a_key_and_the_same_key(world):
    world.incident(age=timedelta(seconds=20), rule_fingerprint="", alerts=[SimpleNamespace(event={})])
    world.incident(age=timedelta(seconds=20), rule_fingerprint="other", alerts=[SimpleNamespace(event={})])
    no_key = world.incident(age=timedelta(seconds=5), rule_fingerprint="", alerts=[SimpleNamespace(event={})])
    keyed = world.incident(age=timedelta(seconds=5), rule_fingerprint=DUP_KEY, alerts=[SimpleNamespace(event={})])

    assert world.correlate(no_key)["merged"] is False
    assert world.correlate(keyed)["merged"] is False
    world.merge_mock.assert_not_called()


def test_upstream_incident_wins_over_duplicate(world):
    world.edges = {"authentik": ["postgres"], "postgres": []}
    root = world.incident("postgres", age=timedelta(minutes=3))
    world.incident("authentik", age=timedelta(seconds=30), rule_fingerprint=DUP_KEY)
    second = world.incident("authentik", age=timedelta(seconds=5), rule_fingerprint=DUP_KEY)

    world.correlate(second)

    assert_merged(world, second, root, "postgres")


@pytest.mark.parametrize("status", ["merged", "resolved", "deleted"])
def test_incident_that_is_not_open_is_a_noop(world, status):
    world.edges = {"authentik": ["postgres"], "postgres": []}
    world.incident("postgres")
    done = world.incident("authentik", status=status)

    result = world.correlate(done)

    assert result["merged"] is False
    world.merge_mock.assert_not_called()
    world.audit_mock.assert_not_called()


def test_incident_without_alerts_or_unknown_is_a_noop(world):
    world.edges = {"authentik": ["postgres"], "postgres": []}
    world.incident("postgres")
    empty = world.incident(alerts=[])

    assert world.correlate(empty)["merged"] is False
    assert world.correlate(SimpleNamespace(id=uuid4()))["merged"] is False
    world.merge_mock.assert_not_called()


def test_running_twice_merges_once(world):
    world.edges = {"authentik": ["postgres"], "postgres": []}
    root = world.incident("postgres", age=timedelta(minutes=5))
    dep = world.incident("authentik")

    first, second = world.correlate(dep), world.correlate(dep)

    assert first["merged"] and not second["merged"]
    assert world.merge_mock.call_count == 1
    assert world.audit_mock.call_count == 1
    assert dep.merged_into_incident_id == root.id


def test_failed_merge_raises_and_leaves_no_comment(world):
    world.edges = {"authentik": ["postgres"], "postgres": []}
    world.incident("postgres", age=timedelta(minutes=5))
    dep = world.incident("authentik")
    world.merge_mock.side_effect = lambda t, src, dst, by: ([], list(src))

    with pytest.raises(RuntimeError):
        world.correlate(dep)
    world.audit_mock.assert_not_called()


def test_vanished_destination_is_a_noop(world):
    world.edges = {"authentik": ["postgres"], "postgres": []}
    world.incident("postgres", age=timedelta(minutes=5))
    dep = world.incident("authentik")
    world.merge_mock.side_effect = DestinationIncidentNotFound("gone")

    assert world.correlate(dep)["merged"] is False
    world.audit_mock.assert_not_called()


def test_notify_validates_its_arguments(world):
    with pytest.raises(ValueError):
        world.provider._notify(action="nope", incident_id="x")
    with pytest.raises(ValueError):
        world.provider._notify(action="correlate_incident")
    for bad in (0, -1, "soon"):
        with pytest.raises(ValueError):
            world.provider._notify(
                action="correlate_incident", incident_id="x", lookback_minutes=bad
            )


def test_open_incidents_query(db_session, provider):
    """The real query: open, not a candidate, in the window, same tenant, optional key."""
    now = datetime.utcnow()
    running_number = iter(range(1, 100))

    def add(
        status="firing",
        age=timedelta(minutes=1),
        key="",
        candidate=False,
        tenant=SINGLE_TENANT_UUID,
    ):
        inc = Incident(
            id=uuid4(),
            tenant_id=tenant,
            # Explicit: the before_insert hook computes max+1 per row, and all rows
            # here go out in one flush, so they would all get the same number and
            # trip the (tenant_id, running_number) unique index.
            running_number=next(running_number),
            user_generated_name="t",
            status=status,
            creation_time=now - age,
            rule_fingerprint=key,
            is_candidate=candidate,
        )
        db_session.add(inc)
        return inc

    me = add()
    firing = add(key="k")
    acked = add("acknowledged", key="k")
    add("resolved")
    add("merged")
    add(age=timedelta(minutes=30))
    add(candidate=True)
    other = add(key="other")
    db_session.commit()

    with patch(f"{MODULE}.engine", db_session.get_bind()):
        window = now - timedelta(minutes=15)
        got = provider._open_incidents(SINGLE_TENANT_UUID, me.id, window)
        keyed = provider._open_incidents(SINGLE_TENANT_UUID, me.id, window, "k")

    assert me.id not in {i.id for i in got}
    assert {i.id for i in got} == {firing.id, acked.id, other.id}
    assert {i.id for i in keyed} == {firing.id, acked.id}
