"""
yp provider: pulls the service catalog of a yp (https://github.com/the-maldridge/yp)
server and maps it to Keep's service topology.

yp knows which services run where and whether they are healthy, but it has no notion of
dependencies. Edges are therefore declared on the yp service files themselves, as tags:

    name: keep-api
    port: 8080
    tags: [metrics, "depends_on=postgres:tcp", "depends_on=authentik:https"]
    labels: {environment: prod, team: infra, application: keep}

`depends_on=<service>[:<protocol>]` makes an edge to another yp service. Other tags are
copied onto the Keep service, except those starting with one of `ignore_tag_prefixes`
(router configuration such as `traefik.*`, for instance). Labels fill the
optional Keep fields (environment, team, email, slack, category, namespace, repository,
description); `application=<name>` (label or tag) groups services into a Keep application.

`namespace` is also filled for services the Nomad bridge registered: the task group is parsed
out of the instance id (_nomad-task-<alloc>-group-<group>-<service>-<port label>) when the
instance has label external-source=nomad. A `nomad_group=<group>` tag overrides the parse; a
`namespace` label overrides both. Each such instance also adds a `nomad_alloc=<alloc id>` tag to
the service, so a mapping rule with the matcher `alloc_id` (a tag attribute, see
get_topology_data_by_dynamic_matcher) enriches an alert that only carries its allocation id.
"""

import dataclasses
import os
import re
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

import pydantic
import requests
from sqlmodel import Session, col, select

from keep.api.core.db import (
    DestinationIncidentNotFound,
    add_audit,
    engine,
    get_incident_alerts_by_incident_id,
    get_incident_by_id,
    merge_incidents_to_id,
)
from keep.api.models.action_type import ActionType
from keep.api.models.db.incident import Incident, IncidentStatus
from keep.api.models.db.topology import TopologyServiceInDto
from keep.contextmanager.contextmanager import ContextManager
from keep.providers.base.base_provider import BaseTopologyProvider
from keep.providers.models.provider_config import ProviderConfig, ProviderScope
from keep.topologies.topologies_service import TopologiesService

# Labels copied as-is onto the Keep service when present.
PASSTHROUGH_LABELS = (
    "environment",
    "team",
    "email",
    "slack",
    "category",
    "namespace",
    "repository",
    "description",
)

# Instances registered by the Nomad bridge carry label external-source=nomad and an id of
# _nomad-task-<alloc uuid>-group-<group>-<service>-<port label>.
NOMAD_ID_RE = re.compile(r"^_nomad-task-([0-9a-f-]{36})-group-(.+)$")
NOMAD_GROUP_TAG_PREFIX = "nomad_group="
# One tag per Nomad allocation of the service, `nomad_alloc=<alloc id>`. A mapping rule
# with the matcher `alloc_id` resolves through it (get_topology_data_by_dynamic_matcher
# looks up non-column matchers as `<key>=<value>` tags), so a log-based alert that only
# knows its alloc id lands on the right service without any naming convention.
NOMAD_ALLOC_TAG_PREFIX = "nomad_alloc="

CORRELATE_INCIDENT = "correlate_incident"
DEFAULT_LOOKBACK_MINUTES = 15
# Two incidents with the same rule grouping key created this close are one incident.
DUPLICATE_WINDOW_SECONDS = 60
# `merged_by` recorded on the merged incident and author of the incident comment.
MERGED_BY = "yp-provider"


def _naive_utc(value: datetime) -> datetime:
    """Incident.creation_time is stored as naive UTC; compare like with like."""
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


@pydantic.dataclasses.dataclass
class YpProviderAuthConfig:
    """
    yp connection settings. Reading the catalog needs no credentials; only the URL and,
    for https servers, the CA that signs them.
    """

    servers: str = dataclasses.field(
        metadata={
            "required": True,
            "description": "yp server URL(s), comma separated. Any one server is enough; they are tried in order.",
            "hint": "https://yp1.dc1.example.net:8500,https://yp2.dc1.example.net:8500",
        },
    )
    dc: str = dataclasses.field(
        default="",
        metadata={
            "required": False,
            "description": "Datacenter to read. Empty = the server's own; 'any' = every datacenter (services with the same name in two datacenters are merged into one node).",
            "hint": "dc1",
        },
    )
    health: str = dataclasses.field(
        default="any",
        metadata={
            "required": False,
            "description": "Worst health to include: passing, warning, critical or any. 'any' keeps failing and drained services on the map, which is what you want for topology.",
            "hint": "any",
        },
    )
    depends_on_prefix: str = dataclasses.field(
        default="depends_on=",
        metadata={
            "required": False,
            "description": "Tag prefix that declares a dependency: PREFIX followed by the service name and an optional :protocol, such as depends_on=postgres:tcp.",
            "hint": "depends_on=",
        },
    )
    ignore_tag_prefixes: str = dataclasses.field(
        default="",
        metadata={
            "required": False,
            "description": "Comma separated tag prefixes to leave off the Keep service, such as traefik. for router configuration tags that carry no topology information.",
            "hint": "traefik.,prometheus.",
        },
    )
    default_environment: str = dataclasses.field(
        default="unknown",
        metadata={
            "required": False,
            "description": "Environment given to services whose yp labels do not set one.",
            "hint": "production",
        },
    )
    ca_certificate: Optional[str] = dataclasses.field(
        default=None,
        metadata={
            "required": False,
            "description": "PEM of the CA that signs the yp servers' certificates, for https servers with a private CA.",
            "hint": "-----BEGIN CERTIFICATE-----",
            "sensitive": True,
        },
    )


class YpProvider(BaseTopologyProvider):
    """Pull service topology from a yp service catalog, and correlate incidents with it."""

    PROVIDER_DISPLAY_NAME = "yp"
    PROVIDER_CATEGORY = ["Cloud Infrastructure"]
    PROVIDER_TAGS = ["topology"]

    PROVIDER_SCOPES = [
        ProviderScope(
            name="read",
            description="A yp server answers /v1/services",
            mandatory=True,
            alias="Read the catalog",
        ),
    ]

    def __init__(
        self, context_manager: ContextManager, provider_id: str, config: ProviderConfig
    ):
        super().__init__(context_manager, provider_id, config)
        self._ca_file = None

    def dispose(self):
        if self._ca_file and os.path.exists(self._ca_file):
            try:
                os.unlink(self._ca_file)
            except OSError:
                pass
            self._ca_file = None

    def validate_config(self):
        self.authentication_config = YpProviderAuthConfig(**self.config.authentication)
        self._servers = [
            s.strip().rstrip("/")
            for s in self.authentication_config.servers.split(",")
            if s.strip()
        ]
        if not self._servers:
            raise ValueError("servers must name at least one yp server URL")
        for s in self._servers:
            if not (s.startswith("http://") or s.startswith("https://")):
                raise ValueError(f"yp server URL must start with http:// or https://: {s}")
        if self.authentication_config.health not in ("passing", "warning", "critical", "any"):
            raise ValueError("health must be passing, warning, critical or any")
        self._ignore_tag_prefixes = tuple(
            p.strip()
            for p in self.authentication_config.ignore_tag_prefixes.split(",")
            if p.strip()
        )

    # --- HTTP -------------------------------------------------------------------------

    @property
    def _verify(self):
        ca = self.authentication_config.ca_certificate
        if not ca:
            return True
        if not self._ca_file:
            fd, path = tempfile.mkstemp(prefix="keep-yp-ca-", suffix=".pem")
            with os.fdopen(fd, "w") as f:
                f.write(ca)
            self._ca_file = path
        return self._ca_file

    def _get(self, path: str, params: Optional[dict] = None) -> dict:
        """GET from the first yp server that answers. A server that is starting or stopping
        answers 503, so the next one is tried."""
        last_error = None
        for server in self._servers:
            url = f"{server}{path}"
            try:
                response = requests.get(url, params=params, timeout=10, verify=self._verify)
                if response.status_code == 503:
                    last_error = f"{url}: 503 (server not ready)"
                    continue
                response.raise_for_status()
                return response.json()
            except requests.RequestException as e:
                last_error = f"{url}: {e}"
                self.logger.warning("yp server did not answer", extra={"url": url, "error": str(e)})
        raise Exception(f"No yp server answered: {last_error}")

    def _services_params(self) -> dict:
        params = {"health": self.authentication_config.health}
        if self.authentication_config.dc:
            params["dc"] = self.authentication_config.dc
        return params

    def validate_scopes(self) -> dict[str, bool | str]:
        try:
            self._get("/v1/services", self._services_params())
            return {"read": True}
        except Exception as e:
            self.logger.error("Cannot read the yp catalog", extra={"error": str(e)})
            return {"read": str(e)}

    # --- mapping -----------------------------------------------------------------------

    def _parse_dependency(self, tag: str) -> Optional[tuple[str, str]]:
        prefix = self.authentication_config.depends_on_prefix
        if not tag.startswith(prefix):
            return None
        rest = tag[len(prefix):]
        if not rest:
            return None
        name, _, protocol = rest.partition(":")
        return name, (protocol or "unknown")

    @staticmethod
    def _parse_application(tag_or_label: str) -> Optional[str]:
        if tag_or_label.startswith("application="):
            return tag_or_label[len("application="):] or None
        return None

    @staticmethod
    def _parse_nomad_group(tag: str) -> Optional[str]:
        if tag.startswith(NOMAD_GROUP_TAG_PREFIX):
            return tag[len(NOMAD_GROUP_TAG_PREFIX):] or None
        return None

    @staticmethod
    def _nomad_group_from_id(service_id: Optional[str], service_name: str) -> Optional[str]:
        """Task group out of a bridge-assigned id, or None when the id does not parse.

        The id ends in -<service>-<port label>, and group, service and port label may all
        contain dashes, so cut at the last -<service>- (right-anchored).
        """
        match = NOMAD_ID_RE.match(service_id or "")
        if not match:
            return None
        rest = match.group(2)
        cut = rest.rfind(f"-{service_name}-")
        if cut <= 0:
            return None
        return rest[:cut]

    @staticmethod
    def _nomad_alloc_from_id(service_id: Optional[str]) -> Optional[str]:
        """Allocation id out of a bridge-assigned id, or None when the id does not parse."""
        match = NOMAD_ID_RE.match(service_id or "")
        return match.group(1) if match else None

    def pull_topology(self) -> tuple[list[TopologyServiceInDto], dict]:
        instances = self._get("/v1/services", self._services_params()).get("instances", [])
        self.logger.info("Pulled yp catalog", extra={"instances": len(instances)})

        # One Keep service per yp service name, whatever the number of instances.
        by_name: dict[str, list[dict]] = defaultdict(list)
        for inst in instances:
            name = (inst.get("service") or {}).get("name")
            if name:
                by_name[name].append(inst)

        services: dict[str, TopologyServiceInDto] = {}
        pending_deps: dict[str, dict[str, str]] = {}
        applications: dict[str, dict] = defaultdict(lambda: {"services": []})

        for name, insts in sorted(by_name.items()):
            tags: set[str] = set()
            labels: dict[str, str] = {}
            deps: dict[str, str] = {}
            nodes: list[str] = []
            addresses: list[str] = []
            app_names: set[str] = set()
            nomad_groups: set[str] = set()
            nomad_allocs: set[str] = set()
            unparsable_ids: list[str] = []

            for inst in insts:
                svc = inst.get("service") or {}
                tag_group = None
                for tag in svc.get("tags") or []:
                    dep = self._parse_dependency(tag)
                    if dep:
                        deps[dep[0]] = dep[1]
                        continue
                    app = self._parse_application(tag)
                    if app:
                        app_names.add(app)
                        continue
                    if tag.startswith(NOMAD_GROUP_TAG_PREFIX):
                        tag_group = self._parse_nomad_group(tag)
                        continue
                    if self._ignore_tag_prefixes and tag.startswith(
                        self._ignore_tag_prefixes
                    ):
                        continue
                    tags.add(tag)
                # Task group of this instance: the nomad_group= tag wins, else the bridge id.
                if tag_group:
                    nomad_groups.add(tag_group)
                elif (svc.get("labels") or {}).get("external-source") == "nomad":
                    group = self._nomad_group_from_id(svc.get("id"), name)
                    if group:
                        nomad_groups.add(group)
                    else:
                        unparsable_ids.append(str(svc.get("id")))
                # The allocation id needs only the id prefix, so it is known even when the
                # group is not (a nomad_group= tag, an unparsable tail).
                if (svc.get("labels") or {}).get("external-source") == "nomad":
                    alloc = self._nomad_alloc_from_id(svc.get("id"))
                    if alloc:
                        nomad_allocs.add(alloc)
                # Later instances do not overwrite: the first instance's labels win, so the
                # result is stable whatever the order yp answers in (it sorts by node).
                for k, v in (svc.get("labels") or {}).items():
                    labels.setdefault(k, str(v))
                node = inst.get("node")
                if node and node not in nodes:
                    nodes.append(node)
                addr = inst.get("address")
                if addr and addr not in addresses:
                    addresses.append(addr)

            # Label forms of the same two conventions, for people who prefer labels.
            if labels.get("depends_on"):
                for item in labels["depends_on"].split(","):
                    dep = self._parse_dependency(
                        self.authentication_config.depends_on_prefix + item.strip()
                    )
                    if dep:
                        deps.setdefault(dep[0], dep[1])
            if labels.get("application"):
                app_names.add(labels["application"])

            # An explicit namespace label wins over the tag and the bridge id.
            namespace = labels.get("namespace")
            if not namespace:
                for bad_id in unparsable_ids:
                    self.logger.warning(
                        "yp instance from the nomad bridge has an id that does not parse to a task group",
                        extra={"service": name, "id": bad_id},
                    )
                if len(nomad_groups) > 1:
                    self.logger.warning(
                        "yp instances of one service yield different nomad task groups; namespace left unset",
                        extra={"service": name, "groups": sorted(nomad_groups)},
                    )
                elif nomad_groups:
                    namespace = next(iter(nomad_groups))

            health = sorted({(i.get("service") or {}).get("health", "unknown") for i in insts})
            description = labels.get("description") or (
                f"{len(insts)} instance{'s' if len(insts) != 1 else ''} on "
                f"{', '.join(nodes) or 'unknown nodes'}; health: {', '.join(health)}"
            )

            services[name] = TopologyServiceInDto(
                source_provider_id=self.provider_id,
                service=name,
                display_name=labels.get("display_name", name),
                description=description,
                environment=labels.get("environment", self.authentication_config.default_environment),
                team=labels.get("team"),
                email=labels.get("email"),
                slack=labels.get("slack"),
                category=labels.get("category"),
                namespace=namespace,
                repository=labels.get("repository"),
                ip_address=", ".join(addresses) or None,
                tags=sorted(tags)
                + [f"{NOMAD_ALLOC_TAG_PREFIX}{a}" for a in sorted(nomad_allocs)]
                or None,
            )
            pending_deps[name] = deps
            for app in app_names:
                applications[app]["services"].append(name)

        # Edges only to services that exist in this pull: Keep resolves dependencies by
        # name within the provider's services, so an unknown target is dropped and logged.
        for name, deps in pending_deps.items():
            for target, protocol in deps.items():
                if target in services:
                    services[name].dependencies[target] = protocol
                else:
                    self.logger.warning(
                        "yp service depends on a service that is not in the catalog",
                        extra={"service": name, "depends_on": target},
                    )

        return list(services.values()), dict(applications)

    # --- actions -----------------------------------------------------------------------

    def _notify(
        self,
        action: str = CORRELATE_INCIDENT,
        incident_id: str | UUID | None = None,
        lookback_minutes: int | str = DEFAULT_LOOKBACK_MINUTES,
        **kwargs,
    ) -> dict:
        """
        Workflow action. Only `correlate_incident` exists:

            provider:
              type: yp
              config: "{{ providers.yp }}"
              with:
                action: correlate_incident
                incident_id: "{{ incident.id }}"
                lookback_minutes: 15   # optional

        Merges the incident into the open incident of the failing upstream service (see
        `_correlate_incident`). Safe to call again: an incident that is already merged,
        resolved or empty is left alone.
        """
        if action != CORRELATE_INCIDENT:
            raise ValueError(
                f"Unknown yp action {action!r}; supported: {CORRELATE_INCIDENT}"
            )
        if not incident_id:
            raise ValueError("incident_id is required")
        try:
            lookback = int(lookback_minutes)
        except (TypeError, ValueError):
            raise ValueError(
                f"lookback_minutes must be an integer: {lookback_minutes!r}"
            )
        if lookback <= 0:
            raise ValueError("lookback_minutes must be greater than 0")
        return self._correlate_incident(incident_id, lookback)

    @staticmethod
    def _result(incident_id, merged_into=None, root_cause=None, reason="") -> dict:
        return {
            "action": CORRELATE_INCIDENT,
            "incident_id": str(incident_id),
            "merged": merged_into is not None,
            "merged_into_incident_id": str(merged_into) if merged_into else None,
            "root_cause": root_cause,
            "reason": reason,
        }

    def _incident_alerts(self, tenant_id: str, incident_id: UUID | str) -> list:
        alerts, _ = get_incident_alerts_by_incident_id(tenant_id, incident_id)
        return alerts

    @staticmethod
    def _services_of(alerts: list) -> set[str]:
        """The `service` values of the alerts (many alerts carry none)."""
        services = set()
        for alert in alerts:
            service = (alert.event or {}).get("service")
            if service:
                services.add(str(service))
        return services

    def _open_incidents(
        self,
        tenant_id: str,
        exclude_id: UUID,
        created_after: datetime,
        rule_fingerprint: Optional[str] = None,
    ) -> list[Incident]:
        """Open (firing or acknowledged) incidents created at or after `created_after`,
        optionally only those with this rule grouping key."""
        query = select(Incident).where(
            Incident.tenant_id == tenant_id,
            Incident.id != exclude_id,
            col(Incident.status).in_(IncidentStatus.get_active(return_values=True)),
            Incident.is_candidate == False,
            Incident.creation_time >= created_after,
        )
        if rule_fingerprint:
            query = query.where(Incident.rule_fingerprint == rule_fingerprint)
        with Session(engine) as session:
            return list(session.exec(query).all())

    def _upstream_map(self, tenant_id: str) -> dict[str, set[str]]:
        """service -> the services it depends on directly, from the tenant's topology.

        include_empty_deps=True matters: a service without dependencies of its own (the
        database everything else depends on) would be dropped otherwise."""
        upstream: dict[str, set[str]] = defaultdict(set)
        with Session(engine) as session:
            topology = TopologiesService.get_all_topology_data(
                tenant_id, session, include_empty_deps=True
            )
            for service in topology:
                upstream[service.service].update(
                    dep.serviceName for dep in service.dependencies
                )
        return upstream

    @staticmethod
    def _upstream_closure(start: set[str], upstream: dict[str, set[str]]) -> set[str]:
        """Every service reachable from `start` by following dependencies, `start` itself
        excluded. Iterative with a visited set, so a cycle terminates."""
        seen: set[str] = set()
        stack = list(start)
        while stack:
            for dep in upstream.get(stack.pop(), ()):
                if dep not in seen:
                    seen.add(dep)
                    stack.append(dep)
        return seen - start

    def _correlate_incident(
        self, incident_id: str | UUID, lookback_minutes: int
    ) -> dict:
        """Merge the incident into the incident of the failing upstream service; failing
        that, into an older incident with the same rule grouping key created within
        DUPLICATE_WINDOW_SECONDS. Anything else is a no-op."""
        tenant_id = self.context_manager.tenant_id
        incident = get_incident_by_id(tenant_id, incident_id)
        if incident is None:
            self.logger.warning(
                "correlate_incident: incident not found",
                extra={"incident_id": str(incident_id)},
            )
            return self._result(incident_id, reason="incident not found")

        extra = {"tenant_id": tenant_id, "incident_id": str(incident.id)}
        if (
            incident.status not in IncidentStatus.get_active(return_values=True)
            or incident.merged_into_incident_id
        ):
            self.logger.info(
                "correlate_incident: incident is not open, nothing to do",
                extra={**extra, "status": incident.status},
            )
            return self._result(incident.id, reason=f"incident is {incident.status}")

        own_alerts = self._incident_alerts(tenant_id, incident.id)
        if not own_alerts:
            self.logger.info("correlate_incident: incident has no alerts", extra=extra)
            return self._result(incident.id, reason="incident has no alerts")
        # Most alerts carry no service (only the duplicate rule applies to those).
        own_services = self._services_of(own_alerts)

        root = None
        if own_services:
            window_start = _naive_utc(datetime.now(timezone.utc)) - timedelta(
                minutes=lookback_minutes
            )
            open_incidents = self._open_incidents(tenant_id, incident.id, window_start)
            open_services = {
                i.id: self._services_of(self._incident_alerts(tenant_id, i.id))
                for i in open_incidents
            }
            root = self._find_root_cause(
                tenant_id, own_services, open_incidents, open_services
            )
        if root is not None:
            destination, service = root
            if not self._merge(
                tenant_id,
                incident,
                destination,
                f"merged into HL root cause: {service}",
            ):
                return self._result(incident.id, reason="destination incident vanished")
            self.logger.info(
                "correlate_incident: merged into root cause incident",
                extra={**extra, "destination": str(destination.id), "root_cause": service},
            )
            return self._result(incident.id, destination.id, service, "upstream incident")

        duplicate = self._find_duplicate(tenant_id, incident)
        if duplicate is not None:
            if not self._merge(
                tenant_id,
                incident,
                duplicate,
                f"merged duplicate incident {incident.id} (same rule grouping key)",
            ):
                return self._result(incident.id, reason="destination incident vanished")
            self.logger.info(
                "correlate_incident: merged duplicate incident",
                extra={**extra, "destination": str(duplicate.id)},
            )
            return self._result(
                incident.id, duplicate.id, reason="duplicate rule grouping key"
            )

        self.logger.info(
            "correlate_incident: no open upstream incident, nothing to do",
            extra={**extra, "services": sorted(own_services)},
        )
        return self._result(incident.id, reason="no open upstream incident")

    def _find_root_cause(
        self,
        tenant_id: str,
        own_services: set[str],
        open_incidents: list[Incident],
        open_services: dict[UUID, set[str]],
    ) -> Optional[tuple[Incident, str]]:
        """The open incident of the most upstream failing service, and that service."""
        upstream = self._upstream_map(tenant_id)
        reachable = self._upstream_closure(own_services, upstream)
        candidates = [i for i in open_incidents if open_services[i.id] & reachable]
        if not candidates:
            return None

        # Services with an open incident of their own, the current incident's included.
        failing = set(own_services).union(*open_services.values())

        def has_failing_upstream(candidate: Incident) -> bool:
            closure = self._upstream_closure(open_services[candidate.id], upstream)
            return bool(closure & failing)

        # Most upstream = no failing service upstream of it. In a cycle every candidate
        # has one; then any will do and the oldest wins.
        roots = [c for c in candidates if not has_failing_upstream(c)] or candidates
        destination = min(roots, key=lambda c: _naive_utc(c.creation_time))
        service = sorted(open_services[destination.id] & reachable)[0]
        return destination, service

    def _find_duplicate(self, tenant_id: str, incident: Incident) -> Optional[Incident]:
        """The oldest open incident with the same rule grouping key created up to
        DUPLICATE_WINDOW_SECONDS before this one. Incidents without a key never match."""
        if not incident.rule_fingerprint:
            return None
        created = _naive_utc(incident.creation_time)
        earliest = created - timedelta(seconds=DUPLICATE_WINDOW_SECONDS)
        older = [
            i
            for i in self._open_incidents(
                tenant_id, incident.id, earliest, incident.rule_fingerprint
            )
            if i.rule_fingerprint == incident.rule_fingerprint
            and earliest <= _naive_utc(i.creation_time) <= created
        ]
        return min(older, key=lambda i: _naive_utc(i.creation_time), default=None)

    def _merge(
        self, tenant_id: str, source: Incident, destination: Incident, comment: str
    ) -> bool:
        """Merge through Keep's own merge_incidents_to_id (what POST /incidents/merge
        calls) and comment on the destination. False if the destination is gone."""
        try:
            merged, failed = merge_incidents_to_id(
                tenant_id, [source.id], destination.id, MERGED_BY
            )
        except DestinationIncidentNotFound:
            # Deleted between lookup and merge; the next run finds another root.
            self.logger.warning(
                "correlate_incident: destination incident vanished",
                extra={"incident_id": str(source.id), "destination": str(destination.id)},
            )
            return False
        if failed or source.id not in merged:
            raise RuntimeError(
                f"Could not merge incident {source.id} into {destination.id}"
            )
        add_audit(
            tenant_id,
            str(destination.id),
            MERGED_BY,
            ActionType.INCIDENT_COMMENT,
            comment,
        )
        return True


if __name__ == "__main__":
    # Quick manual check against a local yp: python -m keep.providers.yp_provider.yp_provider
    import logging

    logging.basicConfig(level=logging.DEBUG)
    context_manager = ContextManager(tenant_id="singletenant", workflow_id="test")
    config = ProviderConfig(
        description="yp",
        authentication={"servers": os.environ.get("YP_SERVERS", "http://127.0.0.1:8500")},
    )
    provider = YpProvider(context_manager, provider_id="yp", config=config)
    topology, apps = provider.pull_topology()
    for s in topology:
        print(s.service, "->", s.dependencies, s.tags)
    print("applications:", apps)
