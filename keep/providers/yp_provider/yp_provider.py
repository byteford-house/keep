"""
yp provider: pulls the service catalog of a yp (https://github.com/the-maldridge/yp)
server and maps it to Keep's service topology.

yp knows which services run where and whether they are healthy, but it has no notion of
dependencies. Edges are therefore declared on the yp service files themselves, as tags:

    name: keep-api
    port: 8080
    tags: [metrics, "depends_on=postgres:tcp", "depends_on=authentik:https"]
    labels: {environment: prod, team: infra, application: keep}

`depends_on=<service>[:<protocol>]` makes an edge to another yp service. Labels fill the
optional Keep fields (environment, team, email, slack, category, namespace, repository,
description); `application=<name>` (label or tag) groups services into a Keep application.

`namespace` is also filled for services the Nomad bridge registered: the task group is parsed
out of the instance id (_nomad-task-<alloc>-group-<group>-<service>-<port label>) when the
instance has label external-source=nomad. A `nomad_group=<group>` tag overrides the parse; a
`namespace` label overrides both.
"""

import dataclasses
import os
import re
import tempfile
from collections import defaultdict
from typing import Optional

import pydantic
import requests

from keep.api.models.db.topology import TopologyServiceInDto
from keep.contextmanager.contextmanager import ContextManager
from keep.providers.base.base_provider import BaseTopologyProvider
from keep.providers.models.provider_config import ProviderConfig, ProviderScope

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
NOMAD_ID_RE = re.compile(r"^_nomad-task-[0-9a-f-]{36}-group-(.+)$")
NOMAD_GROUP_TAG_PREFIX = "nomad_group="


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
    """Pull service topology from a yp service catalog."""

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
        rest = match.group(1)
        cut = rest.rfind(f"-{service_name}-")
        if cut <= 0:
            return None
        return rest[:cut]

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
                tags=sorted(tags) or None,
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
