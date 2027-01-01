import copy
import logging
import threading
import time

from sqlalchemy import or_, select

from keep.api.core.config import config
from keep.api.core.db import get_session_sync
from keep.api.core.dependencies import get_pusher_client
from keep.api.models.db.topology import (
    TopologyApplicationDtoIn,
    TopologyService,
    TopologyServiceApplication,
    TopologyServiceDependency,
    TopologyServiceDtoIn,
    TopologyServiceInDto,
)
from keep.topologies.topologies_service import TopologiesService

logger = logging.getLogger(__name__)

TIMES_TO_RETRY_JOB = 5  # the number of times to retry the job in case of failure


def process_topology(
    tenant_id: str,
    topology_data: list[TopologyServiceInDto],
    provider_id: str,
    provider_type: str,
):
    extra = {"provider_id": provider_id, "tenant_id": tenant_id}
    if not topology_data:
        logger.info(
            "No topology data to process",
            extra=extra,
        )
        return

    logger.info("Processing topology data", extra=extra)
    session = get_session_sync()

    try:
        logger.info(
            "Deleting existing topology data",
            extra=extra,
        )

        # Everything that references this provider's services must go first: the
        # application links (topologyserviceapplication.service_id has no ON DELETE
        # CASCADE, so deleting the services with links left behind fails with a
        # ForeignKeyViolation and the topology is never refreshed again) and the
        # dependencies in either direction.
        provider_service_ids = select(TopologyService.id).where(
            TopologyService.source_provider_id == provider_id,
            TopologyService.tenant_id == tenant_id,
        )

        # delete application links (the applications themselves are kept)
        session.query(TopologyServiceApplication).filter(
            TopologyServiceApplication.service_id.in_(provider_service_ids)
        ).delete(synchronize_session=False)

        # delete dependencies
        session.query(TopologyServiceDependency).filter(
            or_(
                TopologyServiceDependency.service_id.in_(provider_service_ids),
                TopologyServiceDependency.depends_on_service_id.in_(
                    provider_service_ids
                ),
            )
        ).delete(synchronize_session=False)

        # delete services
        session.query(TopologyService).filter(
            TopologyService.source_provider_id == provider_id,
            TopologyService.tenant_id == tenant_id,
        ).delete()

        session.commit()
        logger.info(
            "Deleted existing topology data",
            extra=extra,
        )
    except Exception:
        logger.exception(
            "Failed to delete existing topology data",
            extra=extra,
        )
        raise

    logger.info(
        "Creating new topology data",
        extra={"provider_id": provider_id, "tenant_id": tenant_id},
    )
    service_to_keep_service_id_map = {}
    # First create the services so we have ids
    for service in topology_data:
        service_copy = copy.deepcopy(service.dict())
        service_copy.pop("dependencies")
        db_service = TopologyService(**service_copy, tenant_id=tenant_id)
        session.add(db_service)
        session.flush()
        service_to_keep_service_id_map[service.service] = db_service.id

    application_to_services = {}
    application_to_name = {}

    # Then create the dependencies
    for service in topology_data:

        # Group all services by application (this is for processing application related data in the next step)
        if service.application_relations is not None:
            service_id = service_to_keep_service_id_map.get(service.service)
            for application_id in service.application_relations:

                application_to_name[application_id] = service.application_relations[
                    application_id
                ]

                if application_id not in application_to_services:
                    application_to_services[application_id] = [service_id]
                else:
                    application_to_services[application_id].append(service_id)

        for dependency in service.dependencies:
            service_id = service_to_keep_service_id_map.get(service.service)
            depends_on_service_id = service_to_keep_service_id_map.get(dependency)
            if not service_id or not depends_on_service_id:
                logger.debug(
                    "Found a dangling service, skipping",
                    extra={"service": service.service, "dependency": dependency},
                )
                continue
            session.add(
                TopologyServiceDependency(
                    service_id=service_id,
                    depends_on_service_id=depends_on_service_id,
                    protocol=service.dependencies.get(dependency, "unknown"),
                )
            )

    session.commit()

    # Now create or update the application
    for application_id in application_to_services:
        TopologiesService.create_or_update_application(
            tenant_id=tenant_id,
            application=TopologyApplicationDtoIn(
                id=application_id,
                name=application_to_name[application_id],
                services=[
                    TopologyServiceDtoIn(id=service_id)
                    for service_id in application_to_services[application_id]
                ],
            ),
            session=session,
        )

    try:
        session.close()
    except Exception as e:
        logger.warning(
            "Failed to close session",
            extra={**extra, "error": str(e)},
        )

    try:
        pusher_client = get_pusher_client()
        if pusher_client:
            pusher_client.trigger(
                f"private-{tenant_id}",
                "topology-update",
                {"providerId": provider_id, "providerType": provider_type},
            )
    except Exception:
        logger.exception("Failed to push topology update to the client")

    logger.info(
        "Created new topology data",
        extra=extra,
    )


async def async_process_topology(*args, **kwargs):
    return process_topology(*args, **kwargs)


def pull_topology_from_providers(
    tenant_id: str, provider_ids: list[str] | None = None
) -> list[str]:
    """Pull, store and re-link the topology of every installed topology provider.

    This is what the UI's "Pull from providers" button runs (POST /topology/pull) and
    what the mapping engine runs when an alert names an allocation the stored topology
    does not know yet (see pull_topology_on_miss). Returns one "<type> (<id>): <error>"
    entry per provider whose pull or store failed; the other providers are still
    processed. The topology of a provider is committed before its applications are
    re-linked, so a failure listed here can still mean the services are up to date.
    """
    # Imported here: providers_factory imports the provider packages, some of which
    # import this module.
    from keep.providers.base.base_provider import BaseTopologyProvider
    from keep.providers.providers_factory import ProvidersFactory
    from keep.topologies.topologies_service import (
        InvalidApplicationDataException,
        ServiceNotFoundException,
    )

    failed: list[str] = []
    providers = ProvidersFactory.get_installed_providers(
        tenant_id=tenant_id, include_details=False
    )
    if provider_ids:
        providers = [p for p in providers if str(p.id) in provider_ids]

    for provider in providers:
        extra = {
            "provider_type": provider.type,
            "provider_id": provider.id,
            "tenant_id": tenant_id,
        }
        try:
            provider_class = ProvidersFactory.get_installed_provider(
                tenant_id=tenant_id,
                provider_id=provider.id,
                provider_type=provider.type,
            )
            if not isinstance(provider_class, BaseTopologyProvider):
                logger.debug(
                    f"Provider {provider.type} ({provider.id}) does not implement pulling topology data",
                    extra=extra,
                )
                continue

            logger.info("Pulling topology data", extra=extra)
            topology_data, applications_to_create = provider_class.pull_topology()
            logger.info(
                "Pulling topology data finished, processing",
                extra={**extra, "topology_length": len(topology_data)},
            )
            process_topology(tenant_id, topology_data, provider.id, provider.type)

            session = get_session_sync()
            # include_empty_deps: a service with no dependencies of its own (a database,
            # a file server) is still a member of its application.
            topology_data = TopologiesService.get_all_topology_data(
                tenant_id,
                session,
                provider_ids=[provider.id],
                include_empty_deps=True,
            )
            for app in applications_to_create:
                _app = TopologyApplicationDtoIn(name=app, services=[])
                try:
                    # replace service name with service id
                    for service in applications_to_create[app].get("services", []):
                        service_id = next(
                            (s.id for s in topology_data if s.service == service),
                            None,
                        )
                        if not service_id:
                            raise ServiceNotFoundException(service)
                        _app.services.append(TopologyServiceDtoIn(id=service_id))

                    # if the application already exists, update it
                    existing_apps = TopologiesService.get_applications_by_tenant_id(
                        tenant_id, session
                    )
                    app_id = next((a.id for a in existing_apps if a.name == app), None)
                    if app_id is not None:
                        TopologiesService.update_application_by_id(
                            tenant_id, app_id, _app, session
                        )
                    else:
                        TopologiesService.create_application_by_tenant_id(
                            tenant_id, _app, session
                        )
                except (InvalidApplicationDataException, ServiceNotFoundException) as e:
                    # One bad application must not stop the others from being
                    # (re)linked; the topology itself is already stored.
                    logger.error(
                        f"Error creating application {app}: {str(e)}", extra=extra
                    )
            logger.info("Finished processing topology data", extra=extra)
        except NotImplementedError:
            logger.debug(
                f"Provider {provider.type} ({provider.id}) does not implement pulling topology data",
                extra=extra,
            )
        except Exception as e:
            logger.exception(
                f"Error pulling topology from provider {provider.type} ({provider.id})",
                extra={**extra, "error": str(e)},
            )
            failed.append(f"{provider.type} ({provider.id}): {e}")
    return failed


# Pull-on-miss: nothing re-pulls the topology on a schedule, so a value that changes
# between pulls (a Nomad allocation id after a restart) is unknown to the mapping engine
# until somebody presses "Pull from providers". When a topology mapping rule misses, the
# engine pulls once and retries. The interval caps how often a flood of unmatched alerts
# can trigger a pull; 0 turns the feature off.
PULL_ON_MISS_INTERVAL_SECONDS = config(
    "KEEP_TOPOLOGY_PULL_ON_MISS_INTERVAL", cast=int, default=60
)
_pull_on_miss_lock = threading.Lock()
_last_pull_on_miss: dict[str, float] = {}


def pull_topology_on_miss(tenant_id: str, reason: dict | None = None) -> bool:
    """Pull the topology once per tenant per PULL_ON_MISS_INTERVAL_SECONDS.

    Returns True when a pull ran (the caller should retry its lookup), False when the
    feature is off, the last pull is too recent, or every provider failed.
    """
    if PULL_ON_MISS_INTERVAL_SECONDS <= 0:
        return False
    now = time.monotonic()
    with _pull_on_miss_lock:
        last = _last_pull_on_miss.get(tenant_id)
        if last is not None and now - last < PULL_ON_MISS_INTERVAL_SECONDS:
            logger.debug(
                "Topology miss within the pull interval, not pulling again",
                extra={"tenant_id": tenant_id, "seconds_since_pull": now - last},
            )
            return False
        _last_pull_on_miss[tenant_id] = now

    logger.info(
        "Topology miss, pulling from providers",
        extra={"tenant_id": tenant_id, **(reason or {})},
    )
    try:
        failed = pull_topology_from_providers(tenant_id)
    except Exception:
        logger.exception("Pull on topology miss failed", extra={"tenant_id": tenant_id})
        return False
    if failed:
        logger.warning(
            "Pull on topology miss: some providers failed",
            extra={"tenant_id": tenant_id, "failed": failed},
        )
    return True
