from datetime import datetime
import uuid
import pytest
from sqlmodel import select

from keep.api.core.dependencies import SINGLE_TENANT_UUID
from keep.api.models.db.topology import (
    TopologyApplication,
    TopologyApplicationDtoIn,
    TopologyService,
    TopologyServiceApplication,
    TopologyServiceDependency,
    TopologyServiceDtoIn,
    TopologyServiceInDto,
)
from keep.api.tasks import process_topology_task
from keep.api.tasks.process_topology_task import (
    process_topology,
    pull_topology_on_miss,
)
from keep.api.core.db import get_topology_data_by_dynamic_matcher
from keep.topologies.topologies_service import (
    TopologiesService,
    ApplicationNotFoundException,
    InvalidApplicationDataException,
    ServiceNotFoundException,
)
from keep.api.models.db.alert import Incident
from keep.api.models.db.incident import IncidentStatus
from keep.topologies.topology_processor import TopologyProcessor
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from keep.providers.base.base_provider import BaseTopologyProvider
from tests.fixtures.client import setup_api_key, client, test_app  # noqa: F401


VALID_API_KEY = "valid_api_key"


def create_service(db_session, tenant_id, id):
    service = TopologyService(
        tenant_id=tenant_id,
        service="test_service_" + id,
        display_name=id,
        repository="test_repository",
        tags=["test_tag"],
        description="test_description",
        team="test_team",
        email="test_email",
        slack="test_slack",
        updated_at=datetime.now(),
    )
    db_session.add(service)
    db_session.commit()
    return service


def test_get_all_topology_data(db_session):
    service_1 = create_service(db_session, SINGLE_TENANT_UUID, "1")
    service_2 = create_service(db_session, SINGLE_TENANT_UUID, "2")

    result = TopologiesService.get_all_topology_data(SINGLE_TENANT_UUID, db_session)
    # We have no dependencies, so we should not return any services
    assert len(result) == 0

    dependency = TopologyServiceDependency(
        service_id=service_1.id,
        depends_on_service_id=service_2.id,
        updated_at=datetime.now(),
    )
    db_session.add(dependency)
    db_session.commit()

    result = TopologiesService.get_all_topology_data(SINGLE_TENANT_UUID, db_session)
    assert len(result) == 1
    assert result[0].service == "test_service_1"

    result = TopologiesService.get_all_topology_data(
        SINGLE_TENANT_UUID, db_session, include_empty_deps=True
    )
    assert len(result) == 2
    assert result[0].service == "test_service_1"
    assert result[1].service == "test_service_2"


def test_get_applications_by_tenant_id(db_session):
    service_1 = create_service(db_session, SINGLE_TENANT_UUID, "1")
    service_2 = create_service(db_session, SINGLE_TENANT_UUID, "2")
    application_1 = TopologyApplication(
        tenant_id=SINGLE_TENANT_UUID,
        name="Test Application",
        services=[service_1, service_2],
    )
    application_2 = TopologyApplication(
        tenant_id=SINGLE_TENANT_UUID,
        name="Test Application 2",
        services=[service_1],
    )
    db_session.add(application_1)
    db_session.add(application_2)
    db_session.commit()

    result = TopologiesService.get_applications_by_tenant_id(
        SINGLE_TENANT_UUID, db_session
    )
    assert len(result) == 2
    assert result[0].name == "Test Application"
    assert len(result[0].services) == 2
    assert result[1].name == "Test Application 2"
    assert len(result[1].services) == 1

def test_create_application_by_tenant_id(db_session):
    application_dto = TopologyApplicationDtoIn(name="New Application", services=[])

    with pytest.raises(InvalidApplicationDataException):
        TopologiesService.create_application_by_tenant_id(
            SINGLE_TENANT_UUID, application_dto, db_session
        )

    application_dto.services.append(TopologyServiceDtoIn(id=123))
    with pytest.raises(ServiceNotFoundException):
        TopologiesService.create_application_by_tenant_id(
            SINGLE_TENANT_UUID, application_dto, db_session
        )

    application_dto.services = []

    service_1 = create_service(db_session, SINGLE_TENANT_UUID, "1")
    service_2 = create_service(db_session, SINGLE_TENANT_UUID, "2")

    application_dto.services.append(TopologyServiceDtoIn(id=service_1.id))
    application_dto.services.append(TopologyServiceDtoIn(id=service_2.id))

    result = TopologiesService.create_application_by_tenant_id(
        SINGLE_TENANT_UUID, application_dto, db_session
    )
    assert result.name == "New Application"

    result = TopologiesService.get_applications_by_tenant_id(
        SINGLE_TENANT_UUID, db_session
    )
    print(result)
    assert len(result) == 1
    assert result[0].name == "New Application"
    assert len(result[0].services) == 2
    assert result[0].services[0].service == "test_service_1"
    assert result[0].services[1].service == "test_service_2"


def test_update_application_by_id(db_session):
    application = TopologyApplication(
        tenant_id=SINGLE_TENANT_UUID, name="Old Application"
    )
    db_session.add(application)
    db_session.commit()

    application_dto = TopologyApplicationDtoIn(name="Updated Application", services=[])

    random_uuid = uuid.uuid4()
    with pytest.raises(ApplicationNotFoundException):
        TopologiesService.update_application_by_id(
            SINGLE_TENANT_UUID, random_uuid, application_dto, db_session
        )

    result = TopologiesService.update_application_by_id(
        SINGLE_TENANT_UUID, application.id, application_dto, db_session
    )
    assert result.name == "Updated Application"


def test_delete_application_by_id(db_session):
    application = TopologyApplication(
        tenant_id=SINGLE_TENANT_UUID, name="Test Application"
    )
    db_session.add(application)
    db_session.commit()

    TopologiesService.delete_application_by_id(
        SINGLE_TENANT_UUID, application.id, db_session
    )
    result = db_session.exec(
        select(TopologyApplication).where(TopologyApplication.id == application.id)
    ).first()
    assert result is None


@pytest.mark.parametrize("test_app", ["NO_AUTH"], indirect=True)
def test_get_applications(db_session, client, test_app):
    setup_api_key(
        db_session, VALID_API_KEY, tenant_id=SINGLE_TENANT_UUID, role="webhook"
    )

    service_1 = create_service(db_session, SINGLE_TENANT_UUID, "1")
    service_2 = create_service(db_session, SINGLE_TENANT_UUID, "2")
    service_3 = create_service(db_session, SINGLE_TENANT_UUID, "3")

    application_1 = TopologyApplication(
        tenant_id=SINGLE_TENANT_UUID,
        name="Test Application",
        services=[service_1, service_2],
    )
    application_2 = TopologyApplication(
        tenant_id=SINGLE_TENANT_UUID,
        name="Test Application 2",
        services=[service_3],
    )
    db_session.add(application_1)
    db_session.add(application_2)
    db_session.commit()

    response = client.get(
        "/topology/applications", headers={"x-api-key": VALID_API_KEY}
    )
    assert response.status_code == 200
    assert len(response.json()) == 2
    assert response.json()[0]["name"] == "Test Application"
    assert response.json()[1]["services"][0]["name"] == "3"


@pytest.mark.parametrize("test_app", ["NO_AUTH"], indirect=True)
def test_create_application(db_session, client, test_app):
    setup_api_key(
        db_session, VALID_API_KEY, tenant_id=SINGLE_TENANT_UUID, role="webhook"
    )

    service = create_service(db_session, SINGLE_TENANT_UUID, "1")

    application_data = {"name": "New Application", "services": [{"id": service.id}]}

    response = client.post(
        "/topology/applications",
        json=application_data,
        headers={"x-api-key": VALID_API_KEY},
    )
    assert response.status_code == 200
    assert response.json()["name"] == "New Application"


@pytest.mark.parametrize("test_app", ["NO_AUTH"], indirect=True)
def test_update_application(db_session, client, test_app):
    setup_api_key(
        db_session, VALID_API_KEY, tenant_id=SINGLE_TENANT_UUID, role="webhook"
    )

    application = TopologyApplication(
        tenant_id=SINGLE_TENANT_UUID, name="Old Application"
    )
    db_session.add(application)
    db_session.commit()

    update_data = {
        "name": "Updated Application",
    }

    random_uuid = uuid.uuid4()
    response = client.put(
        f"/topology/applications/{random_uuid}",
        json=update_data,
        headers={"x-api-key": VALID_API_KEY},
    )
    assert response.status_code == 404

    response = client.put(
        f"/topology/applications/{application.id}",
        json=update_data,
        headers={"x-api-key": VALID_API_KEY},
    )
    assert response.status_code == 200
    assert response.json()["name"] == "Updated Application"

    invalid_update_data = {"name": "Invalid Application", "services": [{"id": "123"}]}

    response = client.put(
        f"/topology/applications/{application.id}",
        json=invalid_update_data,
        headers={"x-api-key": VALID_API_KEY},
    )
    assert response.status_code == 400


@pytest.mark.parametrize("test_app", ["NO_AUTH"], indirect=True)
def test_delete_application(db_session, client, test_app):
    setup_api_key(
        db_session, VALID_API_KEY, tenant_id=SINGLE_TENANT_UUID, role="webhook"
    )
    random_uuid = uuid.uuid4()

    response = client.delete(
        f"/topology/applications/{random_uuid}", headers={"x-api-key": VALID_API_KEY}
    )
    assert response.status_code == 404

    application = TopologyApplication(
        tenant_id=SINGLE_TENANT_UUID, name="Test Application"
    )
    db_session.add(application)
    db_session.commit()

    response = client.delete(
        f"/topology/applications/{application.id}", headers={"x-api-key": VALID_API_KEY}
    )
    assert response.status_code == 200
    assert response.json()["message"] == "Application deleted successfully"


def test_clean_before_import(db_session):
    # Setup: Create services, applications, and dependencies for one tenant
    tenant_id = SINGLE_TENANT_UUID

    service_1 = create_service(db_session, tenant_id, "1")
    service_2 = create_service(db_session, tenant_id, "2")

    application = TopologyApplication(
        tenant_id=tenant_id,
        name="Test Application",
        services=[service_1, service_2],
    )
    db_session.add(application)
    db_session.commit()

    dependency = TopologyServiceDependency(
        service_id=service_1.id,
        depends_on_service_id=service_2.id,
        updated_at=datetime.now(),
    )
    db_session.add(dependency)
    db_session.commit()

    # Assert data exists before cleaning
    assert db_session.exec(select(TopologyService).where(TopologyService.tenant_id == tenant_id)).all()
    assert db_session.exec(select(TopologyApplication).where(TopologyApplication.tenant_id == tenant_id)).all()
    assert db_session.exec(select(TopologyServiceDependency)).all()

    # Act: Call the clean_before_import function
    TopologiesService.clean_before_import(tenant_id, db_session)

    # Assert: Ensure all data is deleted for this tenant
    assert not db_session.exec(select(TopologyService).where(TopologyService.tenant_id == tenant_id)).all()
    assert not db_session.exec(select(TopologyApplication).where(TopologyApplication.tenant_id == tenant_id)).all()
    assert not db_session.exec(select(TopologyServiceDependency)).all()


def test_process_topology_reimport_with_application_links(db_session):
    """A second pull from the same provider must succeed when the previous pull's
    services were put into an application: the service<->application link rows
    reference the services and must be removed before the services are (the FK has
    no ON DELETE CASCADE), otherwise every pull after the first fails with a
    ForeignKeyViolation and the topology is never refreshed."""
    tenant_id = SINGLE_TENANT_UUID
    provider_id = "yp-test"

    def pulled(*names_and_deps):
        return [
            TopologyServiceInDto(
                source_provider_id=provider_id,
                service=name,
                display_name=name,
                dependencies=deps,
            )
            for name, deps in names_and_deps
        ]

    with patch(
        "keep.api.tasks.process_topology_task.get_session_sync",
        return_value=db_session,
    ):
        # first pull: postgres with no storage edge yet
        process_topology(
            tenant_id, pulled(("postgres", {}), ("nfs", {})), provider_id, "yp"
        )
        postgres = db_session.exec(
            select(TopologyService).where(TopologyService.service == "postgres")
        ).one()
        # the pull route then puts the services into an application
        TopologiesService.create_application_by_tenant_id(
            tenant_id,
            TopologyApplicationDtoIn(
                name="platform", services=[TopologyServiceDtoIn(id=postgres.id)]
            ),
            db_session,
        )
        assert db_session.exec(select(TopologyServiceApplication)).all()

        # second pull: the tag depends_on=nfs:nfs was added in the catalog
        process_topology(
            tenant_id, pulled(("postgres", {"nfs": "nfs"}), ("nfs", {})), provider_id, "yp"
        )

    services = {
        s.service: s
        for s in db_session.exec(
            select(TopologyService).where(TopologyService.tenant_id == tenant_id)
        ).all()
    }
    assert set(services) == {"postgres", "nfs"}
    deps = db_session.exec(select(TopologyServiceDependency)).all()
    assert [(d.service_id, d.depends_on_service_id, d.protocol) for d in deps] == [
        (services["postgres"].id, services["nfs"].id, "nfs")
    ]
    # The stale link row is gone (SQLite reuses ids, so check for no rows rather than
    # for dangling ids); the pull route re-links the services to the application,
    # which itself survives.
    assert db_session.exec(select(TopologyServiceApplication)).all() == []
    apps = TopologiesService.get_applications_by_tenant_id(tenant_id, db_session)
    assert [a.name for a in apps] == ["platform"]


@pytest.mark.parametrize("test_app", ["NO_AUTH"], indirect=True)
def test_pull_links_applications_including_services_without_dependencies(
    db_session, client, test_app
):
    """POST /topology/pull re-links applications after the re-import. A member with no
    dependencies of its own (a database, a file server) must be found too, and one
    application that cannot be linked must not abort the others or fail the request."""
    setup_api_key(
        db_session, VALID_API_KEY, tenant_id=SINGLE_TENANT_UUID, role="webhook"
    )
    provider = SimpleNamespace(id="yp-test", type="yp")

    topology_provider = MagicMock(spec=BaseTopologyProvider)
    topology_provider.pull_topology.return_value = (
        [
            TopologyServiceInDto(
                source_provider_id=provider.id,
                service="postgres",
                display_name="postgres",
                dependencies={"nfs": "nfs"},
            ),
            TopologyServiceInDto(
                source_provider_id=provider.id, service="nfs", display_name="nfs"
            ),
            TopologyServiceInDto(
                source_provider_id=provider.id,
                service="postgres-exporter",
                display_name="postgres-exporter",
            ),
        ],
        {
            "platform": {"services": ["postgres", "postgres-exporter"]},
            "storage": {"services": ["nfs"]},
            "broken": {"services": ["not-in-the-catalog"]},
        },
    )

    with patch(
        "keep.api.routes.topology.ProvidersFactory.get_installed_providers",
        return_value=[provider],
    ), patch(
        "keep.api.routes.topology.ProvidersFactory.get_installed_provider",
        return_value=topology_provider,
    ), patch(
        "keep.api.tasks.process_topology_task.get_session_sync",
        return_value=db_session,
    ):
        for _ in range(2):  # the second pull re-links against rebuilt services
            response = client.post(
                "/topology/pull", headers={"x-api-key": VALID_API_KEY}
            )
            assert response.status_code == 200, response.text

    apps = {
        a.name: sorted(s.service for s in a.services)
        for a in TopologiesService.get_applications_by_tenant_id(
            SINGLE_TENANT_UUID, db_session
        )
    }
    assert apps == {
        "platform": ["postgres", "postgres-exporter"],
        "storage": ["nfs"],
    }
    services = {
        s.id: s.service
        for s in db_session.exec(
            select(TopologyService).where(
                TopologyService.tenant_id == SINGLE_TENANT_UUID
            )
        ).all()
    }
    links = db_session.exec(select(TopologyServiceApplication)).all()
    assert len(links) == 3
    assert all(link.service_id in services for link in links)


def test_import_to_db(db_session):
    # Setup: Define topology data to import
    tenant_id = SINGLE_TENANT_UUID

    # Do same operation twice - import and re-import
    for i in range(2):
        topology_data = {
            "services": [
                {
                    "id": 1,
                    "service": "test_service_1",
                    "display_name": "Service 1",
                    "tags": ["tag1"],
                    "team": "team1",
                    "email": "test1@example.com",
                },
                {
                    "id": 2,
                    "service": "test_service_2",
                    "display_name": "Service 2",
                    "tags": ["tag2"],
                    "team": "team2",
                    "email": "test2@example.com",
                },
            ],
            "applications": [
                {
                    "name": "Test Application 1",
                    "description": "Application 1 description",
                    "services": [1],
                },
                {
                    "name": "Test Application 2",
                    "description": "Application 2 description",
                    "services": [2],
                },
            ],
            "dependencies": [
                {
                    "service_id": 1,
                    "depends_on_service_id": 2,
                }
            ],
        }

        TopologiesService.import_to_db(topology_data, db_session, tenant_id)

        services = db_session.exec(select(TopologyService).where(TopologyService.tenant_id == tenant_id)).all()
        assert len(services) == 2
        assert services[0].service == "test_service_1"
        assert services[1].service == "test_service_2"

        applications = db_session.exec(select(TopologyApplication).where(TopologyApplication.tenant_id == tenant_id)).all()
        assert len(applications) == 2
        assert applications[0].name == "Test Application 1"
        assert applications[1].name == "Test Application 2"

        dependencies = db_session.exec(select(TopologyServiceDependency)).all()
        assert len(dependencies) == 1
        assert dependencies[0].service_id == 1
        assert dependencies[0].depends_on_service_id == 2


def test_create_application_based_incident_sets_is_predicted(db_session):
    service = create_service(db_session, SINGLE_TENANT_UUID, "1")
    application = TopologyApplication(
        tenant_id=SINGLE_TENANT_UUID,
        name="Test App",
        services=[service],
    )
    db_session.add(application)
    db_session.commit()

    processor = TopologyProcessor()
    processor._create_application_based_incident(
        SINGLE_TENANT_UUID, application, {}
    )

    incident = db_session.exec(
        select(Incident).where(Incident.incident_application == application.id)
    ).first()

    assert incident is not None
    assert incident.incident_type == "topology"
    assert incident.is_predicted is True
    assert incident.is_visible is True
    assert incident.is_candidate is False


def test_get_application_based_incident_skips_deleted_incident(db_session):
    """
    Deleting an incident only marks it as deleted; the row keeps its
    incident_application link. _get_application_based_incident must not
    return a deleted incident, or the next alert reuses it instead of
    creating a new one (issue #6732).
    """
    service = create_service(db_session, SINGLE_TENANT_UUID, "1")
    application = TopologyApplication(
        tenant_id=SINGLE_TENANT_UUID,
        name="Test App",
        services=[service],
    )
    db_session.add(application)
    db_session.commit()

    processor = TopologyProcessor()
    processor._create_application_based_incident(SINGLE_TENANT_UUID, application, {})

    incident = db_session.exec(
        select(Incident).where(Incident.incident_application == application.id)
    ).first()
    assert incident is not None

    # Delete marks the incident as deleted but keeps the row.
    incident.status = IncidentStatus.DELETED.value
    db_session.add(incident)
    db_session.commit()

    assert (
        processor._get_application_based_incident(SINGLE_TENANT_UUID, application)
        is None
    )


# --- tag attributes: matchers that are not a TopologyService column ---------------------


def _service(db_session, name, tags=None, namespace=None):
    svc = TopologyService(
        tenant_id=SINGLE_TENANT_UUID,
        source_provider_id="yp-test",
        service=name,
        display_name=name,
        tags=tags,
        namespace=namespace,
    )
    db_session.add(svc)
    db_session.commit()
    return svc


def test_dynamic_matcher_resolves_a_tag_attribute(db_session):
    """A matcher that is not a column (alloc_id) is looked up as the tag
    `<matcher>=<value>`; columns keep matching as before and can be combined."""
    _service(db_session, "keep-api", tags=["metrics", "nomad_alloc=aaa", "nomad_alloc=bbb"],
             namespace="keep")
    _service(db_session, "postgres", tags=["nomad_alloc=ccc"], namespace="postgres")
    _service(db_session, "nfs", tags=None)

    assert get_topology_data_by_dynamic_matcher(
        SINGLE_TENANT_UUID, {"alloc_id": "bbb"}
    ).service == "keep-api"
    assert get_topology_data_by_dynamic_matcher(
        SINGLE_TENANT_UUID, {"alloc_id": "ccc"}
    ).service == "postgres"
    assert get_topology_data_by_dynamic_matcher(
        SINGLE_TENANT_UUID, {"namespace": "keep"}
    ).service == "keep-api"
    assert get_topology_data_by_dynamic_matcher(
        SINGLE_TENANT_UUID, {"namespace": "postgres", "alloc_id": "ccc"}
    ).service == "postgres"
    # column and tag must both hold
    assert get_topology_data_by_dynamic_matcher(
        SINGLE_TENANT_UUID, {"namespace": "keep", "alloc_id": "ccc"}
    ) is None
    assert get_topology_data_by_dynamic_matcher(
        SINGLE_TENANT_UUID, {"alloc_id": "zzz"}
    ) is None
    # a service with no tags at all does not blow up the tag filter
    assert get_topology_data_by_dynamic_matcher(
        SINGLE_TENANT_UUID, {"alloc_id": "nfs"}
    ) is None


# --- pull on miss ----------------------------------------------------------------------


@pytest.fixture
def pull_on_miss_reset():
    process_topology_task._last_pull_on_miss.clear()
    yield
    process_topology_task._last_pull_on_miss.clear()


def test_pull_on_miss_pulls_once_per_interval(pull_on_miss_reset):
    with patch(
        "keep.api.tasks.process_topology_task.pull_topology_from_providers",
        return_value=[],
    ) as pull, patch.object(
        process_topology_task, "PULL_ON_MISS_INTERVAL_SECONDS", 60
    ):
        assert pull_topology_on_miss("t1", {"alloc_id": "x"}) is True
        # a second miss right after does not hammer the providers
        assert pull_topology_on_miss("t1", {"alloc_id": "y"}) is False
        # other tenants have their own clock
        assert pull_topology_on_miss("t2") is True
        assert pull.call_count == 2


def test_pull_on_miss_reports_when_nothing_could_be_pulled(pull_on_miss_reset):
    with patch.object(process_topology_task, "PULL_ON_MISS_INTERVAL_SECONDS", 60):
        with patch(
            "keep.api.tasks.process_topology_task.pull_topology_from_providers",
            side_effect=RuntimeError("yp down"),
        ):
            assert pull_topology_on_miss("t1") is False
    with patch.object(process_topology_task, "PULL_ON_MISS_INTERVAL_SECONDS", 0):
        with patch(
            "keep.api.tasks.process_topology_task.pull_topology_from_providers"
        ) as pull:
            assert pull_topology_on_miss("t3") is False
            pull.assert_not_called()


def test_pull_on_miss_with_partial_provider_failure_still_counts_as_pulled(
    pull_on_miss_reset,
):
    with patch.object(process_topology_task, "PULL_ON_MISS_INTERVAL_SECONDS", 60), patch(
        "keep.api.tasks.process_topology_task.pull_topology_from_providers",
        return_value=["yp (yp-test): boom"],
    ):
        assert pull_topology_on_miss("t1") is True
