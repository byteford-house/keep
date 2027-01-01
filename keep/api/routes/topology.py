import logging
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, UploadFile
from fastapi.responses import JSONResponse
from sqlmodel import Session

from keep.api.core.db import get_session
from keep.api.models.db.topology import (
    TopologyApplicationDtoIn,
    TopologyApplicationDtoOut,
    TopologyServiceDtoOut,
    TopologyServiceCreateRequestDTO,
    TopologyServiceUpdateRequestDTO,
    TopologyServiceDependencyCreateRequestDto,
    TopologyServiceDependencyUpdateRequestDto,
    TopologyServiceDependencyDto,
    TopologyService,
    DeleteServicesRequest,
)
from keep.api.tasks.process_topology_task import pull_topology_from_providers
from keep.identitymanager.authenticatedentity import AuthenticatedEntity
from keep.identitymanager.identitymanagerfactory import IdentityManagerFactory
from keep.topologies.topologies_service import (
    ApplicationNotFoundException,
    ApplicationParseException,
    InvalidApplicationDataException,
    ServiceNotFoundException,
    TopologiesService,
    DependencyNotFoundException,
    ServiceNotManualException,
)
from keep.functions import cyaml

logger = logging.getLogger(__name__)
router = APIRouter()


# GET all topology data
@router.get(
    "", description="Get all topology data", response_model=List[TopologyServiceDtoOut]
)
def get_topology_data(
    provider_ids: Optional[str] = None,
    services: Optional[str] = None,
    environment: Optional[str] = None,
    include_empty_deps: Optional[bool] = True,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["read:topology"])
    ),
    session: Session = Depends(get_session),
) -> List[TopologyServiceDtoOut]:
    tenant_id = authenticated_entity.tenant_id
    logger.info("Getting topology data", extra={tenant_id: tenant_id})
    topology_data = TopologiesService.get_all_topology_data(
        tenant_id, session, provider_ids, services, environment, include_empty_deps
    )
    return topology_data


@router.get(
    "/applications",
    description="Get all applications",
    response_model=List[TopologyApplicationDtoOut],
)
def get_applications(
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["read:topology"])
    ),
    session: Session = Depends(get_session),
) -> List[TopologyApplicationDtoOut]:
    tenant_id = authenticated_entity.tenant_id
    logger.info("Getting applications", extra={"tenant_id": tenant_id})
    try:
        return TopologiesService.get_applications_by_tenant_id(tenant_id, session)
    except ApplicationParseException as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post(
    "/applications",
    description="Create a new application",
    response_model=TopologyApplicationDtoOut,
)
def create_application(
    application: TopologyApplicationDtoIn,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["write:topology"])
    ),
    session: Session = Depends(get_session),
) -> TopologyApplicationDtoOut:
    tenant_id = authenticated_entity.tenant_id
    logger.info("Creating application", extra={tenant_id: tenant_id})
    try:
        return TopologiesService.create_application_by_tenant_id(
            tenant_id, application, session
        )
    except InvalidApplicationDataException as e:
        raise HTTPException(status_code=400, detail=str(e))
    except ServiceNotFoundException as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.put(
    "/applications/{application_id}",
    description="Update an application",
    response_model=TopologyApplicationDtoOut,
)
def update_application(
    application_id: UUID,
    application: TopologyApplicationDtoIn,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["write:topology"])
    ),
    session: Session = Depends(get_session),
) -> TopologyApplicationDtoOut:
    tenant_id = authenticated_entity.tenant_id
    logger.info(
        "Updating application",
        extra={"tenant_id": tenant_id, "application_id": str(application_id)},
    )
    try:
        return TopologiesService.update_application_by_id(
            tenant_id, application_id, application, session
        )
    except ApplicationNotFoundException as e:
        raise HTTPException(status_code=404, detail=str(e))
    except InvalidApplicationDataException as e:
        raise HTTPException(status_code=400, detail=str(e))
    except ServiceNotFoundException as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.delete("/applications/{application_id}", description="Delete an application")
def delete_application(
    application_id: UUID,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["write:topology"])
    ),
    session: Session = Depends(get_session),
):
    tenant_id = authenticated_entity.tenant_id
    logger.info("Deleting application", extra={tenant_id: tenant_id})
    try:
        TopologiesService.delete_application_by_id(tenant_id, application_id, session)
        return JSONResponse(
            status_code=200, content={"message": "Application deleted successfully"}
        )
    except ApplicationNotFoundException as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post(
    "/pull",
    description="Pull topology data on demand from providers",
    response_model=List[TopologyServiceDtoOut],
)
def pull_topology_data(
    provider_ids: Optional[str] = None,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["write:topology"])
    ),
    session: Session = Depends(get_session),
):
    tenant_id = authenticated_entity.tenant_id
    logger.info(
        "Pulling topology data on demand",
        extra={"tenant_id": tenant_id, "provider_ids": provider_ids},
    )

    try:
        failed = pull_topology_from_providers(
            tenant_id, provider_ids.split(",") if provider_ids else None
        )

        # A pull that could not be stored must not look like a success: the UI would
        # otherwise show the stale topology with no hint that it is stale.
        if failed:
            raise HTTPException(
                status_code=500,
                detail="Failed to pull topology data from: " + "; ".join(failed),
            )

        # Return the updated topology data
        return TopologiesService.get_all_topology_data(
            tenant_id, session, provider_ids=provider_ids
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.exception(
            "Error during on-demand topology pull",
            extra={"tenant_id": tenant_id, "error": str(e)},
        )
        raise HTTPException(
            status_code=500, detail=f"Failed to pull topology data: {str(e)}"
        )


@router.post("/service", description="Creating a service manually")
def create_service(
    service: TopologyServiceCreateRequestDTO,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["write:topology"])
    ),
    session: Session = Depends(get_session),
) -> TopologyService:
    """
    Any services created by this endpoint will have manual set to True.
    """
    try:
        return TopologiesService.create_service(
            service=service, tenant_id=authenticated_entity.tenant_id, session=session
        )
    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"Failed to create service: {str(e)}"
        )


@router.put("/service", description="Updating a service manually")
def update_service(
    service: TopologyServiceUpdateRequestDTO,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["write:topology"])
    ),
    session: Session = Depends(get_session),
) -> TopologyService:
    try:
        return TopologiesService.update_service(
            service=service, tenant_id=authenticated_entity.tenant_id, session=session
        )

    except ServiceNotManualException:
        raise HTTPException(
            status_code=404,
            detail="The service you're trying to updated was not created manually.",
        )
    except ServiceNotFoundException:
        raise HTTPException(status_code=404, detail="Service not found")
    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"Failed to update service: {str(e)}"
        )


@router.delete("/services", description="Delete a list of services manually")
def delete_services(
    service_ids: DeleteServicesRequest,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["write:topology"])
    ),
    session: Session = Depends(get_session),
):
    try:
        TopologiesService.delete_services(
            service_ids=service_ids.service_ids,
            tenant_id=authenticated_entity.tenant_id,
            session=session,
        )
        return JSONResponse(
            status_code=200, content={"message": "Services deleted successfully"}
        )
    except ServiceNotManualException:
        raise HTTPException(
            status_code=404,
            detail="One or more service(s) you're trying to delete was not created manually.",
        )
    except ServiceNotFoundException:
        raise HTTPException(status_code=404, detail="Service not found")
    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"Failed to delete services: {str(e)}"
        )


@router.post("/dependency", description="Creating a new dependency manually")
def create_dependencies(
    dependency: TopologyServiceDependencyCreateRequestDto,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["write:topology"])
    ),
    session: Session = Depends(get_session),
) -> TopologyServiceDependencyDto:
    try:
        return TopologiesService.create_dependency(
            dependency=dependency,
            session=session,
            tenant_id=authenticated_entity.tenant_id,
        )
    except ServiceNotManualException:
        raise HTTPException(
            status_code=404,
            detail="You're tying to create a dependency between one or more pulled services.",
        )
    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"Failed to create Dependency: {str(e)}"
        )


@router.put("/dependency", description="Updating a dependency manually")
def update_dependency(
    dependency: TopologyServiceDependencyUpdateRequestDto,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["write:topology"])
    ),
    session: Session = Depends(get_session),
) -> TopologyServiceDependencyDto:
    try:
        return TopologiesService.update_dependency(
            dependency=dependency,
            session=session,
            tenant_id=authenticated_entity.tenant_id,
        )
    except DependencyNotFoundException:
        raise HTTPException(status_code=404, detail="Dependency not found")
    except ServiceNotManualException:
        raise HTTPException(
            status_code=404,
            detail="You're tying to update a dependency between one or more pulled services.",
        )
    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"Failed to update Dependency: {str(e)}"
        )


@router.delete(
    "/dependency/{dependency_id}", description="Deleting a dependency manually"
)
def delete_dependency(
    dependency_id: int,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["write:topology"])
    ),
    session: Session = Depends(get_session),
):
    try:
        TopologiesService.delete_dependency(
            dependency_id=dependency_id,
            session=session,
            tenant_id=authenticated_entity.tenant_id,
        )
        return JSONResponse(
            status_code=200, content={"message": "Dependency deleted successfully"}
        )
    except DependencyNotFoundException:
        raise HTTPException(status_code=404, detail="Dependency not found")
    except ServiceNotManualException:
        raise HTTPException(
            status_code=404,
            detail="You're tying to delete a dependency between two or more manual services.",
        )
    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"Failed to delete Dependency: {str(e)}"
        )


@router.get(
    "/export",
    description="Exporting the topology map as a YAML",
)
async def export_topology_yaml(
    services: Optional[str] = None,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["read:topology"])
    ),
    session: Session = Depends(get_session),
):
    tenant_id = authenticated_entity.tenant_id
    logger.info("Getting topology data", extra={tenant_id: tenant_id})
    topology_data = TopologiesService.get_topology_services(
        tenant_id, session, None, services, None
    )
    full_data = {"applications": {}, "services": [], "dependencies": []}

    for data in topology_data:
        services_dict = data.model_dump()
        del services_dict["updated_at"]
        del services_dict["tenant_id"]
        services_dict["is_manual"] = True if services_dict["is_manual"] is True else False
        full_data["services"].append(services_dict)
        for application in data.applications:
            application_dict = application.model_dump()
            del application_dict["tenant_id"]
            application_dict["id"] = str(application_dict["id"])
            if application_dict["id"] in full_data["applications"]:
                full_data["applications"][application_dict["id"]]["services"].append(data.id)
            else:
                application_dict["services"] = [data.id]
                full_data["applications"][application_dict["id"]] = application_dict
        for dependency in data.dependencies:
            dependency_dict = dependency.model_dump()
            del dependency_dict["updated_at"]
            full_data["dependencies"].append(dependency_dict)
    full_data["applications"] = list(full_data["applications"].values())
    export_yaml = cyaml.dump(full_data, width=99999)

    return Response(content=export_yaml, media_type="application/x-yaml")


@router.post(
    "/import",
    description="Import the topology map from YAML",
)
async def import_topology_yaml(
    file: UploadFile,
    authenticated_entity: AuthenticatedEntity = Depends(
        IdentityManagerFactory.get_auth_verifier(["write:topology"])
    ),
    session: Session = Depends(get_session),
):
    try:
        tenant_id = authenticated_entity.tenant_id
        topology_yaml = await file.read()
        topology_data: dict = cyaml.safe_load(topology_yaml)
        TopologiesService.import_to_db(topology_data, session, tenant_id)
        return JSONResponse(
            status_code=200, content={"message": "Topology imported successfully"}
        )

    except cyaml.YAMLError:
        logger.exception("Invalid YAML format")
        raise HTTPException(status_code=400, detail="Invalid YAML format")

    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"Failed to import topology: {str(e)}"
        )
