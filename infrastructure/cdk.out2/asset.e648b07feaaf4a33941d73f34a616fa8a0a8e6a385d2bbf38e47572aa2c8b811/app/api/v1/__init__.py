from fastapi import APIRouter
from app.api.v1.endpoints import scans, attack_paths, templates

router = APIRouter(prefix="/v1")
router.include_router(scans.router, prefix="/scans", tags=["Scans"])
router.include_router(attack_paths.router, prefix="/attack-paths", tags=["Attack Paths"])
router.include_router(templates.router, prefix="/templates", tags=["Templates"])
