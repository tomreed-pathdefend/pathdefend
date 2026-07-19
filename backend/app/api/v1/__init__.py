from fastapi import APIRouter
from app.api.v1.endpoints import scans, attack_paths, templates, auth, members, chat, assets, vulnerabilities, alerts, admin, network, public_chat, snapshots

router = APIRouter(prefix="/v1")
router.include_router(scans.router, prefix="/scans", tags=["Scans"])
router.include_router(attack_paths.router, prefix="/attack-paths", tags=["Attack Paths"])
router.include_router(snapshots.router, prefix="/snapshots", tags=["Snapshots"])
router.include_router(templates.router, prefix="/templates", tags=["Templates"])
router.include_router(auth.router, prefix="/auth", tags=["Auth"])
router.include_router(members.router, prefix="/members", tags=["Members"])
router.include_router(chat.router, prefix="/chat", tags=["Chat"])
router.include_router(assets.router, prefix="/assets", tags=["Assets"])
router.include_router(vulnerabilities.router, prefix="/vulnerabilities", tags=["Vulnerabilities"])
router.include_router(alerts.router, prefix="/alerts", tags=["Alerts"])
router.include_router(admin.router, prefix="/admin", tags=["Admin"])
router.include_router(network.router, prefix="/network", tags=["Network"])
router.include_router(public_chat.router, prefix="/public/chat", tags=["Public"])
