from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import Optional
from app.core.database import get_db
from app.core.auth import get_current_user, get_tenant_id
from app.core.queue import enqueue_scan
from app.models.scan import Scan, ScanStatus, CloudProvider
import uuid

router = APIRouter()


class ScanCreate(BaseModel):
    name: str
    provider: CloudProvider
    config: Optional[dict] = {}


class ScanResponse(BaseModel):
    id: str
    name: str
    provider: str
    status: str
    result_summary: dict

    class Config:
        from_attributes = True


@router.get("/", response_model=list[ScanResponse])
def list_scans(
    tenant_id: str = Depends(get_tenant_id),
    db: Session = Depends(get_db),
):
    return db.query(Scan).filter(Scan.tenant_id == tenant_id).all()


@router.post("/", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: ScanCreate,
    tenant_id: str = Depends(get_tenant_id),
    db: Session = Depends(get_db),
):
    scan = Scan(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        name=payload.name,
        provider=payload.provider,
        config=payload.config,
        status=ScanStatus.pending,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    enqueue_scan(scan.id, tenant_id, payload.provider.value, payload.config or {})
    return scan


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: str,
    tenant_id: str = Depends(get_tenant_id),
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.tenant_id == tenant_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan
