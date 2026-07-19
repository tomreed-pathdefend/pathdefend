from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.auth import get_tenant_id
from app.models.template import IndustryTemplate

router = APIRouter()

INDUSTRIES = ["healthcare", "finance", "manufacturing", "retail", "government"]


@router.get("/")
def list_templates(db: Session = Depends(get_db)):
    """Public endpoint — no auth required. Returns all industry templates."""
    return db.query(IndustryTemplate).filter(IndustryTemplate.is_public == True).all()


@router.get("/industries")
def list_industries():
    return {"industries": INDUSTRIES}


@router.get("/{template_id}")
def get_template(template_id: str, db: Session = Depends(get_db)):
    template = db.query(IndustryTemplate).filter(IndustryTemplate.id == template_id).first()
    if not template:
        raise HTTPException(status_code=404, detail="Template not found")
    return template


@router.post("/{template_id}/load")
def load_template(
    template_id: str,
    tenant_id: str = Depends(get_tenant_id),
    db: Session = Depends(get_db),
):
    """Load an industry template into the tenant's graph workspace."""
    template = db.query(IndustryTemplate).filter(IndustryTemplate.id == template_id).first()
    if not template:
        raise HTTPException(status_code=404, detail="Template not found")
    # TODO: load graph_definition into Neo4j for this tenant
    return {"message": f"Template '{template.name}' loaded for tenant {tenant_id}"}
