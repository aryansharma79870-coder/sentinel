"""Response API: trust list, quarantine, end process, block, and undo."""

import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.redis_utils import cache_clear
from app.core.security import get_current_user
from app.models.models import Incident, ResponseAction, TrustRule, User
from app.realtime import broadcast_event
from app.services import response as svc
from app.services.serialization import serialize_incident, utc_iso

router = APIRouter(prefix="/response", tags=["response"])
CACHE_PREFIX = "sentinel:incidents:list:"


def _visible_incident(db: Session, user: User, incident_id: uuid.UUID) -> Incident:
    inc = db.query(Incident).filter(
        Incident.id == incident_id,
        or_(Incident.owner_id == user.id, Incident.owner_id.is_(None)),
    ).first()
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc


def _rule_json(r: TrustRule) -> dict:
    return {
        "id": str(r.id), "kind": r.kind, "value": r.value, "label": r.label, "note": r.note,
        "scope": "this computer" if r.owner_id is None else "your account",
        "created_by": r.created_by, "created_at": utc_iso(r.created_at), "hits": int(r.hits or 0),
        "source_incident_id": str(r.source_incident_id) if r.source_incident_id else None,
    }


def _action_json(a: ResponseAction) -> dict:
    d = dict(a.details or {})
    return {
        "id": str(a.id), "incident_id": str(a.incident_id), "kind": a.kind, "status": a.status,
        "reversible": a.reversible == "yes", "summary": a.summary, "details": d,
        "created_by": a.created_by, "created_at": utc_iso(a.created_at), "undone_at": utc_iso(a.undone_at),
        "incident_target": a.incident.target if a.incident else None,
    }


def _changed(incident: Incident) -> None:
    cache_clear(CACHE_PREFIX)
    broadcast_event("incident_updated", serialize_incident(incident))


# ── Per-incident ─────────────────────────────────────────────────────────────

@router.get("/incidents/{incident_id}")
def incident_response(incident_id: uuid.UUID, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Available actions for this incident and the actions already taken."""
    inc = _visible_incident(db, user, incident_id)
    actions = db.query(ResponseAction).filter(ResponseAction.incident_id == inc.id).order_by(desc(ResponseAction.created_at)).all()
    trusted_by = (inc.evidence or {}).get("trusted_by")
    rule = db.query(TrustRule).filter(TrustRule.id == uuid.UUID(trusted_by)).first() if trusted_by else None
    target = svc.trust_target(inc.incident_type, inc.evidence)
    existing_rule = None
    if target:
        existing_rule = db.query(TrustRule).filter(TrustRule.kind == target[0], TrustRule.value == target[1]).first()
    return {
        "available": svc.available_actions(inc),
        "actions": [_action_json(a) for a in actions],
        "closed_by_rule": _rule_json(rule) if rule else None,
        "trusted_rule": _rule_json(existing_rule) if existing_rule else None,
    }


class TrustRequest(BaseModel):
    note: str | None = Field(default=None, max_length=2000)


@router.post("/incidents/{incident_id}/trust")
def trust_incident(incident_id: uuid.UUID, payload: TrustRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    inc = _visible_incident(db, user, incident_id)
    try:
        rule = svc.create_trust(db, inc, user, payload.note)
    except svc.ActionError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    _changed(inc)
    return _rule_json(rule)


class ActionRequest(BaseModel):
    action: str = Field(pattern="^(quarantine|kill|block_domain|block_ip|suspend|resume)$")


@router.post("/incidents/{incident_id}/actions")
def take_action(incident_id: uuid.UUID, payload: ActionRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    inc = _visible_incident(db, user, incident_id)
    try:
        action = svc.perform(db, inc, payload.action, user)
    except svc.ActionError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))
    _changed(inc)
    return _action_json(action)


# ── Global lists ─────────────────────────────────────────────────────────────

@router.get("/trust")
def list_trust(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rules = db.query(TrustRule).filter(or_(TrustRule.owner_id.is_(None), TrustRule.owner_id == user.id)) \
        .order_by(desc(TrustRule.created_at)).all()
    return {"items": [_rule_json(r) for r in rules]}


@router.delete("/trust/{rule_id}")
def delete_trust(rule_id: uuid.UUID, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rule = db.query(TrustRule).filter(TrustRule.id == rule_id,
                                      or_(TrustRule.owner_id.is_(None), TrustRule.owner_id == user.id)).first()
    if rule is None:
        raise HTTPException(status_code=404, detail="Trust rule not found")
    db.delete(rule)
    db.commit()
    cache_clear(CACHE_PREFIX)
    return {"deleted": str(rule_id)}


@router.get("/actions")
def list_actions(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    actions = db.query(ResponseAction).join(Incident).filter(
        or_(Incident.owner_id == user.id, Incident.owner_id.is_(None))
    ).order_by(desc(ResponseAction.created_at)).limit(300).all()
    return {"items": [_action_json(a) for a in actions]}


@router.post("/actions/{action_id}/undo")
def undo_action(action_id: uuid.UUID, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    action = db.query(ResponseAction).join(Incident).filter(
        ResponseAction.id == action_id,
        or_(Incident.owner_id == user.id, Incident.owner_id.is_(None)),
    ).first()
    if action is None:
        raise HTTPException(status_code=404, detail="Action not found")
    try:
        action = svc.undo(db, action, user)
    except svc.ActionError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))
    _changed(action.incident)
    return _action_json(action)
