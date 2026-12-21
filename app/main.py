"""
FastAPI entrypoint for AI-Schild (Defensieve AI Firewall).

Hardening built in:
- Strict security headers (CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy)
- Request body size limit (32 KB -> HTTP 413)
- Path traversal detection & instant blocking
- Constant-time admin token verification (secrets.compare_digest) for admin actions
- Immediate HTTP 403 rejection for locked sources across protected routes
"""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from app.engine import (
    AIShieldEngine,
    IIS_PATH_EQUIVALENCE_RE,
    IIS_SHORTNAME_RE,
    MULTIPART_RANGE_RE,
    PATH_TRAVERSAL_RE,
)

MAX_BODY_BYTES = 32 * 1024
ADMIN_TOKEN = os.environ.get("SHIELD_ADMIN_TOKEN") or secrets.token_urlsafe(24)

BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
STATIC_DIR = BASE_DIR / "static"

shield = AIShieldEngine()

app = FastAPI(
    title="AI-Schild — Defensieve AI Firewall",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url=None,
)


def client_source(request: Request, explicit_source: str | None = None) -> str:
    """Resolve client identity safely without blindly trusting arbitrary spoofed headers."""
    if explicit_source:
        return explicit_source[:64]
    return request.client.host if request.client else "unknown"


def require_admin(x_shield_admin_token: str | None = Header(default=None)) -> None:
    if not x_shield_admin_token or not secrets.compare_digest(x_shield_admin_token, ADMIN_TOKEN):
        shield.log("warning", "AUTH", "Ongeautoriseerde beheerpoging geweigerd (HTTP 401).")
        raise HTTPException(status_code=401, detail="Ongeldige of ontbrekende admin-token.")


@app.middleware("http")
async def security_middleware(request: Request, call_next: Any) -> Response:
    # 1) Block path traversal attempts immediately
    raw_url = str(request.url)
    if PATH_TRAVERSAL_RE.search(raw_url):
        src = client_source(request)
        shield.record_intel(src, "Onbekend", "Path-traversal scanner", raw_url[:80], "Deur geblokkeerd")
        shield.lock_door(src, "Path traversal aanvalspoging gedetecteerd", freeze_cloud=False)
        return JSONResponse(status_code=400, content={"detail": "Ongeldig pad geblokkeerd door AI-Schild."})

    # 1b) Edge virtual patch for Dec 2026 IIS / .NET vulnerabilities (iis2bleed & CVE-2026-105519)
    range_hdr = request.headers.get("range", "")
    req_path = request.url.path
    if req_path != "/api/iis/check" and (
        IIS_SHORTNAME_RE.search(req_path)
        or MULTIPART_RANGE_RE.match(range_hdr)
        or IIS_PATH_EQUIVALENCE_RE.search(req_path)
    ):
        src = client_source(request)
        check_res = shield.check_iis_request(src, req_path, range_header=range_hdr)
        return JSONResponse(status_code=403, content=check_res)

    # 2) Enforce request body size limit (DoS protection)
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_BODY_BYTES:
                return JSONResponse(status_code=413, content={"detail": "Payload te groot (max 32 KB)."})
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Ongeldige Content-Length header."})

    # Also double-check actual body length for chunked requests
    body = await request.body()
    if len(body) > MAX_BODY_BYTES:
        return JSONResponse(status_code=413, content={"detail": "Payload te groot (max 32 KB)."})

    response: Response = await call_next(request)

    # 3) Strict defensive security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self';"
    )
    return response


# --- Request Models ---
class PushRequest(BaseModel):
    source: str | None = Field(default=None, max_length=64)


class NumberMatchRequest(BaseModel):
    source: str = Field(..., max_length=64)
    number: str = Field(..., min_length=1, max_length=6)


class PromptScanRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=8000)
    source: str | None = Field(default=None, max_length=64)


class LearnedPatternRequest(BaseModel):
    token: str = Field(..., min_length=2, max_length=120)
    pattern_type: str = Field(default="Woord/Zin", max_length=40)


class AutoLockToggleRequest(BaseModel):
    enabled: bool


class UsbEventRequest(BaseModel):
    device_id: str = Field(..., min_length=2, max_length=64)
    is_hid_keyboard: bool = False
    keystrokes_per_sec: float = Field(default=0.0, ge=0.0, le=100000.0)
    transfer_mb_per_min: float = Field(default=0.0, ge=0.0, le=100000.0)
    contains_canary: bool = False


class DoorEventRequest(BaseModel):
    badge_id: str = Field(..., min_length=2, max_length=40)
    location: str = Field(..., min_length=2, max_length=64)
    hour: int = Field(..., ge=0, le=23)


class ComputerUseActionRequest(BaseModel):
    agent_name: str = Field(..., min_length=2, max_length=48)
    target_app: str = Field(..., min_length=1, max_length=64)
    action_type: str = Field(..., min_length=2, max_length=40)
    screen_text: str = Field(default="", max_length=4000)
    human_approved: bool = False
    background_mode: bool = False


class NextcloudTrafficRequest(BaseModel):
    direction: str = Field(..., pattern="^(inbound|outbound)$")
    source: str | None = Field(default=None, max_length=64)
    requests_per_min: float = Field(..., ge=0.0, le=1000000.0)
    mb_per_min: float = Field(..., ge=0.0, le=1000000.0)


class IISCheckRequest(BaseModel):
    path: str = Field(..., min_length=1, max_length=512)
    range_header: str = Field(default="", max_length=256)
    body: str = Field(default="", max_length=4000)
    source: str | None = Field(default=None, max_length=64)


class ModeRequest(BaseModel):
    mode: str = Field(..., pattern="^(observe|shadow|lock)$")


class ShadowSubmitRequest(BaseModel):
    email: str = Field(default="", max_length=120)
    message: str = Field(default="", max_length=2000)
    session_id: str | None = Field(default=None, max_length=48)


# --- Public / UI ---
@app.get("/")
def serve_dashboard() -> FileResponse:
    index = STATIC_DIR / "index.html"
    if not index.exists():
        raise HTTPException(status_code=404, detail="Dashboard niet gevonden.")
    return FileResponse(index)


@app.get("/mobile")
def serve_mobile_app() -> FileResponse:
    mobile = STATIC_DIR / "mobile.html"
    if not mobile.exists():
        raise HTTPException(status_code=404, detail="Mobiele app niet gevonden.")
    return FileResponse(mobile)


@app.get("/manifest.json")
def serve_manifest() -> FileResponse:
    manifest = STATIC_DIR / "manifest.json"
    if not manifest.exists():
        raise HTTPException(status_code=404, detail="Manifest niet gevonden.")
    return FileResponse(manifest, media_type="application/manifest+json")


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "shield": "active"}


@app.get("/api/status")
def get_status() -> dict[str, Any]:
    return shield.status_snapshot()


# --- Inbound Anti-Push ---
@app.post("/api/push/request")
def push_request(payload: PushRequest, request: Request) -> JSONResponse:
    src = client_source(request, payload.source)
    ua = request.headers.get("user-agent", "")
    res = shield.handle_push_request(src, user_agent=ua)
    return JSONResponse(status_code=res["http_code"], content=res)


@app.post("/api/push/verify")
def push_verify(payload: NumberMatchRequest) -> JSONResponse:
    res = shield.verify_number_match(payload.source, payload.number)
    code = 200 if res.get("verified") else (403 if res.get("locked") else 400)
    return JSONResponse(status_code=code, content=res)


# --- Protected App Check (demonstrates HTTP 403 immediate door lock) ---
@app.get("/api/protected/data")
def protected_data(request: Request, source: str | None = None) -> JSONResponse:
    src = client_source(request, source)
    if shield.is_blocked(src):
        return JSONResponse(status_code=403, content={"detail": "Toegang geweigerd — deur staat op slot (HTTP 403)."})
    return JSONResponse(status_code=200, content={"status": "ok", "message": "Legitieme toegang tot beveiligde bedrijfsdata."})


# --- Tarpit & Canary ---
@app.get("/tarpit/{slug:path}")
def tarpit_maze(slug: str, request: Request, source: str | None = None) -> dict[str, Any]:
    src = client_source(request, source)
    ua = request.headers.get("user-agent", "")
    return shield.generate_tarpit_response(src, f"/tarpit/{slug}", user_agent=ua)


@app.get("/canary/{token}")
def canary_trap(token: str, request: Request, source: str | None = None) -> JSONResponse:
    src = client_source(request, source)
    ua = request.headers.get("user-agent", "")
    res = shield.trigger_canary(src, token, user_agent=ua)
    return JSONResponse(status_code=403 if res["locked"] else 200, content=res)


# --- Chicane-Inspired Silent Deception Decoys & Shadow Writes ---
def _resolve_session_id(request: Request, explicit: str | None = None) -> str:
    return (explicit or request.cookies.get("session_id") or request.headers.get("x-session-id") or client_source(request))[:48]


@app.get("/.env")
def decoy_env(request: Request, source: str | None = None) -> Response:
    src = client_source(request, source)
    sid = _resolve_session_id(request)
    res = shield.serve_decoy_file("/.env", session_id=sid, source=src, user_agent=request.headers.get("user-agent", ""))
    return Response(content=res["body"], status_code=res["http_code"], media_type=res["content_type"])


@app.get("/.git/config")
def decoy_git_config(request: Request, source: str | None = None) -> Response:
    src = client_source(request, source)
    sid = _resolve_session_id(request)
    res = shield.serve_decoy_file("/.git/config", session_id=sid, source=src, user_agent=request.headers.get("user-agent", ""))
    return Response(content=res["body"], status_code=res["http_code"], media_type=res["content_type"])


@app.post("/api/shadow/submit")
def shadow_submit(payload: ShadowSubmitRequest, request: Request) -> JSONResponse:
    src = client_source(request)
    sid = _resolve_session_id(request, payload.session_id)
    res = shield.handle_shadow_write(
        session_id=sid,
        source=src,
        path="/api/shadow/submit",
        payload={"email": payload.email, "message": payload.message},
    )
    return JSONResponse(status_code=res["http_code"], content=res)


# --- Internal AI-Gateway ---
@app.post("/api/ai/scan")
def ai_scan(payload: PromptScanRequest, request: Request) -> JSONResponse:
    src = client_source(request, payload.source)
    ua = request.headers.get("user-agent", "")
    if shield.is_blocked(src):
        return JSONResponse(status_code=403, content={"allowed": False, "action": "blocked_source", "detail": "Bron staat op slot (HTTP 403)."})
    res = shield.scan_prompt(payload.prompt, source=src, user_agent=ua)
    code = 200 if res["allowed"] else 403
    return JSONResponse(status_code=code, content=res)


# --- Endpoint Hardware / USB & Physical Door Access ---
@app.post("/api/usb/event")
def usb_event(payload: UsbEventRequest) -> JSONResponse:
    res = shield.check_usb_event(
        device_id=payload.device_id,
        is_hid_keyboard=payload.is_hid_keyboard,
        keystrokes_per_sec=payload.keystrokes_per_sec,
        transfer_mb_per_min=payload.transfer_mb_per_min,
        contains_canary=payload.contains_canary,
    )
    code = 200 if res["allowed"] else 403
    return JSONResponse(status_code=code, content=res)


@app.post("/api/door/event")
def door_event(payload: DoorEventRequest) -> JSONResponse:
    res = shield.check_door_event(badge_id=payload.badge_id, location=payload.location, hour=payload.hour)
    code = 200 if res["allowed"] else 403
    return JSONResponse(status_code=code, content=res)


# --- Computer-Use AI Agents (Skydive, Freefall, etc.) ---
@app.post("/api/agent/computer-use/check")
def computer_use_check(payload: ComputerUseActionRequest) -> JSONResponse:
    res = shield.check_computer_use_action(
        agent_name=payload.agent_name,
        target_app=payload.target_app,
        action_type=payload.action_type,
        screen_text=payload.screen_text,
        human_approved=payload.human_approved,
        background_mode=payload.background_mode,
    )
    code = 200 if res["allowed"] else 403
    return JSONResponse(status_code=code, content=res)


# --- Nextcloud (nc) Bidirectional Volatility Guard ---
@app.post("/api/nextcloud/traffic")
def nextcloud_traffic(payload: NextcloudTrafficRequest, request: Request) -> JSONResponse:
    src = client_source(request, payload.source)
    res = shield.check_nextcloud_traffic(
        direction=payload.direction,
        source=src,
        requests_per_min=payload.requests_per_min,
        mb_per_min=payload.mb_per_min,
    )
    code = 200 if res["allowed"] else 403
    return JSONResponse(status_code=code, content=res)


# --- IIS / .NET Framework Dec 2026 Virtual Patch ---
@app.post("/api/iis/check")
def iis_check(payload: IISCheckRequest, request: Request) -> JSONResponse:
    src = client_source(request, payload.source)
    res = shield.check_iis_request(
        source=src,
        path=payload.path,
        range_header=payload.range_header,
        body=payload.body,
    )
    code = 200 if res["allowed"] else 403
    return JSONResponse(status_code=code, content=res)


# --- Cloud & On-Prem Connectors ---
@app.get("/api/connectors")
def get_connectors() -> dict[str, Any]:
    return {"connectors": shield.connector_hub.snapshot()}


@app.post("/api/admin/connectors/freeze", dependencies=[Depends(require_admin)])
def admin_freeze_connectors(target: str = "all-suspicious-sessions", reason: str = "Handmatige cross-cloud bevriezing") -> dict[str, Any]:
    results = shield.connector_hub.freeze_all(target[:64], reason[:120])
    shield.log("error", "CLOUD-FREEZE", f"Cross-cloud sessiebevriezing uitgevoerd voor '{target[:64]}'.")
    return {"results": results}


# --- Admin-protected Controls ---
@app.post("/api/admin/unlock", dependencies=[Depends(require_admin)])
def admin_unlock() -> dict[str, Any]:
    return {"unlocked_count": shield.unlock_all()}


@app.post("/api/admin/kill-switch", dependencies=[Depends(require_admin)])
def admin_kill_switch() -> dict[str, Any]:
    with shield._lock:
        shield.global_killed = not shield.global_killed
        shield.log(
            "error" if shield.global_killed else "success",
            "NOODREM",
            "Globale Kill Switch geactiveerd!" if shield.global_killed else "Globale Kill Switch opgeheven.",
        )
        return {"global_killed": shield.global_killed}


@app.post("/api/admin/agents/{agent_id}/toggle", dependencies=[Depends(require_admin)])
def admin_toggle_agent(agent_id: str) -> dict[str, Any]:
    with shield._lock:
        agent = shield.agents.get(agent_id)
        if not agent:
            raise HTTPException(status_code=404, detail="Agent niet gevonden.")
        agent.active = not agent.active
        shield.log("success" if agent.active else "error", "AGENT", f"{agent.name} {'hervat' if agent.active else 'stopgezet via Kill Switch'}.")
        return {"id": agent.id, "active": agent.active}


@app.post("/api/admin/auto-lock", dependencies=[Depends(require_admin)])
def admin_auto_lock(payload: AutoLockToggleRequest) -> dict[str, Any]:
    with shield._lock:
        shield.auto_lock = payload.enabled
        shield.log("success" if payload.enabled else "warning", "DEUR-SLOT", f"Auto-blokkeren {'AAN' if payload.enabled else 'UIT'}.")
        return {"auto_lock": shield.auto_lock}


@app.post("/api/admin/patterns", dependencies=[Depends(require_admin)])
def admin_add_pattern(payload: LearnedPatternRequest) -> dict[str, Any]:
    try:
        return shield.add_learned_pattern(payload.token, pattern_type=payload.pattern_type)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/admin/mode", dependencies=[Depends(require_admin)])
def admin_set_mode(payload: ModeRequest) -> dict[str, Any]:
    try:
        return {"shield_mode": shield.set_mode(payload.mode)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
