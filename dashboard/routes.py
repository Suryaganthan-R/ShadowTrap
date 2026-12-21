from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from pathlib import Path

from dashboard.auth import is_authenticated, verify_auth
from database.session import get_db
from database.models import SSHSession

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
def dashboard_home(request: Request):
    if not is_authenticated(request):
        return RedirectResponse(url="/soc-ui/", status_code=302)

    html_path = Path("dashboard/index.html")
    return html_path.read_text()


@router.get("/sessions", dependencies=[Depends(verify_auth)])
def get_sessions(db: Session = Depends(get_db)):
    sessions = db.query(SSHSession).order_by(SSHSession.id.desc()).limit(50).all()

    return [
        {
            "ip": s.ip_address,
            "username": s.username,
            "command": s.command,
            "risk": s.risk_score,
            "time": s.timestamp,
        }
        for s in sessions
    ]
