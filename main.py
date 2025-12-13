# main.py
import os
import random
import smtplib
from email.mime.text import MIMEText
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any

from dotenv import load_dotenv
load_dotenv()  # loads .env if present

from fastapi import (
    FastAPI, Request, Form, Depends, BackgroundTasks, HTTPException, status
)
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

# App internals
from database import Base, engine, get_db
from models import (
    User, LoginMFAToken, Incident, IncidentStatusHistory,
    IncidentAssignment, IncidentComment, Notification
)
from auth import (
    create_access_token, verify_password,
    get_current_user_from_request, get_user_roles
)


from user_routes import router as user_router

app = FastAPI(title="Incident Management", version="1.3.1")

# static + templates
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

# include user management router
app.include_router(user_router)

Base.metadata.create_all(bind=engine)



# -------------------------
# SMTP helper
# -------------------------
def send_email_smtp(to_email: str, subject: str, body: str):
    """
    Send email via SMTP. Uses env vars:
      SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM
    Supports STARTTLS (default port 587) and SSL (port 465).
    """
    host = os.getenv("SMTP_HOST")
    port = int(os.getenv("SMTP_PORT", "587"))
    user = os.getenv("SMTP_USER")
    password = os.getenv("SMTP_PASS")
    sender = os.getenv("SMTP_FROM", user)

    if not (host and user and password):
        print("SMTP not configured - cannot send email")
        return

    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = to_email

    try:
        if port == 465:
            # SSL
            with smtplib.SMTP_SSL(host, port) as smtp:
                smtp.login(user, password)
                smtp.sendmail(sender, [to_email], msg.as_string())
        else:
            # STARTTLS (587)
            with smtplib.SMTP(host, port) as smtp:
                smtp.ehlo()
                smtp.starttls()
                smtp.ehlo()
                smtp.login(user, password)
                smtp.sendmail(sender, [to_email], msg.as_string())
        print(f"Email sent to {to_email}")
    except Exception as e:
        # print error for debugging; in production use a logger
        print("Failed to send email:", e)


# -------------------------
# helper: logged-in user for templates
# -------------------------
def get_logged_in_user(request: Request, db: Session):
    try:
        user = get_current_user_from_request(request, db)
        if not user:
            return None

        # Load roles of this user
        roles = get_user_roles(db, user.user_id)

        # Add dynamic flag for admin
        user.is_admin = "ADMIN" in roles

        return user

    except:
        return None


def render_template(request: Request, template_name: str, context: Dict[str, Any], db: Session):
    """
    Helper to render templates and automatically inject `user` and `roles`.
    - If a user is logged in (via get_current_user_from_request), add 'user' and 'roles'
      to the context (but do not override if already present).
    - Must pass the same `db` session as used in the route.
    """
    ctx = dict(context) if context else {}
    if "request" not in ctx:
        ctx["request"] = request

    if "user" not in ctx:
        user = get_logged_in_user(request, db)
        if user:
            ctx["user"] = user
            # attach roles
            try:
                roles = get_user_roles(db, user.user_id)
            except Exception:
                roles = []
            ctx["roles"] = roles
        else:
            ctx.setdefault("user", None)
            ctx.setdefault("roles", [])
    else:
        # if user exists in context but roles not passed, add roles
        if "roles" not in ctx and ctx.get("user"):
            try:
                ctx["roles"] = get_user_roles(db, ctx["user"].user_id)
            except Exception:
                ctx["roles"] = []

    return templates.TemplateResponse(template_name, ctx)


# -------------------------
# AUTH ROUTES WITH MFA
# -------------------------

@app.get("/login")
def login_form(request: Request):
    return templates.TemplateResponse(
        "login.html",
        {"request": request, "error": None, "user": None},
    )


@app.post("/login")
def login_start_mfa(
    request: Request,
    background_tasks: BackgroundTasks,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    """
    Step 1: verify username/password, create MFA token, enqueue Notification row,
            and send OTP to user's email via background task.
    """
    # 1) Verify username/password
    user = db.query(User).filter(User.username == username, User.is_active == 1).first()
    if not user or not verify_password(password, user.password_hash):
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": "Invalid username or password", "user": None},
            status_code=400,
        )

    # 2) Generate OTP
    otp = f"{random.randint(0, 999999):06d}"  # 6-digit zero-padded

    # 3) Create MFA challenge record (valid for 5 minutes)
    expires_at = datetime.utcnow() + timedelta(minutes=5)
    mfa = LoginMFAToken(
        user_id=user.user_id,
        otp_code=otp,
        expires_at=expires_at,
        consumed=0,
    )
    db.add(mfa)

    # 4) Enqueue notification (DB audit)
    n = Notification(
        incident_id=None,
        user_id=user.user_id,
        channel="EMAIL",
        subject="Your login code",
        message=f"Your login code is: {otp}\nThis code is valid for 5 minutes.",
        status="PENDING",
    )
    db.add(n)
    db.commit()
    db.refresh(mfa)

    # 5) Send OTP to user's email in background (if email exists)
    if user.email:
        subject = "Your Incident Desk login code"
        body = (
            f"Hello {user.full_name or user.username},\n\n"
            f"Your login code is: {otp}\nThis code is valid for 5 minutes.\n\n"
            "If you did not request this code, please ignore this email."
        )
        background_tasks.add_task(send_email_smtp, user.email, subject, body)
    else:
        print(f"User {user.username} has no email configured; OTP stored in DB only.")

    # 6) Redirect to MFA page with challenge id
    return RedirectResponse(
        url=f"/login/mfa?challenge_id={mfa.id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@app.get("/login/mfa")
def login_mfa_form(
    request: Request,
    challenge_id: int,
    db: Session = Depends(get_db),
):
    mfa = db.query(LoginMFAToken).filter(LoginMFAToken.id == challenge_id).first()
    if not mfa or mfa.consumed == 1 or mfa.expires_at < datetime.utcnow():
        return templates.TemplateResponse(
            "login_mfa.html",
            {
                "request": request,
                "error": "This login code is invalid or expired. Please login again.",
                "challenge_id": None,
                "user": None,
            },
            status_code=400,
        )

    return templates.TemplateResponse(
        "login_mfa.html",
        {"request": request, "error": None, "challenge_id": challenge_id, "user": None},
    )


@app.post("/login/mfa")
def login_mfa_verify(
    request: Request,
    challenge_id: int = Form(...),
    otp_code: str = Form(...),
    db: Session = Depends(get_db),
):
    mfa = db.query(LoginMFAToken).filter(LoginMFAToken.id == challenge_id).first()
    if not mfa:
        return templates.TemplateResponse(
            "login_mfa.html",
            {
                "request": request,
                "error": "Invalid login attempt. Please login again.",
                "challenge_id": None,
                "user": None,
            },
            status_code=400,
        )

    # Check expiry and consumption
    if mfa.consumed == 1 or mfa.expires_at < datetime.utcnow():
        return templates.TemplateResponse(
            "login_mfa.html",
            {
                "request": request,
                "error": "This login code has expired. Please login again.",
                "challenge_id": None,
                "user": None,
            },
            status_code=400,
        )

    # Check OTP
    if mfa.otp_code != otp_code.strip():
        return templates.TemplateResponse(
            "login_mfa.html",
            {
                "request": request,
                "error": "Incorrect code. Please try again.",
                "challenge_id": challenge_id,
                "user": None,
            },
            status_code=400,
        )

    # Mark used
    mfa.consumed = 1
    db.add(mfa)

    # Fetch user and roles
    user = db.query(User).filter(User.user_id == mfa.user_id, User.is_active == 1).first()
    if not user:
        return templates.TemplateResponse(
            "login_mfa.html",
            {
                "request": request,
                "error": "User not found or inactive.",
                "challenge_id": None,
                "user": None,
            },
            status_code=400,
        )

    roles = get_user_roles(db, user.user_id)

    # Create final access token (include roles)
    token = create_access_token({"sub": str(user.user_id), "roles": roles})

    db.commit()

    # Set cookie and redirect to dashboard
    response = RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        secure=False,  # set True when serving over HTTPS
        samesite="lax",
    )
    return response


@app.get("/logout")
def logout():
    response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie("access_token")
    return response


# -------------------------
# ROOT & DASHBOARD
# -------------------------
@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/dashboard")


@app.get("/dashboard")
def dashboard(
    request: Request,
    db: Session = Depends(get_db),
):
    user = get_logged_in_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    total_incidents = db.query(Incident).count()
    open_incidents = (
        db.query(Incident)
        .filter(Incident.status.in_(["OPEN", "IN_PROGRESS", "ON_HOLD"]))
        .count()
    )
    critical_incidents = (
        db.query(Incident)
        .filter(Incident.severity == "CRITICAL")
        .count()
    )

    sla_breached = (
        db.query(Incident)
        .filter(
            Incident.due_at.isnot(None),
            Incident.status.notin_(["RESOLVED", "CLOSED", "CANCELLED"]),
            Incident.due_at < datetime.utcnow(),
        )
        .order_by(Incident.due_at.asc())
        .limit(20)
        .all()
    )

    return render_template(
        request,
        "dashboard.html",
        {
            "total_incidents": total_incidents,
            "open_incidents": open_incidents,
            "critical_incidents": critical_incidents,
            "sla_breached": sla_breached,
        },
        db,
    )


# -------------------------
# INCIDENT LIST (unchanged)
# -------------------------
@app.get("/incidents")
def incidents_list(
    request: Request,
    status_filter: Optional[str] = None,
    severity_filter: Optional[str] = None,
    client_id: Optional[int] = None,
    db: Session = Depends(get_db),
):
    user = get_logged_in_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    query = db.query(Incident)

    if status_filter:
        query = query.filter(Incident.status == status_filter)
    if severity_filter:
        query = query.filter(Incident.severity == severity_filter)
    if client_id:
        query = query.filter(Incident.client_id == client_id)

    incidents = query.order_by(Incident.detected_at.desc()).limit(200).all()

    return render_template(
        request,
        "incidents_list.html",
        {
            "incidents": incidents,
            "status_filter": status_filter or "",
            "severity_filter": severity_filter or "",
        },
        db,
    )


# -------------------------
# NEW INCIDENT (unchanged)
# -------------------------
@app.get("/incidents/new")
def new_incident_form(
    request: Request,
    db: Session = Depends(get_db),
):
    user = get_logged_in_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    return render_template(request, "incident_new.html", {}, db)


@app.post("/incidents/new")
def create_incident(
    request: Request,
    title: str = Form(...),
    description: str = Form(""),
    severity: str = Form("MEDIUM"),
    client_id: Optional[int] = Form(None),
    campaign_id: Optional[str] = Form(None),
    channel: Optional[str] = Form(None),
    db: Session = Depends(get_db),
):
    user = get_logged_in_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    incident = Incident(
        title=title,
        description=description,
        severity=severity,
        status="OPEN",
        client_id=client_id,
        campaign_id=campaign_id,
        channel=channel,
        created_by_user_id=user.user_id,
        updated_by_user_id=user.user_id,
        due_at=None,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    history = IncidentStatusHistory(
        incident_id=incident.incident_id,
        old_status=None,
        new_status="OPEN",
        changed_by_user_id=user.user_id,
        note="Incident created",
    )
    db.add(history)

    create_notifications_on_new_incident(db, incident)
    db.commit()

    return RedirectResponse(
        url=f"/incidents/{incident.incident_id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


# -------------------------
# INCIDENT DETAIL (unchanged)
# -------------------------
@app.get("/incidents/{incident_id}")
def incident_detail(
    incident_id: int,
    request: Request,
    db: Session = Depends(get_db),
):
    user = get_logged_in_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    status_history: List[IncidentStatusHistory] = (
        db.query(IncidentStatusHistory)
        .filter(IncidentStatusHistory.incident_id == incident_id)
        .order_by(IncidentStatusHistory.changed_at.desc())
        .all()
    )

    assignments: List[IncidentAssignment] = (
        db.query(IncidentAssignment)
        .filter(IncidentAssignment.incident_id == incident_id)
        .order_by(IncidentAssignment.assigned_at.desc())
        .all()
    )

    comments: List[IncidentComment] = (
        db.query(IncidentComment).filter(IncidentComment.incident_id == incident_id).order_by(IncidentComment.created_at.asc()).all()
    )

    return render_template(
        request,
        "incident_detail.html",
        {
            "incident": incident,
            "status_history": status_history,
            "assignments": assignments,
            "comments": comments,
        },
        db,
    )


# -------------------------
# STATUS UPDATE / ASSIGN / COMMENT helpers (unchanged)
# -------------------------
def create_notifications_on_new_incident(db: Session, incident: Incident):
    n = Notification(
        incident_id=incident.incident_id,
        user_id=1,
        channel="EMAIL",
        subject=f"New incident #{incident.incident_id}: {incident.title}",
        message=f"A new incident was created.\n\nTitle: {incident.title}\nSeverity: {incident.severity}",
        status="PENDING",
    )
    db.add(n)


def create_notifications_on_status_change(
    db: Session,
    incident: Incident,
    old_status: str,
    new_status: str,
):
    if not incident.current_owner_user_id:
        return
    n = Notification(
        incident_id=incident.incident_id,
        user_id=incident.current_owner_user_id,
        channel="EMAIL",
        subject=f"Incident #{incident.incident_id} status changed",
        message=f"Status changed from {old_status} to {new_status} for incident '{incident.title}'.",
        status="PENDING",
    )
    db.add(n)


def create_notifications_on_assignment(
    db: Session,
    incident: Incident,
    assigned_to_user_id: int,
    note: str,
):
    n = Notification(
        incident_id=incident.incident_id,
        user_id=assigned_to_user_id,
        channel="EMAIL",
        subject=f"You have been assigned incident #{incident.incident_id}",
        message=f"You have been assigned incident '{incident.title}'.\nNote: {note}",
        status="PENDING",
    )
    db.add(n)


def create_notifications_on_comment(
    db: Session,
    incident: Incident,
    commenter_user_id: int,
    visibility: str,
    comment_text: str,
):
    if not incident.current_owner_user_id or incident.current_owner_user_id == commenter_user_id:
        return
    n = Notification(
        incident_id=incident.incident_id,
        user_id=incident.current_owner_user_id,
        channel="EMAIL",
        subject=f"New comment on incident #{incident.incident_id}",
        message=f"New {visibility} comment on '{incident.title}':\n\n{comment_text}",
        status="PENDING",
    )
    db.add(n)
