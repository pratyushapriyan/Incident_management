from fastapi import APIRouter, Request, Depends, Form
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from datetime import datetime
import bcrypt

from database import get_db
from models import User, UserRole
from utils import render_template
from auth import require_roles

router = APIRouter()

# -----------------------
# Static Roles & Departments
# -----------------------

ROLES = {
    1: "ADMIN",
    2: "USER",
}

DEPARTMENTS = {
    1: "Manager",
    2: "Team Lead",
    3: "Senior Agent",
    4: "Agent",
}

# -----------------------
# Users list (ADMIN only)
# -----------------------
@router.get("/users")
def users_list(
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("ADMIN")),
):
    users = db.query(User).order_by(User.user_id.desc()).all()

    # Map user_id -> role name
    user_role_map = {}
    roles = db.query(UserRole).all()
    for r in roles:
        user_role_map[r.user_id] = ROLES.get(r.role_id, "UNKNOWN")

    return render_template(
        request,
        "users_list.html",
        {
            "users": users,
            "user_role_map": user_role_map,
            "departments": DEPARTMENTS,
        },
        db,
    )

# -----------------------
# New user form
# -----------------------
@router.get("/users/new")
def user_new_form(
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("ADMIN")),
):
    return render_template(
        request,
        "user_new.html",
        {
            "roles": ROLES,
            "departments": DEPARTMENTS,
        },
        db,
    )

# -----------------------
# Create user
# -----------------------
@router.post("/users/new")
def user_create(
    request: Request,
    username: str = Form(...),
    full_name: str = Form(...),
    email: str = Form(""),
    password: str = Form(...),
    role: int = Form(...),
    department_id: int = Form(...),
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("ADMIN")),
):
    hashed_pw = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

    user = User(
        username=username,
        password_hash=hashed_pw,
        full_name=full_name,
        email=email,
        department_id=department_id,
        is_active=1,
        created_at=datetime.utcnow(),
        updated_at=datetime.utcnow(),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    db.add(UserRole(user_id=user.user_id, role_id=role))
    db.commit()

    return RedirectResponse("/users", status_code=303)

# -----------------------
# Edit user form
# -----------------------
@router.get("/users/{user_id}/edit")
def user_edit_form(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("ADMIN")),
):
    user = db.query(User).filter(User.user_id == user_id).first()
    role_row = db.query(UserRole).filter(UserRole.user_id == user_id).first()

    return render_template(
        request,
        "user_edit.html",
        {
            "data": user,
            "current_role": role_row.role_id if role_row else 2,
            "roles": ROLES,
            "departments": DEPARTMENTS,
        },
        db,
    )

# -----------------------
# Update user
# -----------------------
@router.post("/users/{user_id}/edit")
def user_update(
    user_id: int,
    full_name: str = Form(...),
    email: str = Form(""),
    department_id: int = Form(...),
    role: int = Form(...),
    new_password: str = Form(""),
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("ADMIN")),
):
    user = db.query(User).filter(User.user_id == user_id).first()

    user.full_name = full_name
    user.email = email
    user.department_id = department_id
    user.updated_at = datetime.utcnow()

    if new_password.strip():
        user.password_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()

    db.query(UserRole).filter(UserRole.user_id == user_id).delete()
    db.add(UserRole(user_id=user_id, role_id=role))

    db.commit()
    return RedirectResponse("/users", status_code=303)
