from typing import List, Optional
from fastapi import APIRouter, Request, Depends, Form, HTTPException, status
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from database import get_db
from models import User, Role, UserRole
from auth import require_roles, get_password_hash

router = APIRouter()
templates = Jinja2Templates(directory="templates")


def fetch_roles_for_user(db: Session, user_id: int) -> List[str]:
    q = (
        db.query(Role.name)
        .join(UserRole, UserRole.role_id == Role.role_id)
        .filter(UserRole.user_id == user_id, Role.is_active == 1)
    )
    return [r[0] for r in q.all()]


@router.get("/users")
def users_list(request: Request, db: Session = Depends(get_db), admin=Depends(require_roles("ADMIN"))):
    users = db.query(User).order_by(User.user_id).all()
    roles_map = {u.user_id: fetch_roles_for_user(db, u.user_id) for u in users}

    return templates.TemplateResponse("users_list.html", {
        "request": request,
        "user": admin,
        "users": users,
        "roles_map": roles_map
    })


@router.get("/users/new")
def user_new_form(request: Request, admin=Depends(require_roles("ADMIN"))):
    return templates.TemplateResponse("user_new.html", {
        "request": request,
        "user": admin
    })


@router.post("/users/new")
def user_create(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    full_name: str = Form(""),
    email: Optional[str] = Form(None),
    department_id: Optional[int] = Form(None),
    role: str = Form("USER"),
    db: Session = Depends(get_db),
    admin=Depends(require_roles("ADMIN"))
):
    if db.query(User).filter(User.username == username).first():
        return templates.TemplateResponse(
            "user_new.html",
            {"request": request, "user": admin, "error": "Username already exists."},
            status_code=400
        )

    hashed = get_password_hash(password)
    u = User(
        username=username,
        full_name=full_name,
        password_hash=hashed,
        email=email,
        department_id=department_id,
        is_active=1
    )
    db.add(u)
    db.commit()
    db.refresh(u)

    role_row = db.query(Role).filter(Role.name == role.upper()).first()
    if not role_row:
        role_row = Role(name=role.upper(), description=f"Auto-created {role.upper()}")
        db.add(role_row)
        db.commit()
        db.refresh(role_row)

    db.add(UserRole(user_id=u.user_id, role_id=role_row.role_id))
    db.commit()

    return RedirectResponse("/users", 303)


@router.get("/users/edit/{user_id}")
def user_edit_form(user_id: int, request: Request, db: Session = Depends(get_db), admin=Depends(require_roles("ADMIN"))):
    u = db.query(User).filter(User.user_id == user_id).first()
    if not u:
        raise HTTPException(404)

    return templates.TemplateResponse("user_edit.html", {
        "request": request,
        "user": admin,
        "data": u,
        "current_roles": fetch_roles_for_user(db, user_id)
    })


@router.post("/users/edit/{user_id}")
def user_edit(
    user_id: int,
    request: Request,
    full_name: str = Form(""),
    email: Optional[str] = Form(None),
    department_id: Optional[int] = Form(None),
    role: str = Form("USER"),
    is_active: int = Form(1),
    new_password: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    admin=Depends(require_roles("ADMIN"))
):
    u = db.query(User).filter(User.user_id == user_id).first()
    if not u:
        raise HTTPException(404)

    u.full_name = full_name
    u.email = email
    u.department_id = department_id
    u.is_active = int(is_active)

    if new_password:
        u.password_hash = get_password_hash(new_password)

    db.commit()

    db.query(UserRole).filter(UserRole.user_id == user_id).delete()
    db.commit()

    role_row = db.query(Role).filter(Role.name == role.upper()).first()
    if not role_row:
        role_row = Role(name=role.upper(), description=f"Auto-created {role.upper()}")
        db.add(role_row)
        db.commit()
        db.refresh(role_row)

    db.add(UserRole(user_id=user_id, role_id=role_row.role_id))
    db.commit()

    return RedirectResponse("/users", 303)


@router.get("/users/toggle_active/{user_id}")
def user_toggle(user_id: int, db: Session = Depends(get_db), admin=Depends(require_roles("ADMIN"))):
    u = db.query(User).filter(User.user_id == user_id).first()
    if not u:
        raise HTTPException(404)

    u.is_active = 0 if u.is_active == 1 else 1
    db.commit()

    return RedirectResponse("/users", 303)


@router.get("/users/delete/{user_id}")
def user_delete(user_id: int, db: Session = Depends(get_db), admin=Depends(require_roles("ADMIN"))):
    db.query(UserRole).filter(UserRole.user_id == user_id).delete()
    db.query(User).filter(User.user_id == user_id).delete()
    db.commit()

    return RedirectResponse("/users", 303)
