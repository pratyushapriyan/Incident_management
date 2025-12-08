# create_admin.py
"""
Run this once to create an initial admin user and ADMIN role.
Usage: python create_admin.py
"""
from database import SessionLocal, engine, Base
from auth import get_password_hash
from models import User, Role, UserRole

# Ensure tables exist
Base.metadata.create_all(bind=engine)

db = SessionLocal()
try:
    username = "admin"
    password = "admin123"  # change to a secure password
    full_name = "Admin User"
    email = "admin@example.com"

    # create user
    hashed = get_password_hash(password)
    user = User(username=username, password_hash=hashed, full_name=full_name, email=email, is_active=1)
    db.add(user)
    db.commit()
    db.refresh(user)

    # create ADMIN role (if not exists)
    role = db.query(Role).filter(Role.name == "ADMIN").first()
    if not role:
        role = Role(name="ADMIN", description="Super admin", is_active=1)
        db.add(role)
        db.commit()
        db.refresh(role)

    # map user to role
    ur = UserRole(user_id=user.user_id, role_id=role.role_id)
    db.add(ur)
    db.commit()

    print(f"Admin user created: username={username}, password={password}")
    print("Please change the password after first login.")
finally:
    db.close()
