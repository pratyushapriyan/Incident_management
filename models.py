# models.py
from sqlalchemy import (
    Column, BigInteger, Integer, String, Text,
    DateTime, Enum
)
from datetime import datetime
from database import Base
# ---------- USERS / ROLES ----------
class User(Base):
    __tablename__ = "users"
    user_id = Column(BigInteger, primary_key=True, autoincrement=True)
    username = Column(String(100), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    full_name = Column(String(150), nullable=False)
    email = Column(String(150))
    department_id = Column(BigInteger)
    is_active = Column(Integer, default=1)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
class Role(Base):
    __tablename__ = "roles"
    role_id = Column(BigInteger, primary_key=True, autoincrement=True)
    name = Column(String(100), unique=True, nullable=False)  # ADMIN, MANAGER, AGENT, etc.
    description = Column(String(255))
    is_active = Column(Integer, default=1)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
class UserRole(Base):
    __tablename__ = "user_roles"
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    user_id = Column(BigInteger, nullable=False)
    role_id = Column(BigInteger, nullable=False)
    assigned_at = Column(DateTime, default=datetime.utcnow)
# ---------- INCIDENT CORE ----------
class Incident(Base):
    __tablename__ = "incidents"
    incident_id = Column(BigInteger, primary_key=True, autoincrement=True)
    client_id = Column(BigInteger)
    vendor_id = Column(BigInteger)
    category_id = Column(BigInteger)
    customer_id = Column(String(64))
    customer_name = Column(String(255))
    campaign_id = Column(String(64))
    batch_no = Column(String(64))
    channel = Column(String(32))
    title = Column(String(255), nullable=False)
    description = Column(Text)
    severity = Column(
        Enum("LOW", "MEDIUM", "HIGH", "CRITICAL", name="incident_severity"),
        default="MEDIUM",
        nullable=False,
    )
    status = Column(
        Enum("OPEN", "IN_PROGRESS", "ON_HOLD", "RESOLVED", "CLOSED", "CANCELLED",
             name="incident_status"),
        default="OPEN",
        nullable=False,
    )
    source = Column(
        Enum("MONITORING", "CUSTOMER", "AGENT", "VENDOR", "INTERNAL", "OTHER",
             name="incident_source"),
        default="MONITORING",
        nullable=False,
    )
    current_owner_user_id = Column(BigInteger)
    current_owner_dept_id = Column(BigInteger)
    detected_at = Column(DateTime, default=datetime.utcnow)
    acknowledged_at = Column(DateTime)
    resolved_at = Column(DateTime)
    closed_at = Column(DateTime)
    due_at = Column(DateTime)
    sent_count = Column(Integer, default=0)
    executed_count = Column(Integer, default=0)
    difference_count = Column(Integer, default=0)
    reach = Column(Integer, default=0)
    respond = Column(Integer, default=0)
    react = Column(Integer, default=0)
    created_by_user_id = Column(BigInteger)
    updated_by_user_id = Column(BigInteger)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
class IncidentAssignment(Base):
    __tablename__ = "incident_assignments"
    assignment_id = Column(BigInteger, primary_key=True, autoincrement=True)
    incident_id = Column(BigInteger, nullable=False)
    assigned_to_user_id = Column(BigInteger)
    assigned_to_dept_id = Column(BigInteger)
    assigned_by_user_id = Column(BigInteger)
    from_user_id = Column(BigInteger)
    from_dept_id = Column(BigInteger)
    note = Column(String(255))
    assigned_at = Column(DateTime, default=datetime.utcnow)
    unassigned_at = Column(DateTime)
    is_active = Column(Integer, default=1)
class IncidentStatusHistory(Base):
    __tablename__ = "incident_status_history"
    history_id = Column(BigInteger, primary_key=True, autoincrement=True)
    incident_id = Column(BigInteger, nullable=False)
    old_status = Column(String(30))
    new_status = Column(String(30), nullable=False)
    changed_by_user_id = Column(BigInteger)
    note = Column(String(255))
    changed_at = Column(DateTime, default=datetime.utcnow)
class IncidentComment(Base):
    __tablename__ = "incident_comments"
    comment_id = Column(BigInteger, primary_key=True, autoincrement=True)
    incident_id = Column(BigInteger, nullable=False)
    user_id = Column(BigInteger)
    visibility = Column(
        Enum("INTERNAL", "EXTERNAL", name="comment_visibility"),
        default="INTERNAL",
        nullable=False,
    )
    comment_text = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
# ---------- NOTIFICATIONS ----------
class UserNotificationSettings(Base):
    __tablename__ = "user_notification_settings"
    setting_id = Column(BigInteger, primary_key=True, autoincrement=True)
    user_id = Column(BigInteger, nullable=False)
    channel = Column(
        Enum("EMAIL", "SMS", "SYSTEM", "WHATSAPP", "WEBHOOK",
             name="notification_channel"),
        nullable=False,
    )
    notify_on_new_incident = Column(Integer, default=0)
    notify_on_assignment = Column(Integer, default=1)
    notify_on_status_change = Column(Integer, default=1)
    notify_on_comment = Column(Integer, default=0)
    is_enabled = Column(Integer, default=1)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
class Notification(Base):
    __tablename__ = "notifications"
    notification_id = Column(BigInteger, primary_key=True, autoincrement=True)
    incident_id = Column(BigInteger)
    user_id = Column(BigInteger)
    channel = Column(String(20), nullable=False)   # EMAIL/SMS/WHATSAPP/...
    subject = Column(String(255))
    message = Column(Text, nullable=False)
    status = Column(
        Enum("PENDING", "SENT", "FAILED", name="notification_status"),
        default="PENDING",
        nullable=False,
    )
    error_message = Column(String(255))
    created_at = Column(DateTime, default=datetime.utcnow)
    sent_at = Column(DateTime)
# ---------- MFA LOGIN TOKENS ----------
class LoginMFAToken(Base):
    __tablename__ = "login_mfa_tokens"
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    user_id = Column(BigInteger, nullable=False)
    otp_code = Column(String(10), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    consumed = Column(Integer, default=0)

    # Add to models.py (paste below other models)

class Department(Base):
    __tablename__ = "departments"
    department_id = Column(BigInteger, primary_key=True, autoincrement=True)
    department_name = Column(String(150), nullable=False)
    description = Column(String(255))
    is_active = Column(Integer, default=1)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class Client(Base):
    __tablename__ = "clients"
    client_id = Column(BigInteger, primary_key=True, autoincrement=True)
    client_name = Column(String(255), nullable=False)
    contact_email = Column(String(255))
    contact_phone = Column(String(50))
    description = Column(Text)
    is_active = Column(Integer, default=1)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class Vendor(Base):
    __tablename__ = "vendors"
    vendor_id = Column(BigInteger, primary_key=True, autoincrement=True)
    vendor_name = Column(String(255), nullable=False)
    contact_email = Column(String(255))
    contact_phone = Column(String(50))
    description = Column(Text)
    is_active = Column(Integer, default=1)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class Attachment(Base):
    __tablename__ = "attachments"
    attachment_id = Column(BigInteger, primary_key=True, autoincrement=True)
    incident_id = Column(BigInteger, nullable=False)          # references incidents.incident_id (no FK)
    uploaded_by_user_id = Column(BigInteger)                  # references users.user_id (no FK)
    filename = Column(String(255), nullable=False)
    storage_path = Column(String(1024), nullable=False)
    content_type = Column(String(100))
    file_size = Column(BigInteger)
    created_at = Column(DateTime, default=datetime.utcnow)


class Tag(Base):
    __tablename__ = "tags"
    tag_id = Column(BigInteger, primary_key=True, autoincrement=True)
    tag_name = Column(String(100), nullable=False, unique=True)
    description = Column(String(255))
    created_at = Column(DateTime, default=datetime.utcnow)


class IncidentTag(Base):
    __tablename__ = "incident_tags"
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    incident_id = Column(BigInteger, nullable=False)   # no FK
    tag_id = Column(BigInteger, nullable=False)        # no FK
    created_at = Column(DateTime, default=datetime.utcnow)


class IncidentAudit(Base):
    __tablename__ = "incident_audit"
    audit_id = Column(BigInteger, primary_key=True, autoincrement=True)
    incident_id = Column(BigInteger, nullable=False)
    changed_by_user_id = Column(BigInteger)
    change_type = Column(String(50), nullable=False)
    field_name = Column(String(100))
    old_value = Column(Text)
    new_value = Column(Text)
    note = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)


class SLAPolicy(Base):
    __tablename__ = "sla_policies"
    sla_id = Column(BigInteger, primary_key=True, autoincrement=True)
    name = Column(String(150), nullable=False)
    description = Column(Text)
    timeframe_minutes = Column(Integer, nullable=False)
    severity = Column(
        Enum("LOW","MEDIUM","HIGH","CRITICAL", name="sla_severity"),
        nullable=False
    )
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)



