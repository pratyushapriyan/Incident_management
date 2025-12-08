# notifications_worker.py
import time
from datetime import datetime

from sqlalchemy.orm import Session

from database import SessionLocal
from models import Notification


# ---- STUB SENDER FUNCTIONS: replace with your actual gateways ----

def send_email(user_id: int, subject: str, message: str) -> None:
    # TODO: look up user email in DB and send via SMTP / API
    print(f"[EMAIL] to user {user_id}: {subject}\n{message}\n")


def send_sms(user_id: int, message: str) -> None:
    # TODO: integrate with your SMS provider (HTTP API, SMPP, etc.)
    print(f"[SMS] to user {user_id}: {message}\n")


def send_whatsapp(user_id: int, message: str) -> None:
    # TODO: integrate with your WhatsApp gateway / BSP API
    print(f"[WHATSAPP] to user {user_id}: {message}\n")


def process_notification(db: Session, n: Notification):
    try:
        if n.channel == "EMAIL":
            send_email(n.user_id, n.subject or "Notification", n.message)
        elif n.channel == "SMS":
            send_sms(n.user_id, n.message)
        elif n.channel == "WHATSAPP":
            send_whatsapp(n.user_id, n.message)
        else:
            # SYSTEM / WEBHOOK / others
            print(f"[{n.channel}] notification {n.notification_id}: {n.message}")

        n.status = "SENT"
        n.sent_at = datetime.utcnow()
        n.error_message = None

    except Exception as e:
        n.status = "FAILED"
        n.error_message = str(e)[:250]


def main_loop(poll_interval_seconds: int = 5):
    while True:
        db = SessionLocal()
        try:
            pending = (
                db.query(Notification)
                .filter(Notification.status == "PENDING")
                .order_by(Notification.created_at.asc())
                .limit(50)
                .all()
            )

            if not pending:
                db.close()
                time.sleep(poll_interval_seconds)
                continue

            for n in pending:
                process_notification(db, n)
                db.add(n)

            db.commit()
        finally:
            db.close()

        time.sleep(1)


if __name__ == "__main__":
    main_loop()
