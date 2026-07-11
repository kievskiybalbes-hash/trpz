"""Support-desk endpoints: tickets, messages, status changes, and the
manager/admin-only audit trail.
"""

from __future__ import annotations

from http import HTTPStatus

from backend.audit import write_audit, write_support_audit
from backend.config import SUPPORT_PRIORITIES, SUPPORT_STATUS_WAITING, SUPPORT_STATUSES
from backend.db import execute_insert_returning_id, get_connection
from backend.utils import (
    int_value,
    normalize_support_priority,
    normalize_support_status,
    now_iso,
    query_limit,
    row_to_support_audit,
    row_to_support_message,
    row_to_support_ticket,
    text_value,
)


class SupportHandlersMixin:
    def support_ticket_row(self, conn, ticket_id):
        return conn.execute(
            """
            SELECT support_tickets.*, users.username
            FROM support_tickets
            JOIN users ON users.id = support_tickets.user_id
            WHERE support_tickets.id=? AND COALESCE(support_tickets.is_deleted, 0)=0
            """,
            (ticket_id,),
        ).fetchone()

    def support_ticket_visible(self, user, ticket_row):
        if not ticket_row:
            return False
        if bool(ticket_row["is_deleted"]) if "is_deleted" in ticket_row else False:
            return False
        if user["role"] in {"manager", "admin"}:
            return True
        return ticket_row["user_id"] == user["id"]

    def handle_support_tickets(self, query):
        user = self._require_user()
        if not user:
            return

        ticket_id = int_value((query.get("ticket_id") or [""])[0])
        conn = get_connection()
        try:
            if ticket_id:
                ticket = self.support_ticket_row(conn, ticket_id)
                if not self.support_ticket_visible(user, ticket):
                    self._error("Заявку не знайдено", HTTPStatus.NOT_FOUND)
                    return

                messages = conn.execute(
                    """
                    SELECT support_messages.*, users.username, users.role
                    FROM support_messages
                    JOIN users ON users.id = support_messages.user_id
                    WHERE support_messages.ticket_id=? AND COALESCE(support_messages.is_deleted, 0)=0
                    ORDER BY support_messages.created_at ASC, support_messages.id ASC
                    """,
                    (ticket_id,),
                ).fetchall()
                self._send_json(
                    {
                        "ticket": row_to_support_ticket(ticket),
                        "messages": [row_to_support_message(row) for row in messages],
                    }
                )
                return

            limit = query_limit(query, default=200)
            search = text_value((query.get("search") or [""])[0])
            status_filter = text_value((query.get("status") or [""])[0])
            where = []
            params = []
            if user["role"] not in {"manager", "admin"}:
                where.append("support_tickets.user_id=?")
                params.append(user["id"])
            if status_filter:
                status_filter = normalize_support_status(status_filter) or status_filter
                where.append("support_tickets.status=?")
                params.append(status_filter)
            where.append("COALESCE(support_tickets.is_deleted, 0)=0")
            if search:
                where.append(
                    "("
                    "CAST(support_tickets.id AS TEXT)=? "
                    "OR LOWER(support_tickets.subject) LIKE LOWER(?) "
                    "OR LOWER(COALESCE(support_tickets.description, '')) LIKE LOWER(?) "
                    "OR LOWER(COALESCE(support_tickets.status, '')) LIKE LOWER(?) "
                    "OR LOWER(COALESCE(support_tickets.category, '')) LIKE LOWER(?) "
                    "OR LOWER(COALESCE(support_tickets.priority, '')) LIKE LOWER(?) "
                    "OR LOWER(users.username) LIKE LOWER(?)"
                    ")"
                )
                params.extend(
                    [
                        search,
                        f"%{search}%",
                        f"%{search}%",
                        f"%{search}%",
                        f"%{search}%",
                        f"%{search}%",
                        f"%{search}%",
                    ]
                )

            where_sql = f"WHERE {' AND '.join(where)}" if where else ""
            rows = conn.execute(
                f"""
                SELECT support_tickets.*, users.username,
                       (SELECT COUNT(*) FROM support_messages WHERE support_messages.ticket_id=support_tickets.id AND COALESCE(is_deleted, 0)=0) AS message_count,
                       (SELECT MAX(created_at) FROM support_messages WHERE support_messages.ticket_id=support_tickets.id AND COALESCE(is_deleted, 0)=0) AS last_message_at,
                       (SELECT message FROM support_messages WHERE support_messages.ticket_id=support_tickets.id AND COALESCE(is_deleted, 0)=0 ORDER BY created_at DESC, id DESC LIMIT 1) AS last_message
                FROM support_tickets
                JOIN users ON users.id = support_tickets.user_id
                {where_sql}
                ORDER BY support_tickets.updated_at DESC, support_tickets.id DESC
                LIMIT ?
                """,
                params + [limit],
            ).fetchall()
        finally:
            conn.close()

        self._send_json({"tickets": [row_to_support_ticket(row) for row in rows]})

    def handle_create_support_ticket(self, payload):
        user = self._require_user()
        if not user:
            return

        subject = text_value(payload.get("subject"))
        message = text_value(payload.get("message"))
        description = text_value(payload.get("description") or message)
        category = text_value(payload.get("category") or "Інше")
        priority = normalize_support_priority(payload.get("priority") or "середній") or "середній"
        if not subject:
            self._error("Вкажіть тему звернення")
            return
        if not description:
            self._error("Опишіть проблему або запит")
            return
        if priority not in SUPPORT_PRIORITIES:
            self._error("Невідомий пріоритет")
            return

        created_at = now_iso()
        conn = get_connection()
        try:
            ticket_id = execute_insert_returning_id(
                conn,
                """
                INSERT INTO support_tickets (user_id, subject, category, priority, description, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user["id"],
                    subject,
                    category,
                    priority,
                    description,
                    SUPPORT_STATUS_WAITING,
                    created_at,
                    created_at,
                ),
            )
            execute_insert_returning_id(
                conn,
                """
                INSERT INTO support_messages (ticket_id, user_id, message, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (ticket_id, user["id"], description, created_at),
            )
            write_support_audit(
                conn,
                ticket_id,
                user["id"],
                "create_ticket",
                None,
                SUPPORT_STATUS_WAITING,
                {"subject": subject, "category": category, "priority": priority},
            )
            write_audit(
                conn, user["id"], "create_support_ticket", {"ticket_id": ticket_id, "subject": subject}
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        self._send_json({"ok": True, "id": ticket_id, "status": SUPPORT_STATUS_WAITING})

    def handle_create_support_message(self, payload):
        user = self._require_user()
        if not user:
            return

        ticket_id = int_value(payload.get("ticket_id"))
        message = text_value(payload.get("message"))
        if not ticket_id:
            self._error("Не вказано ID заявки")
            return
        if not message:
            self._error("Повідомлення не може бути порожнім")
            return

        conn = get_connection()
        try:
            ticket = self.support_ticket_row(conn, ticket_id)
            if not self.support_ticket_visible(user, ticket):
                self._error("Заявку не знайдено", HTTPStatus.NOT_FOUND)
                return
            old_status = ticket["status"]
            new_status = old_status
            if user["role"] in {"manager", "admin"} and old_status not in {"вирішено", "закрито"}:
                new_status = "в роботі"
            timestamp = now_iso()
            execute_insert_returning_id(
                conn,
                """
                INSERT INTO support_messages (ticket_id, user_id, message, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (ticket_id, user["id"], message, timestamp),
            )
            closed_at = timestamp if new_status in {"вирішено", "закрито"} else None
            conn.execute(
                "UPDATE support_tickets SET status=?, updated_at=?, closed_at=? WHERE id=?",
                (new_status, timestamp, closed_at, ticket_id),
            )
            write_support_audit(
                conn,
                ticket_id,
                user["id"],
                "add_message",
                old_status,
                new_status,
                {"message_length": len(message)},
            )
            write_audit(conn, user["id"], "add_support_message", {"ticket_id": ticket_id})
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        self._send_json({"ok": True, "status": new_status})

    def handle_delete_support_message(self, payload):
        user = self._require_user()
        if not user:
            return

        message_id = int_value(payload.get("message_id"))
        if not message_id:
            self._error("Не вказано ID повідомлення")
            return

        conn = get_connection()
        try:
            row = conn.execute(
                """
                SELECT support_messages.*, support_tickets.user_id AS ticket_user_id,
                       support_tickets.status AS ticket_status
                FROM support_messages
                JOIN support_tickets ON support_tickets.id = support_messages.ticket_id
                WHERE support_messages.id=? AND COALESCE(support_messages.is_deleted, 0)=0
                """,
                (message_id,),
            ).fetchone()
            if not row:
                self._error("Повідомлення не знайдено", HTTPStatus.NOT_FOUND)
                return

            ticket = self.support_ticket_row(conn, row["ticket_id"])
            if not self.support_ticket_visible(user, ticket):
                self._error("Повідомлення не знайдено", HTTPStatus.NOT_FOUND)
                return
            if user["role"] not in {"manager", "admin"} and row["user_id"] != user["id"]:
                self._error("Можна видаляти тільки власні повідомлення", HTTPStatus.FORBIDDEN)
                return

            timestamp = now_iso()
            conn.execute(
                """
                UPDATE support_messages
                SET is_deleted=1, deleted_at=?, deleted_by=?
                WHERE id=?
                """,
                (timestamp, user["id"], message_id),
            )
            conn.execute("UPDATE support_tickets SET updated_at=? WHERE id=?", (timestamp, row["ticket_id"]))
            write_support_audit(
                conn,
                row["ticket_id"],
                user["id"],
                "delete_message",
                row["ticket_status"],
                row["ticket_status"],
                {"message_id": message_id, "message_owner_id": row["user_id"]},
            )
            write_audit(
                conn,
                user["id"],
                "delete_support_message",
                {"ticket_id": row["ticket_id"], "message_id": message_id},
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        self._send_json({"ok": True, "ticket_id": row["ticket_id"]})

    def handle_update_support_status(self, payload):
        user = self._require_roles({"manager", "admin"})
        if not user:
            return

        ticket_id = int_value(payload.get("ticket_id"))
        new_status = normalize_support_status(payload.get("status"))
        if not ticket_id:
            self._error("Не вказано ID заявки")
            return
        if new_status not in SUPPORT_STATUSES:
            self._error("Невідомий статус заявки")
            return

        conn = get_connection()
        try:
            ticket = self.support_ticket_row(conn, ticket_id)
            if not ticket:
                self._error("Заявку не знайдено", HTTPStatus.NOT_FOUND)
                return
            old_status = ticket["status"]
            closed_at = now_iso() if new_status in {"вирішено", "закрито"} else None
            conn.execute(
                """
                UPDATE support_tickets
                SET status=?, updated_at=?, closed_at=?
                WHERE id=?
                """,
                (new_status, now_iso(), closed_at, ticket_id),
            )
            write_support_audit(conn, ticket_id, user["id"], "change_status", old_status, new_status)
            write_audit(
                conn,
                user["id"],
                "change_support_status",
                {"ticket_id": ticket_id, "old_status": old_status, "new_status": new_status},
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        self._send_json({"ok": True, "status": new_status})

    def handle_delete_support_ticket(self, payload):
        user = self._require_user()
        if not user:
            return

        ticket_id = int_value(payload.get("ticket_id"))
        if not ticket_id:
            self._error("Не вказано ID заявки")
            return

        conn = get_connection()
        try:
            ticket = self.support_ticket_row(conn, ticket_id)
            if not ticket:
                self._error("Заявку не знайдено", HTTPStatus.NOT_FOUND)
                return
            if user["role"] not in {"manager", "admin"} and ticket["user_id"] != user["id"]:
                self._error("Недостатньо прав для видалення заявки", HTTPStatus.FORBIDDEN)
                return

            timestamp = now_iso()
            conn.execute(
                """
                UPDATE support_tickets
                SET is_deleted=1, deleted_at=?, deleted_by=?, updated_at=?
                WHERE id=?
                """,
                (timestamp, user["id"], timestamp, ticket_id),
            )
            write_support_audit(
                conn,
                ticket_id,
                user["id"],
                "delete_ticket",
                ticket["status"],
                ticket["status"],
            )
            write_audit(conn, user["id"], "delete_support_ticket", {"ticket_id": ticket_id})
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        self._send_json({"ok": True, "ticket_id": ticket_id})

    def handle_support_audit(self, query):
        admin = self._require_roles({"admin"})
        if not admin:
            return

        limit = query_limit(query, default=200)
        conn = get_connection()
        try:
            rows = conn.execute(
                """
                SELECT support_audit.*,
                       actor.username AS actor_username,
                       actor.role AS actor_role,
                       support_tickets.subject AS ticket_subject,
                       owner.username AS ticket_owner
                FROM support_audit
                LEFT JOIN users AS actor ON actor.id = support_audit.actor_user_id
                LEFT JOIN support_tickets ON support_tickets.id = support_audit.ticket_id
                LEFT JOIN users AS owner ON owner.id = support_tickets.user_id
                ORDER BY support_audit.created_at DESC, support_audit.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        finally:
            conn.close()

        self._send_json({"audit": [row_to_support_audit(row) for row in rows]})
