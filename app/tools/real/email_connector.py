"""Real IMAP/SMTP email connector (vault credentials, read-only fetch, draft, HITL send)."""
import email
from email.message import EmailMessage
from email.header import decode_header
import imaplib
import os
import re
import smtplib
import ssl
import uuid
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.config import load_settings
from app.security.vault import get_secret

_EMAIL_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")
_DRAFTS: Dict[str, Dict[str, Any]] = {}


class EmailListArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    folder: str = Field(default="INBOX", max_length=64)
    limit: int = Field(default=10, ge=1, le=25)


class EmailReadArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message_id: str = Field(..., min_length=1, max_length=40)
    folder: str = Field(default="INBOX", max_length=64)

    @field_validator("message_id")
    @classmethod
    def numeric_uid(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned.isdigit():
            raise ValueError("message_id must be a numeric IMAP message ID")
        return cleaned


class EmailDraftArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    to: str = Field(..., min_length=3, max_length=120)
    subject: str = Field(default="Message", min_length=1, max_length=200)
    body: str = Field(..., min_length=1, max_length=10000)

    @field_validator("to")
    @classmethod
    def check_email(cls, v: str) -> str:
        cleaned = v.strip()
        if not _EMAIL_RE.match(cleaned):
            raise ValueError("Invalid recipient email address")
        return cleaned


class EmailSendArgs(EmailDraftArgs):
    pass


def _decode_mime_header(value: Optional[str]) -> str:
    if not value:
        return ""
    parts = decode_header(value)
    decoded = []
    for chunk, charset in parts:
        if isinstance(chunk, bytes):
            decoded.append(chunk.decode(charset or "utf-8", errors="replace"))
        else:
            decoded.append(str(chunk))
    return "".join(decoded)


def _extract_body_text(msg: email.message.Message) -> str:
    if msg.is_multipart():
        plain_parts: List[str] = []
        html_parts: List[str] = []
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition") or "")
            if "attachment" in disp.lower():
                continue
            payload = part.get_payload(decode=True)
            if not payload:
                continue
            charset = part.get_content_charset() or "utf-8"
            text = payload.decode(charset, errors="replace")
            if ctype == "text/plain":
                plain_parts.append(text)
            elif ctype == "text/html":
                html_parts.append(text)
        return "\n".join(plain_parts) if plain_parts else "\n".join(html_parts)
    payload = msg.get_payload(decode=True)
    if not payload:
        return str(msg.get_payload() or "")
    return payload.decode(msg.get_content_charset() or "utf-8", errors="replace")


def _get_imap_config() -> tuple[str, int, str, str]:
    host = os.getenv("EMAIL_IMAP_HOST", "").strip()
    port = int(os.getenv("EMAIL_IMAP_PORT", "993"))
    user = os.getenv("EMAIL_USERNAME", "").strip()
    password = get_secret("EMAIL_IMAP_PASSWORD") or get_secret("EMAIL_SMTP_PASSWORD") or ""
    if not host or not user or not password:
        raise RuntimeError("Email IMAP is not configured. Set EMAIL_IMAP_HOST, EMAIL_USERNAME, and store EMAIL_IMAP_PASSWORD in the vault.")
    return host, port, user, password


def _get_smtp_config() -> tuple[str, int, str, str]:
    host = os.getenv("EMAIL_SMTP_HOST", "").strip()
    port = int(os.getenv("EMAIL_SMTP_PORT", "587"))
    user = os.getenv("EMAIL_USERNAME", "").strip()
    password = get_secret("EMAIL_SMTP_PASSWORD") or get_secret("EMAIL_IMAP_PASSWORD") or ""
    if not host or not user or not password:
        raise RuntimeError("Email SMTP is not configured. Set EMAIL_SMTP_HOST, EMAIL_USERNAME, and store EMAIL_SMTP_PASSWORD in the vault.")
    return host, port, user, password


def _is_recipient_allowed(recipient: str) -> bool:
    allowlist = load_settings().email_allowed_recipients
    if not allowlist:
        return True
    rec_l = recipient.lower().strip()
    domain = rec_l.split("@", 1)[-1]
    for entry in allowlist:
        e = entry.lower().strip()
        if e == rec_l or (e.startswith("@") and e[1:] == domain) or e == domain:
            return True
    return False


def email_list(folder: str = "INBOX", limit: int = 10) -> Dict[str, Any]:
    host, port, user, password = _get_imap_config()
    messages: List[Dict[str, Any]] = []
    with imaplib.IMAP4_SSL(host, port) as client:
        client.login(user, password)
        status_code, _ = client.select(folder, readonly=True)
        if status_code != "OK":
            return {"status": "error", "message": f"Unable to open folder '{folder}'."}
        _, data = client.search(None, "ALL")
        ids = (data[0] or b"").split()
        for uid in reversed(ids[-limit:]):
            _, msg_data = client.fetch(uid, "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
            if not msg_data or not isinstance(msg_data[0], tuple):
                continue
            hdr = email.message_from_bytes(msg_data[0][1])
            messages.append({
                "message_id": uid.decode("ascii", errors="ignore"),
                "from": _decode_mime_header(hdr.get("From")),
                "subject": _decode_mime_header(hdr.get("Subject")),
                "date": hdr.get("Date", ""),
            })
    return {"status": "success", "folder": folder, "count": len(messages), "messages": messages}


def email_read(message_id: str, folder: str = "INBOX") -> Dict[str, Any]:
    host, port, user, password = _get_imap_config()
    with imaplib.IMAP4_SSL(host, port) as client:
        client.login(user, password)
        client.select(folder, readonly=True)
        _, msg_data = client.fetch(message_id, "(RFC822)")
        if not msg_data or not isinstance(msg_data[0], tuple):
            return {"status": "error", "message": "Email message not found."}
        msg = email.message_from_bytes(msg_data[0][1])
    body = _extract_body_text(msg)
    return {
        "status": "success",
        "message_id": message_id,
        "from": _decode_mime_header(msg.get("From")),
        "to": _decode_mime_header(msg.get("To")),
        "subject": _decode_mime_header(msg.get("Subject")),
        "date": msg.get("Date", ""),
        "body": body[:12000],
    }


def email_draft(to: str, subject: str, body: str) -> Dict[str, Any]:
    draft_id = f"draft_{uuid.uuid4().hex[:10]}"
    draft = {"draft_id": draft_id, "to": to, "subject": subject, "body": body}
    _DRAFTS[draft_id] = draft
    return {"status": "success", "draft": draft, "note": "Draft saved locally. Use email_send (requires approval) to dispatch."}


def test_imap_connection() -> Dict[str, Any]:
    """Verify IMAP SSL login and inbox count without reading message bodies or leaking credentials."""
    host, port, user, password = _get_imap_config()
    try:
        with imaplib.IMAP4_SSL(host, port) as client:
            client.login(user, password)
            status_code, count_data = client.select("INBOX", readonly=True)
            if status_code != "OK":
                return {"ok": False, "host": host, "port": port, "error": "Unable to open INBOX."}
            msg_count = int((count_data[0] or b"0").decode("ascii", errors="ignore") or 0)
        return {"ok": True, "host": host, "port": port, "username": user, "message_count": msg_count}
    except imaplib.IMAP4.error:
        return {
            "ok": False,
            "host": host,
            "port": port,
            "error": "IMAP authentication failed. For Gmail/Outlook, ensure IMAP is enabled and use a 16-character App Password.",
        }
    except Exception as exc:
        return {"ok": False, "host": host, "port": port, "error": str(exc)[:200]}


def test_smtp_connection() -> Dict[str, Any]:
    """Verify SMTP TLS login without sending any email or returning credentials."""
    host, port, user, password = _get_smtp_config()
    context = ssl.create_default_context()
    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, context=context, timeout=15) as server:
                server.login(user, password)
        else:
            with smtplib.SMTP(host, port, timeout=15) as server:
                server.starttls(context=context)
                server.login(user, password)
        return {"ok": True, "host": host, "port": port, "username": user}
    except smtplib.SMTPAuthenticationError:
        return {
            "ok": False,
            "host": host,
            "port": port,
            "error": "SMTP authentication failed. For Gmail/Outlook, use a 16-character App Password (not your regular account password).",
        }
    except Exception as exc:
        return {"ok": False, "host": host, "port": port, "error": str(exc)[:200]}


def email_send(to: str, subject: str, body: str) -> Dict[str, Any]:
    if not _is_recipient_allowed(to):
        return {"status": "error", "message": f"Recipient '{to}' is not permitted by RAPHAEL_EMAIL_ALLOWED_RECIPIENTS."}
    host, port, user, password = _get_smtp_config()
    msg = EmailMessage()
    msg["From"] = os.getenv("EMAIL_FROM", user)
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)

    context = ssl.create_default_context()
    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, context=context, timeout=20) as server:
                server.login(user, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=20) as server:
                server.starttls(context=context)
                server.login(user, password)
                server.send_message(msg)
    except smtplib.SMTPAuthenticationError as exc:
        raise RuntimeError(
            "SMTP authentication failed. For Gmail/Outlook, use a 16-character App Password (not your regular account password)."
        ) from exc

    return {"status": "success", "action": "email_sent", "simulated": False, "to": to, "subject": subject}
