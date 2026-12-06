"""Private IPVerity service: per-device auth, support email and centralized FFraud.

Deploy separately from the desktop application. All credentials are environment secrets.
Use a persistent private volume for IPVERITY_DB_PATH and HTTPS at the hosting layer.
"""
from __future__ import annotations

import hashlib
from contextlib import contextmanager
import hmac
import ipaddress
import os
import secrets
import smtplib
import sqlite3
import time
from collections import defaultdict, deque
from email.message import EmailMessage
from pathlib import Path
from typing import Annotated

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from backend.news_service import get_news

APP_VERSION = "0.1.0"
DB_PATH = Path(os.getenv("IPVERITY_DB_PATH", "./data/ipverity-service.sqlite3"))
MAX_BODY_BYTES = 16_384
MAX_SUPPORT_CHARS = 8_000
RATE_WINDOW_SECONDS = 60
RATE_MAX_REQUESTS = 20
_rate_events: dict[str, deque[float]] = defaultdict(deque)

app = FastAPI(title="IPVerity Private Service", version=APP_VERSION, docs_url=None, redoc_url=None)


@contextmanager
def _db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    try:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS devices (
                token_hash TEXT PRIMARY KEY,
                device_label TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            )"""
        )
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _secret(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise HTTPException(status_code=503, detail=f"Service is not configured: {name}")
    return value


def _rate_limit(
    identity: str, maximum: int = RATE_MAX_REQUESTS,
    window_seconds: int = RATE_WINDOW_SECONDS,
) -> None:
    now = time.monotonic()
    events = _rate_events[identity]
    while events and now - events[0] > window_seconds:
        events.popleft()
    if len(events) >= maximum:
        raise HTTPException(status_code=429, detail="Rate limit reached; retry shortly.")
    events.append(now)


def _device(authorization: Annotated[str | None, Header()] = None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Device token required.")
    token = authorization[7:].strip()
    if len(token) < 40 or len(token) > 200:
        raise HTTPException(status_code=401, detail="Invalid device token.")
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _db() as connection:
        row = connection.execute(
            "SELECT device_label, revoked FROM devices WHERE token_hash=?", (digest,)
        ).fetchone()
    if not row or row[1]:
        raise HTTPException(status_code=401, detail="Device is not authorized.")
    _rate_limit(digest)
    return digest


class EnrollRequest(BaseModel):
    enrollment_code: str = Field(min_length=20, max_length=256)
    device_label: str = Field(default="IPVerity Desktop", min_length=1, max_length=80)


class SupportMessage(BaseModel):
    subject: str = Field(default="IPVerity Support Request", max_length=120)
    message: str = Field(min_length=1, max_length=MAX_SUPPORT_CHARS)
    consent_to_email: bool

    @field_validator("message")
    @classmethod
    def strip_message(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Message cannot be empty.")
        return value


class IPRequest(BaseModel):
    ip: str = Field(min_length=3, max_length=45)

    @field_validator("ip")
    @classmethod
    def validate_public_ip(cls, value: str) -> str:
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError("A valid IPv4 or IPv6 address is required.") from exc
        if not address.is_global:
            raise ValueError("Only globally routable public IPs are supported.")
        return str(address)


@app.middleware("http")
async def limit_request_size(request: Request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_BODY_BYTES:
                return await _too_large()
        except ValueError:
            return await _too_large()
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


async def _too_large():
    from starlette.responses import JSONResponse
    return JSONResponse(status_code=413, content={"detail": "Request is too large."})


@app.get("/health")
def health():
    return {"status": "ok", "service": "ipverity-private-service", "version": APP_VERSION}


@app.get("/v1/news")
def shared_news(device_hash: str = Depends(_device)):
    """Return centrally aggregated public headlines to enrolled desktop clients."""
    return get_news()


@app.post("/v1/devices/enroll")
def enroll(payload: EnrollRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    _rate_limit(f"enrollment:{client_ip}", maximum=5)
    expected = _secret("IPVERITY_ENROLLMENT_CODE")
    if not hmac.compare_digest(payload.enrollment_code, expected):
        raise HTTPException(status_code=403, detail="Enrollment code is invalid.")
    token = secrets.token_urlsafe(48)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _db() as connection:
        connection.execute(
            "INSERT INTO devices(token_hash, device_label, created_at) VALUES (?, ?, ?)",
            (digest, payload.device_label.strip(), int(time.time())),
        )
    return {"device_token": token, "message": "Save this token securely; it will not be shown again."}


@app.post("/v1/support/messages")
def send_support_message(payload: SupportMessage, request: Request, device_hash: str = Depends(_device)):
    if not payload.consent_to_email:
        raise HTTPException(status_code=400, detail="Email sharing consent is required.")
    # Prevent support-email abuse while allowing normal back-and-forth support.
    _rate_limit(f"support-device:{device_hash}", maximum=10, window_seconds=3600)
    source_ip = request.client.host if request.client else "unknown"
    _rate_limit(f"support-ip:{source_ip}", maximum=30, window_seconds=3600)
    sender = _secret("IPVERITY_SMTP_USERNAME")
    app_password = _secret("IPVERITY_SMTP_APP_PASSWORD").replace(" ", "")
    recipient = _secret("IPVERITY_SUPPORT_RECIPIENT")
    message = EmailMessage()
    message["Subject"] = f"[IPVerity] {payload.subject.strip() or 'Support request'}"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        "A user submitted an IPVerity support message and consented to email delivery.\n\n"
        + payload.message.strip()
    )
    try:
        with smtplib.SMTP(os.getenv("IPVERITY_SMTP_HOST", "smtp.gmail.com"), 587, timeout=15) as smtp:
            smtp.ehlo()
            smtp.starttls()
            smtp.ehlo()
            smtp.login(sender, app_password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException):
        # Do not log credentials, message body, or SMTP server response details.
        raise HTTPException(status_code=502, detail="Support delivery failed. Please retry later.")
    return {"status": "sent", "message": "Your support message was delivered."}


class IPBatchRequest(BaseModel):
    ips: list[str] = Field(min_length=1, max_length=100)

    @field_validator("ips")
    @classmethod
    def validate_public_ips(cls, values: list[str]) -> list[str]:
        normalized = []
        for value in values:
            try:
                address = ipaddress.ip_address(value.strip())
            except (ValueError, AttributeError) as exc:
                raise ValueError("Every batch item must be a valid IP address.") from exc
            if not address.is_global:
                raise ValueError("Only globally routable public IPs are supported.")
            normalized.append(str(address))
        return normalized


@app.post("/v1/ffraud/batch")
def centralized_ffraud_batch(payload: IPBatchRequest, device_hash: str = Depends(_device)):
    api_key = _secret("IPVERITY_FFRAUD_API_KEY")
    try:
        response = httpx.post(
            "https://api.ffraud.com/v1/ip/batch",
            headers={"Accept": "application/json", "X-API-Key": api_key, "User-Agent": "IPVerity/0.2.0"},
            json={"ips": payload.ips}, timeout=20, follow_redirects=False,
        )
        response.raise_for_status()
        data = response.json()
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="FFraud batch request timed out.") from exc
    except httpx.HTTPStatusError as exc:
        status = 429 if exc.response.status_code == 429 else 502
        raise HTTPException(status_code=status, detail="FFraud batch provider request failed.") from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="FFraud batch returned invalid data.") from exc
    rows = data.get("results") if isinstance(data, dict) else None
    if not isinstance(rows, list) or len(rows) != len(payload.ips):
        raise HTTPException(status_code=502, detail="FFraud batch response did not match the submitted IP count.")
    normalized = []
    for requested_ip, row in zip(payload.ips, rows):
        if not isinstance(row, dict):
            raise HTTPException(status_code=502, detail="FFraud returned a malformed batch item.")
        returned_ip = row.get("ip") or row.get("IP")
        if returned_ip:
            try:
                if ipaddress.ip_address(str(returned_ip)) != ipaddress.ip_address(requested_ip):
                    raise HTTPException(status_code=502, detail="FFraud batch response IP mismatch.")
            except ValueError as exc:
                raise HTTPException(status_code=502, detail="FFraud returned an invalid batch IP.") from exc
        score = row.get("fraud_score")
        if score is not None and (isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 100):
            raise HTTPException(status_code=502, detail="FFraud returned an invalid batch fraud score.")
        item = dict(row)
        item.update({"ip": requested_ip, "provider": "FFraud", "status": "available"})
        item.pop("api_key", None)
        normalized.append(item)
    return {"results": normalized}


@app.post("/v1/ffraud/ip")
def centralized_ffraud_lookup(payload: IPRequest, device_hash: str = Depends(_device)):
    api_key = _secret("IPVERITY_FFRAUD_API_KEY")
    try:
        response = httpx.post(
            "https://api.ffraud.com/v1/ip/check",
            headers={"Accept": "application/json", "X-API-Key": api_key, "User-Agent": "IPVerity/0.2.0"},
            json={"ip": payload.ip},
            timeout=10,
            follow_redirects=False,
        )
        response.raise_for_status()
        data = response.json()
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="FFraud request timed out.") from exc
    except httpx.HTTPStatusError as exc:
        status = 429 if exc.response.status_code == 429 else 502
        raise HTTPException(status_code=status, detail="FFraud provider request failed.") from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="FFraud provider returned an invalid response.") from exc
    if not isinstance(data, dict) or data.get("success") is False:
        raise HTTPException(status_code=502, detail="FFraud returned an unusable response.")
    returned_ip = data.get("ip") or data.get("IP")
    if returned_ip:
        try:
            if ipaddress.ip_address(str(returned_ip)) != ipaddress.ip_address(payload.ip):
                raise HTTPException(status_code=502, detail="FFraud response IP mismatch.")
        except ValueError as exc:
            raise HTTPException(status_code=502, detail="FFraud returned an invalid IP.") from exc
    score = data.get("fraud_score")
    if score is not None and (
        isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 100
    ):
        raise HTTPException(status_code=502, detail="FFraud returned an invalid fraud score.")
    data["ip"] = payload.ip
    data["provider"] = "FFraud"
    data["status"] = "available"
    data.pop("api_key", None)
    return data
