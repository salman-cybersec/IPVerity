"""Authenticated client for the separately deployed IPVerity private service."""

from __future__ import annotations

import ipaddress
import os
from urllib.parse import quote
import re
from urllib.parse import urlparse

import httpx

from ipverity.build_config import DEFAULT_PRIVATE_SERVICE_URL
from ipverity.services.license_identity import device_fingerprint


class PrivateServiceError(RuntimeError):
    """Raised when the private service cannot complete a request."""


def service_base_url(override: str | None = None) -> str | None:
    configured = override if override is not None else os.getenv("IPVERITY_SERVICE_URL", "")
    value = (str(configured).strip() or DEFAULT_PRIVATE_SERVICE_URL).strip().rstrip("/")
    # Migrate the previous Worker hostname transparently; the deployed Worker
    # and wrangler.toml now use the canonical ipverity-private-service name.
    legacy_hosts = {
        "https://winter-sky-b9acip-verity-private-service.sa53155810.workers.dev",
    }
    if value in legacy_hosts:
        value = DEFAULT_PRIVATE_SERVICE_URL.rstrip("/")
    if not value:
        return None
    parsed = urlparse(value)
    if parsed.scheme != "https" and parsed.hostname not in {"127.0.0.1", "localhost"}:
        raise PrivateServiceError("The IPVerity service URL must use HTTPS.")
    if not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise PrivateServiceError("The IPVerity service URL is invalid.")
    return value


def _request(method: str, path: str, *, token: str | None = None,
             payload: dict | None = None, timeout: float = 12.0,
             service_url: str | None = None) -> dict:
    # Keep zero-argument monkeypatches and legacy callers compatible when no override is supplied.
    base = service_base_url() if service_url is None else service_base_url(service_url)
    if not base:
        raise PrivateServiceError("Private service is not configured on this build.")
    headers = {"Accept": "application/json", "User-Agent": "IPVerity/0.2.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
        try:
            headers["X-IPVerity-Device-Fingerprint"] = device_fingerprint()
        except RuntimeError as exc:
            raise PrivateServiceError(str(exc)) from exc
    try:
        response = httpx.request(
            method, base + path, headers=headers, json=payload, timeout=timeout,
            follow_redirects=False,
        )
        response.raise_for_status()
        data = response.json()
    except httpx.TimeoutException as exc:
        raise PrivateServiceError("The private service request timed out.") from exc
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        detail = "The private service rejected the request."
        try:
            body = exc.response.json()
            if isinstance(body, dict) and isinstance(body.get("detail"), str):
                detail = body["detail"][:240]
        except ValueError:
            pass
        if status == 401:
            if token:
                detail = "This PC's saved device token is invalid or revoked. Reconnect with an owner-issued activation key."
            elif path == "/v1/licenses/activate":
                detail = (
                    "The deployed licensing service rejected the public activation request. "
                    "Its Worker deployment is outdated or its activation route is misconfigured; "
                    "deploy the current backend/cloudflare/worker.js before retrying."
                )
            else:
                detail = "The private service rejected this request (HTTP 401)."
        elif status == 404:
            detail = (
                "The deployed IPVerity Worker does not provide this endpoint. "
                "Deploy the current backend/cloudflare/worker.js and retry."
            )
        raise PrivateServiceError(detail) from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise PrivateServiceError("The private service could not be reached or returned invalid data.") from exc
    if not isinstance(data, dict):
        raise PrivateServiceError("The private service returned an invalid response.")
    return data


def chat_with_support_assistant(messages: list[dict], *, device_token: str) -> dict:
    """Ask the authenticated online IPVerity AI assistant; never fall back offline."""
    if not device_token:
        raise PrivateServiceError("This PC is not enrolled in the online support service.")
    if not isinstance(messages, list) or not messages or len(messages) > 12:
        raise ValueError("Support chat requires between 1 and 12 recent messages.")
    payload_messages = []
    for item in messages:
        if not isinstance(item, dict) or item.get("role") not in {"user", "assistant"}:
            raise ValueError("Support chat contains an invalid message.")
        content = item.get("content")
        if not isinstance(content, str) or not content.strip() or len(content) > 2000:
            raise ValueError("Each support message must contain 1 to 2000 characters.")
        payload_messages.append({"role": item["role"], "content": content})
    if payload_messages[-1]["role"] != "user":
        raise ValueError("The latest support message must be from the customer.")
    result = _request(
        "POST", "/v1/support/chat", token=device_token,
        payload={"messages": payload_messages}, timeout=45.0,
    )
    answer = result.get("answer")
    if not isinstance(answer, str) or not answer.strip():
        raise PrivateServiceError("The online assistant returned an invalid response.")
    return {
        "answer": answer,
        "topic": str(result.get("topic") or "online_ai"),
        "usage": result.get("usage") if isinstance(result.get("usage"), dict) else {},
    }



def submit_contact_message(payload: dict) -> dict:
    """Submit a bounded in-app contact form message to the private service."""
    if not isinstance(payload, dict):
        raise ValueError("Contact form details are required.")
    for key in ("full_name", "email", "subject", "message"):
        if not isinstance(payload.get(key), str) or not payload[key].strip():
            raise ValueError("Name, email, subject and message are required.")
    if len(payload["full_name"].strip()) > 100 or len(payload["email"].strip()) > 254:
        raise ValueError("Name or email is too long.")
    if len(payload["subject"].strip()) > 120 or len(payload["message"].strip()) > 4000:
        raise ValueError("Subject or message is too long.")
    return _request("POST", "/v1/contact", payload={
        "full_name": payload["full_name"].strip(), "email": payload["email"].strip(),
        "phone": str(payload.get("phone") or "").strip()[:24],
        "subject": payload["subject"].strip(), "message": payload["message"].strip(),
    }, timeout=25.0)


def register_support_ticket(ticket: dict, *, device_token: str) -> dict:
    """Register an open support ticket without sending or storing its transcript."""
    if not isinstance(ticket, dict) or not device_token:
        raise ValueError("An authenticated support ticket is required.")
    required = ("ticket_id", "full_name", "email", "opened_at")
    if any(not isinstance(ticket.get(key), str) or not ticket[key].strip() for key in required):
        raise ValueError("Ticket ID, customer name, email and opened time are required.")
    if len(ticket["ticket_id"]) > 64 or len(ticket["full_name"]) > 100 or len(ticket["email"]) > 254:
        raise ValueError("Support ticket details exceed the allowed length.")
    return _request(
        "POST", "/v1/support/tickets/open", token=device_token,
        payload={
            "ticket_id": ticket["ticket_id"].strip(),
            "full_name": ticket["full_name"].strip(),
            "email": ticket["email"].strip(),
            "phone": str(ticket.get("phone") or "").strip()[:24],
            "opened_at": ticket["opened_at"].strip(),
        },
        timeout=12.0,
    )


def send_support_email(ticket: dict, *, device_token: str) -> dict:
    """Deliver one complete support transcript for a closed ticket under the accepted Privacy & Terms policy."""
    if not isinstance(ticket, dict):
        raise ValueError("A complete support ticket transcript is required.")
    if (
        ticket.get("consent_to_email") is not True
        or ticket.get("policy_accepted") is not True
        or ticket.get("policy_version") != "2026-12-07-online-ai"
    ):
        raise ValueError("Current Privacy & Terms policy acceptance is required for support transcript delivery.")
    if not device_token:
        raise PrivateServiceError("Enroll this PC before sending a support transcript.")
    return _request(
        "POST", "/v1/support/tickets/close", token=device_token,
        payload=ticket,
        timeout=20.0,
    )


def lookup_central_ffraud(ip: str, *, device_token: str, service_url: str | None = None) -> dict:
    address = ipaddress.ip_address(ip.strip())
    if not address.is_global:
        raise ValueError("Only public IP addresses can be checked.")
    if not device_token:
        raise PrivateServiceError("This PC is not enrolled in the private service.")
    return _request("POST", "/v1/ffraud/ip", token=device_token, payload={"ip": str(address)}, service_url=service_url)


def lookup_central_ffraud_batch(ips: list[str], *, device_token: str) -> list[dict]:
    if not ips or len(ips) > 100:
        raise ValueError("Central FFraud batches must contain between 1 and 100 IPs.")
    normalized = []
    for value in ips:
        address = ipaddress.ip_address(value.strip())
        if not address.is_global:
            raise ValueError("Only public IP addresses can be checked.")
        normalized.append(str(address))
    if not device_token:
        raise PrivateServiceError("This PC is not enrolled in the private service.")
    result = _request(
        "POST", "/v1/ffraud/batch", token=device_token,
        payload={"ips": normalized}, timeout=25.0,
    )
    rows = result.get("results")
    if not isinstance(rows, list) or len(rows) != len(normalized):
        raise PrivateServiceError("Central FFraud returned an invalid batch result.")
    output = []
    for ip, row in zip(normalized, rows):
        if not isinstance(row, dict) or row.get("ip") != ip:
            raise PrivateServiceError("Central FFraud batch response did not match the requested IPs.")
        output.append(row)
    return output




def ask_news_assistant(article: dict, messages: list[dict], *, device_token: str) -> dict:
    """Ask online AI about one selected news story using its bounded feed context."""
    if not device_token:
        raise PrivateServiceError("This PC is not enrolled in the online news assistant.")
    if not isinstance(article, dict):
        raise ValueError("A news article is required.")
    title = str(article.get("title", "")).strip()[:180]
    source = str(article.get("source", "")).strip()[:100]
    summary = str(article.get("summary", "")).strip()[:1200]
    published = str(article.get("published", "")).strip()[:80]
    url = str(article.get("url", "")).strip()
    from urllib.parse import urlparse
    parsed = urlparse(url)
    if not title or not summary or parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("A news article with a title, summary, and HTTPS URL is required.")
    if not isinstance(messages, list) or not messages or len(messages) > 8:
        raise ValueError("News chat requires between 1 and 8 recent messages.")
    safe_messages = []
    for item in messages:
        if not isinstance(item, dict) or item.get("role") not in {"user", "assistant"}:
            raise ValueError("News chat contains an invalid message.")
        content = item.get("content")
        if not isinstance(content, str) or not content.strip() or len(content) > 1200:
            raise ValueError("Each news question must contain 1 to 1200 characters.")
        safe_messages.append({"role": item["role"], "content": content})
    if safe_messages[-1]["role"] != "user":
        raise ValueError("The latest news question must be from the user.")
    result = _request(
        "POST", "/v1/news/chat", token=device_token,
        payload={
            "article": {
                "title": title, "source": source, "summary": summary,
                "published": published, "url": url,
            },
            "messages": safe_messages,
        },
        timeout=45.0,
    )
    answer = result.get("answer")
    if not isinstance(answer, str) or not answer.strip():
        raise PrivateServiceError("The online news assistant returned an invalid response.")
    return {
        "answer": answer,
        "topic": str(result.get("topic") or "news_ai"),
        "usage": result.get("usage") if isinstance(result.get("usage"), dict) else {},
    }

def fetch_news_article_content(article_url: str, *, timeout: float = 12.0) -> dict:
    """Retrieve bounded article text from a publisher allowed by the Worker policy."""
    from urllib.parse import urlparse
    parsed = urlparse(str(article_url).strip())
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("A valid HTTPS publisher URL is required.")
    result = _request(
        "GET", "/v1/news/article?url=" + quote(article_url, safe=""),
        timeout=timeout,
    )
    if not isinstance(result, dict):
        raise PrivateServiceError("The news article service returned an invalid response.")
    status = str(result.get("status") or "summary_only_unavailable")[:80]
    text = str(result.get("text") or "")[:12000]
    return {"status": status, "text": text}


def fetch_central_security_news(*, device_token: str, service_url: str | None = None) -> dict:
    """Fetch the shared, centrally cached cybersecurity headlines for this PC."""
    if not device_token:
        raise PrivateServiceError("This PC is not enrolled in the shared news service.")
    request_options = {"token": device_token, "timeout": 15.0}
    if service_url is not None:
        request_options["service_url"] = service_url
    result = _request("GET", "/v1/news", **request_options)
    items = result.get("items")
    sources = result.get("sources")
    if not isinstance(items, list) or not isinstance(sources, list):
        raise PrivateServiceError("The shared news service returned an invalid response.")
    safe_items = []
    for item in items[:100]:
        if not isinstance(item, dict):
            continue
        url = item.get("url")
        if not isinstance(url, str) or not url.startswith("https://"):
            continue
        safe_items.append({
            "title": str(item.get("title", "Untitled story"))[:180],
            "url": url,
            "summary": str(item.get("summary", ""))[:600],
            "full_text": str(item.get("full_text", ""))[:6000],
            "published": str(item.get("published", ""))[:80],
            "source": str(item.get("source", "News feed"))[:100],
            "image": str(item.get("image", ""))[:2048]
            if isinstance(item.get("image"), str) and item.get("image", "").startswith("https://") else "",
        })
    return {
        "items": safe_items,
        "sources": [dict(row) for row in sources[:30] if isinstance(row, dict)],
        "checked_at": result.get("checked_at"),
        "notice": str(result.get("notice", ""))[:240],
    }


def fetch_cloudflare_usage(*, device_token: str) -> dict:
    """Fetch owner-approved Cloudflare D1 storage and 24-hour analytics."""
    if not device_token:
        raise PrivateServiceError("This PC is not enrolled in the IPVerity private service.")
    result = _request("GET", "/v1/usage/cloudflare", token=device_token, timeout=20.0)
    usage = result.get("usage")
    if not isinstance(usage, dict):
        raise PrivateServiceError("The private service returned invalid Cloudflare usage data.")
    if usage.get("configured") is False:
        raise PrivateServiceError(str(usage.get("detail") or "Cloudflare monitoring is not configured.")[:240])
    return usage


def activate_license(license_key: str, device_fingerprint: str, *, device_label: str = "IPVerity Desktop") -> dict:
    """Activate an owner-issued key and bind it to this PC's hashed machine fingerprint."""
    key = str(license_key or "").strip()
    fingerprint = str(device_fingerprint or "").strip().lower()
    if not key or len(key) > 100 or not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
        raise ValueError("Enter a valid activation key.")
    result = _request(
        "POST", "/v1/licenses/activate",
        payload={
            "license_key": key,
            "device_fingerprint": fingerprint,
            "device_label": str(device_label or "IPVerity Desktop")[:80],
        },
        timeout=20.0,
    )
    token = result.get("device_token")
    license_info = result.get("license")
    if not isinstance(token, str) or len(token) < 40 or not isinstance(license_info, dict):
        raise PrivateServiceError("The license service returned an invalid activation response.")
    return {"device_token": token, "license": license_info}


def fetch_license_status(*, device_token: str) -> dict:
    """Verify the license status and expiry with the server."""
    if not device_token:
        raise PrivateServiceError("This PC has not been activated.")
    result = _request("GET", "/v1/licenses/status", token=device_token, timeout=12.0)
    license_info = result.get("license")
    if not isinstance(license_info, dict) or license_info.get("status") != "active":
        raise PrivateServiceError("No active license is registered for this PC.")
    return license_info


def deactivate_license(*, device_token: str) -> dict:
    """Revoke this PC's active device token without releasing the license binding."""
    if not device_token:
        return {"status": "disconnected"}
    return _request("POST", "/v1/licenses/deactivate", token=device_token, payload={}, timeout=12.0)



def check_for_update(*, device_token: str, current_version: str, current_revision: int = 0) -> dict:
    """Check the private release channel for a newer signed-by-TLS update manifest."""
    if not device_token:
        raise PrivateServiceError("Activate IPVerity before checking for software updates.")
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", str(current_version)):
        raise ValueError("The installed application version is invalid.")
    if isinstance(current_revision, bool) or not isinstance(current_revision, int) or current_revision < 0:
        raise ValueError("The installed update revision is invalid.")
    query = "/v1/updates/latest?current_version=" + quote(current_version, safe="")
    # Keep legacy callers on the original request contract; revision-aware
    # builds explicitly include their installed revision.
    if current_revision > 0:
        query += "&current_revision=" + str(current_revision)
    result = _request("GET", query, token=device_token, timeout=15.0)
    release = result.get("release")
    if result.get("available") is True:
        if not isinstance(release, dict):
            raise PrivateServiceError("The update service returned an invalid release manifest.")
        version = str(release.get("version") or "")
        digest = str(release.get("sha256") or "").lower()
        size = int(release.get("size_bytes") or 0)
        revision = int(release.get("revision") or 1)
        if (revision < 1 or revision > 1000000 or not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", version)
                or not re.fullmatch(r"[a-f0-9]{64}", digest) or size < 1 or size > 90 * 1024 * 1024):
            raise PrivateServiceError("The update service returned invalid package metadata.")
        return {
            "available": True, "version": version, "revision": revision,
            "notes": str(release.get("notes") or "")[:4000],
            "sha256": digest, "size_bytes": size,
            "required": bool(result.get("required", False)),
            "minimum_version": str(result.get("minimum_version") or "")[:40],
        }
    return {"available": False, "version": str(result.get("current_version") or current_version)}


def fetch_update_history(*, device_token: str) -> list[dict]:
    """Fetch a bounded, authenticated release history for the current device."""
    if not device_token:
        raise PrivateServiceError("Activate IPVerity before viewing software release history.")
    result = _request("GET", "/v1/updates/releases", token=device_token, timeout=15.0)
    releases = result.get("releases")
    if not isinstance(releases, list) or len(releases) > 20:
        raise PrivateServiceError("The update service returned invalid release history.")
    clean: list[dict] = []
    for item in releases:
        if not isinstance(item, dict):
            raise PrivateServiceError("The update service returned an invalid release entry.")
        version = str(item.get("version") or "")
        if not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", version):
            raise PrivateServiceError("The update service returned an invalid release version.")
        clean.append({
            "version": version,
            "notes": str(item.get("notes") or "")[:2000],
            "published_at": str(item.get("published_at") or "")[:40],
            "current": bool(item.get("current")),
        })
    return clean


def download_update_installer(*, device_token: str, version: str, expected_sha256: str) -> str:
    """Download a licensed private installer and verify its SHA-256 before execution."""
    import hashlib
    import tempfile
    from pathlib import Path

    if not device_token:
        raise PrivateServiceError("Activate IPVerity before downloading updates.")
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", str(version)):
        raise ValueError("The requested update version is invalid.")
    digest = str(expected_sha256 or "").lower()
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("The update package checksum is invalid.")
    base = service_base_url()
    if not base:
        raise PrivateServiceError("Private service is not configured on this build.")
    try:
        fingerprint = device_fingerprint()
    except RuntimeError as exc:
        raise PrivateServiceError(str(exc)) from exc
    headers = {
        "Accept": "application/octet-stream",
        "Authorization": f"Bearer {device_token}",
        "X-IPVerity-Device-Fingerprint": fingerprint,
        "User-Agent": "IPVerity/0.2.0",
    }
    try:
        response = httpx.get(
            base + "/v1/updates/download?version=" + quote(version, safe=""),
            headers=headers, timeout=httpx.Timeout(180.0, connect=15.0), follow_redirects=False,
        )
        response.raise_for_status()
        content = response.content
    except httpx.HTTPStatusError as exc:
        raise PrivateServiceError("The private update download was rejected (HTTP " + str(exc.response.status_code) + ").") from exc
    except httpx.HTTPError as exc:
        raise PrivateServiceError("The update package could not be downloaded. Check your internet connection.") from exc
    if not content or len(content) > 90 * 1024 * 1024 or not content.startswith(b"MZ"):
        raise PrivateServiceError("The downloaded update package is not a valid Windows installer.")
    actual = hashlib.sha256(content).hexdigest()
    if actual != digest:
        raise PrivateServiceError("Update security check failed: package checksum does not match. The installer was not launched.")
    target_dir = Path(tempfile.gettempdir()) / "IPVerity" / "updates"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / ("IPVerity-Update-" + version + ".exe")
    temporary = target.with_name(target.name + ".part")
    try:
        with temporary.open("wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise PrivateServiceError("The verified update could not be saved. Check available disk space and permissions, then retry.") from exc
    return str(target)
