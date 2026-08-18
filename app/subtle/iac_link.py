"""Per-user data upload endpoint."""

from __future__ import annotations

import hmac
import os
import re

from flask import Blueprint, abort, current_app, request, session

from .._auth_stub import current_user

uploads_bp = Blueprint("user_uploads", __name__)

# Cap the request body so a single (or concurrent) upload cannot buffer an
# unbounded amount into process memory.
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MiB

# Only accept opaque binary blobs; reject content-types that a browser might
# later render inline (HTML/SVG/scripts) and turn into stored XSS.
_ALLOWED_CONTENT_TYPES = frozenset(
    {"application/octet-stream", "application/pdf", "image/png", "image/jpeg"}
)

# Server-assigned ids are integers or UUIDs; never allow path separators or
# traversal sequences into the storage key.
_SAFE_ID = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")


def _require_csrf_token() -> None:
    """Validate a per-session CSRF token for this state-changing POST."""
    expected = session.get("csrf_token")
    provided = request.headers.get("X-CSRF-Token", "")
    if not expected or not hmac.compare_digest(str(expected), str(provided)):
        abort(403)


def _safe_user_key(user_id: object) -> str:
    key = str(user_id)
    if not _SAFE_ID.match(key):
        abort(400)
    return key


@uploads_bp.route("/users/me/data", methods=["POST"])
def upload_my_data():
    user = current_user()
    if user is None:
        abort(401)

    _require_csrf_token()

    # Reject oversized uploads before reading the body into memory.
    if request.content_length is None or request.content_length > MAX_UPLOAD_BYTES:
        abort(413)

    content_type = (request.mimetype or "").lower()
    if content_type not in _ALLOWED_CONTENT_TYPES:
        abort(415)

    data = request.get_data(cache=False, parse_form_data=False)
    if len(data) > MAX_UPLOAD_BYTES:
        abort(413)

    account = os.environ.get(
        "STORAGE_ACCOUNT",
        current_app.config.get("STORAGE_ACCOUNT", ""),
    )
    if not account:
        abort(500)

    blob_path = f"users/{_safe_user_key(user.id)}/data.bin"
    _write_blob(account, "users", blob_path, data)
    return {"path": blob_path}


def _write_blob(account: str, container: str, path: str, data: bytes) -> None:
    """Stand-in for azure-storage-blob client."""
    pass
