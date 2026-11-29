"""Minimal CSRF protection for HTML form posts.

A random token is kept in the signed session cookie and must be echoed back
in a hidden ``csrf_token`` form field on every state-changing request.
"""
import hmac
import secrets

from flask import abort, current_app, request, session

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def get_csrf_token():
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _check_csrf():
    if not current_app.config["CSRF_ENABLED"] or request.method in SAFE_METHODS:
        return
    sent = request.form.get("csrf_token", "")
    expected = session.get("_csrf_token")
    if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
        abort(400, description="Missing or invalid CSRF token. Reload the page and try again.")


def init_app(app):
    app.before_request(_check_csrf)
    app.jinja_env.globals["csrf_token"] = get_csrf_token
