import ssl
import hmac
import secrets

from datetime import timedelta
from flask import (
    Flask, session, request, abort,
    redirect, url_for, render_template
)

from auth import auth, current_user, require_role
from crypto_utils import read_key
from loan_routes import loans

app = Flask(__name__)

app.config.update(
    SECRET_KEY=read_key("session"),
    SESSION_COOKIE_NAME="securevault_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_REFRESH_EACH_REQUEST=False,
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=20),
    MAX_CONTENT_LENGTH=16384
)

app.register_blueprint(auth)
app.register_blueprint(loans)

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]

@app.context_processor
def inject_csrf():
    return {"csrf_token": csrf_token}

@app.before_request
def protect_csrf():
    if request.method == "POST":
        expected = session.get("_csrf", "")
        supplied = request.form.get("csrf", "")

        if not expected or not hmac.compare_digest(
            expected.encode(), supplied.encode()
        ):
            abort(400)

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; "
        "form-action 'self'; object-src 'none'; base-uri 'none'"
    )
    return response

@app.route("/")
def index():
    return redirect(url_for("dashboard"))

@app.route("/dashboard")
@require_role("customer", "officer", "auditor", "admin")
def dashboard():
    return redirect(url_for("loans." + current_user()["role"]))

if __name__ == "__main__":
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    context.load_cert_chain(
        "tls/server.crt",
        "tls/server.key"
    )

    app.run(
        host="127.0.0.1",
        port=5443,
        ssl_context=context,
        debug=False
    )
