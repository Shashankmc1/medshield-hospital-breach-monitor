import csv
import hashlib
import hmac
import io
import json
import math
import os
import re
import threading
import time
import urllib.parse
from collections import defaultdict
from datetime import datetime
from flask import (
    Flask, Response, abort, jsonify, redirect, render_template,
    request, session, url_for
)
from werkzeug.middleware.proxy_fix import ProxyFix

import generate_data

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "hospital_breach_demo_secret_v4")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Enable ProxyFix when running behind Render / Cloudflare reverse proxy
if os.environ.get("TRUST_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

PATIENTS_FILE = "data/patients.csv"
STAFF_FILE = "data/staff.csv"
BREACHED_FILE = "data/breached_emails.csv"
AUDIT_LOG_FILE = "data/security_audit.log"

MAX_FAILED_ATTEMPTS = int(os.environ.get("MAX_FAILED_ATTEMPTS", 3))
PER_PAGE = 25
VIEW_WINDOW_SECONDS = 30
MAX_VIEWS_IN_WINDOW = 5

ATTACK_PATTERNS = [
    ("SQL Injection", re.compile(
        r"(\bor\b\s+1\s*=\s*1|\bunion\b\s+\bselect\b|\bdrop\b\s+\btable\b|;--|'\s*or\s*')",
        re.IGNORECASE
    )),
    ("XSS Script Injection", re.compile(
        r"(<\s*script|javascript:|onerror\s*=|onload\s*=)",
        re.IGNORECASE
    )),
    ("Path Traversal", re.compile(
        r"(\.\./|\.\.\\|/etc/passwd)",
        re.IGNORECASE
    )),
]
SENSITIVE_PATH_TOKENS = (
    "/data/", "patients.csv", "staff.csv", "breached_emails.csv",
    "demo_staff_logins", ".env", ".git", "wp-admin", "phpmyadmin"
)

# Thread-safe shared state (run Gunicorn with --workers 1 --threads 4)
state_lock = threading.RLock()
failed_attempts = {}
blocked_ips = set()
revoked_users = set()
login_logs = []
patient_access_logs = []
alerts = []
breach_events = []
admin_notifications = []
view_history = defaultdict(list)  # {email: [(epoch, patient_id), ...]}
_notif_counter = 0


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def time_short():
    return datetime.now().strftime("%H:%M:%S")


def hash_password(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def get_user_agent():
    ua = request.headers.get("User-Agent") or "Unknown"
    return ua[:70]


def get_client_ip():
    return request.remote_addr or "unknown"


def safe_next_url(target):
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return None


def ensure_data_ready():
    needs_gen = not (
        os.path.exists(STAFF_FILE)
        and os.path.exists(PATIENTS_FILE)
        and os.path.exists(BREACHED_FILE)
    )
    if not needs_gen:
        with open(PATIENTS_FILE, "r", encoding="utf-8") as f:
            if "blood_group" not in f.readline():
                needs_gen = True
    if needs_gen:
        generate_data.generate_all()


def get_file_hash(filepath):
    if not os.path.exists(filepath):
        return "FILE_DELETED"
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def load_staff():
    staff = {}
    if os.path.exists(STAFF_FILE):
        with open(STAFF_FILE, "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                staff[row["email"].strip().lower()] = row
    return staff


def load_breached():
    breached = {}
    if os.path.exists(BREACHED_FILE):
        with open(BREACHED_FILE, "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                breached[row["email"].strip().lower()] = row
    return breached


def load_patients():
    patients = []
    if os.path.exists(PATIENTS_FILE):
        with open(PATIENTS_FILE, "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                patients.append(row)
    return patients


def persist_audit(entry):
    try:
        os.makedirs("data", exist_ok=True)
        with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError:
        pass


def push_notification(severity, title, actor, target, detail):
    global _notif_counter
    with state_lock:
        _notif_counter += 1
        admin_notifications.insert(0, {
            "id": _notif_counter,
            "time": time_short(),
            "severity": severity,
            "title": title,
            "actor": actor or "Anonymous",
            "target": target or "-",
            "ip": get_client_ip(),
            "detail": detail,
        })
        del admin_notifications[60:]


def add_alert(severity, category, message):
    with state_lock:
        alerts.insert(0, {
            "time": time_short(),
            "severity": severity,
            "category": category,
            "message": message,
        })
        del alerts[150:]


def log_login_event(email, name, role, status, reason, breached_flag=False, pwd_hint="-"):
    with state_lock:
        login_logs.insert(0, {
            "time": time_short(),
            "timestamp": now_str(),
            "email": email or "(empty)",
            "name": name,
            "role": role,
            "ip": get_client_ip(),
            "device": get_user_agent(),
            "status": status,
            "reason": reason,
            "breached_flag": breached_flag,
            "pwd_hint": pwd_hint,
        })
        del login_logs[150:]


def record_breach_event(attack_type, outcome, target, actor, detail):
    entry = {
        "timestamp": now_str(),
        "time": time_short(),
        "ip": get_client_ip(),
        "device": get_user_agent(),
        "actor": actor or "Anonymous",
        "target": target,
        "attack_type": attack_type,
        "outcome": outcome,
        "detail": detail,
    }
    with state_lock:
        breach_events.insert(0, entry)
        del breach_events[200:]
    persist_audit(entry)


def detect_attack_payload(text):
    if not text:
        return None
    for label, pattern in ATTACK_PATTERNS:
        if pattern.search(text):
            return label
    return None


def describe_accessed_fields(role):
    """Return a readable summary of exactly which patient fields a role can see vs. blocked."""
    mapping = {
        "Doctor": "Viewed ALL: Diagnosis, Meds, Allergies, Vitals, Labs, Notes, Phone, Email, Address, Emergency, National ID, Insurance, Billing",
        "Admin": "Viewed ALL: Diagnosis, Meds, Allergies, Vitals, Labs, Notes, Phone, Email, Address, Emergency, National ID, Insurance, Billing",
        "Nurse": "Viewed: Vitals, Allergies, Meds, Labs, Contact | Blocked: Diagnosis, Doctor Notes, National ID, Insurance, Billing",
        "Pharmacist": "Viewed: Allergies, Meds | Blocked: Diagnosis, Vitals, Labs, Notes, PII, National ID, Insurance, Billing",
        "Lab Technician": "Viewed: Allergies, Vitals, Labs | Blocked: Diagnosis, Meds, Notes, PII, National ID, Insurance, Billing",
        "Billing": "Viewed: Contact, Insurance, Billing | Blocked: Diagnosis, Meds, Allergies, Vitals, Labs, Notes, National ID",
    }
    return mapping.get(
        role,
        "Viewed: Name, Ward/Room, Contact | Blocked: Diagnosis, Meds, Allergies, Vitals, Labs, Notes, ID, Billing"
    )


def apply_rbac(patient, role):
    p = dict(patient)
    if role in ("Doctor", "Admin"):
        return p, "FULL ACCESS"
    if role == "Nurse":
        for k in ("diagnosis", "doctor_notes", "national_id_masked",
                  "insurance_id", "billing_amount", "payment_status"):
            p[k] = "[RESTRICTED - DOCTOR/ADMIN ONLY]" if k in ("diagnosis", "doctor_notes") else "[RESTRICTED]"
        return p, "PARTIAL (CLINICAL)"
    if role == "Pharmacist":
        for k in ("diagnosis", "lab_summary", "doctor_notes", "vitals", "phone", "email",
                  "address", "emergency_contact", "national_id_masked", "insurance_id",
                  "billing_amount", "payment_status"):
            p[k] = "[RESTRICTED]"
        return p, "PARTIAL (PHARMACY)"
    if role == "Lab Technician":
        for k in ("diagnosis", "medications", "doctor_notes", "phone", "email",
                  "address", "emergency_contact", "national_id_masked", "insurance_id",
                  "billing_amount", "payment_status"):
            p[k] = "[RESTRICTED]"
        return p, "PARTIAL (LAB)"
    if role == "Billing":
        for k in ("diagnosis", "medications", "allergies", "vitals", "lab_summary",
                  "doctor_notes", "national_id_masked"):
            p[k] = "[RESTRICTED]"
        return p, "PARTIAL (BILLING)"
    for k in ("diagnosis", "medications", "allergies", "vitals", "lab_summary",
              "doctor_notes", "national_id_masked", "insurance_id",
              "billing_amount", "payment_status"):
        p[k] = "[RESTRICTED]"
    return p, "MINIMAL (FRONT DESK)"


def is_session_valid():
    email = session.get("user")
    if not email:
        return False
    with state_lock:
        if email in revoked_users:
            session.clear()
            return False
    return True


def csv_safe(val):
    s = str(val if val is not None else "")
    if s and s[0] in ("=", "+", "-", "@"):
        return "'" + s
    return s


ensure_data_ready()

with open(PATIENTS_FILE, "rb") as _pf:
    ORIGINAL_PATIENTS_BYTES = _pf.read()

FIM_BASELINES = {
    "patients": get_file_hash(PATIENTS_FILE),
    "staff": get_file_hash(STAFF_FILE),
}
LAST_ALERTED_HASHES = dict(FIM_BASELINES)


@app.before_request
def inspect_request():
    if request.path == "/health":
        return None

    raw_target = urllib.parse.unquote(request.full_path).lower()
    actor = session.get("user", "Anonymous")

    for token in SENSITIVE_PATH_TOKENS:
        if token in raw_target:
            msg = f"Blocked direct probe for '{request.path}' from {get_client_ip()}."
            add_alert("HIGH", "Sensitive File Probe", msg)
            record_breach_event(
                "Sensitive File / Path Probe", "BLOCKED", request.path,
                actor, f"Tried to access protected file path matching '{token}'."
            )
            push_notification("HIGH", "Blocked Sensitive File Probe", actor, request.path, msg)
            return "403 Forbidden: Protected hospital resource. Attempt logged.", 403

    for val in [urllib.parse.unquote(request.path)] + [urllib.parse.unquote(v) for v in request.args.values()]:
        hit = detect_attack_payload(val)
        if hit:
            msg = f"Blocked {hit} on '{request.path}' from {get_client_ip()}."
            add_alert("CRITICAL", hit, msg)
            record_breach_event(
                hit, "BLOCKED", request.path, actor,
                "Malicious payload signature detected in URL/query."
            )
            push_notification("CRITICAL", f"{hit} Blocked", actor, request.path, msg)
            return f"403 Forbidden: {hit} detected and blocked. Event logged.", 403

    if request.method == "POST" and not request.is_json:
        for field_name, field_val in request.form.items():
            hit = detect_attack_payload(field_val)
            if hit:
                msg = f"Blocked {hit} in form field '{field_name}' from {get_client_ip()}."
                add_alert("CRITICAL", hit, msg)
                record_breach_event(
                    hit, "BLOCKED", request.path, actor,
                    f"Attack payload detected in POST field '{field_name}'."
                )
                push_notification("CRITICAL", f"{hit} Blocked", actor, request.path, msg)
                return f"403 Forbidden: {hit} detected and blocked. Event logged.", 403

    return None


@app.route("/health")
def health():
    return "ok", 200


@app.route("/")
def home():
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    client_ip = get_client_ip()
    next_url = safe_next_url(request.values.get("next", "")) or ""
    error = None

    with state_lock:
        ip_blocked = client_ip in blocked_ips

    if ip_blocked:
        attempted_email = request.form.get("email", "").strip().lower() if request.method == "POST" else "Anonymous"
        if request.method == "POST":
            log_login_event(
                attempted_email, "Blocked", "-", "BLOCKED_IP",
                "Login rejected — IP is currently auto-blocked"
            )
        add_alert("HIGH", "Blocked Access", f"Blocked IP {client_ip} tried to access /login.")
        record_breach_event("Blocked IP Retry", "BLOCKED", "/login", attempted_email, "Previously banned IP attempted login.")
        push_notification("HIGH", "Blocked IP Retry", attempted_email, "/login", f"Banned IP {client_ip} tried reaching /login.")
        return render_template(
            "login.html",
            next_url=next_url,
            error=f"ACCESS DENIED: Your IP ({client_ip}) is blocked due to suspicious activity."
        ), 403

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "").strip()
        pwd_hint = f"len={len(password)}"

        with state_lock:
            is_locked = email in revoked_users

        if is_locked:
            log_login_event(email, "Locked", "-", "LOCKED_ACCOUNT", "Account suspended by Admin", pwd_hint=pwd_hint)
            add_alert("HIGH", "Locked Account", f"Suspended account '{email}' tried to sign in from {client_ip}.")
            record_breach_event("Locked Account Access", "BLOCKED", "/login", email, "Suspended user attempted login.")
            push_notification("HIGH", "Locked Account Attempt", email, "/login", "Suspended account tried logging in.")
            return render_template(
                "login.html",
                next_url=next_url,
                error=f"ACCOUNT LOCKED: '{email}' was suspended by Security Admin."
            ), 403

        breached = load_breached()
        is_breached_email = email in breached
        breach_source = breached[email]["breach_source"] if is_breached_email else ""
        staff_db = load_staff()
        user = staff_db.get(email)
        pwd_hash = hash_password(password)

        if user and hmac.compare_digest(user["password_hash"], pwd_hash):
            with state_lock:
                failed_attempts[client_ip] = 0

            login_reason = (
                f"Signed in with BREACHED email ({breach_source})!"
                if is_breached_email else "Valid password — Signed in"
            )
            log_login_event(
                email, user["name"], user["role"], "SUCCESS",
                login_reason, breached_flag=is_breached_email, pwd_hint="Verified"
            )

            session["user"] = email
            session["staff_id"] = user["staff_id"]
            session["role"] = user["role"]
            session["name"] = user["name"]
            session["department"] = user["department"]

            if is_breached_email:
                msg = f"Leaked credential '{email}' ({breach_source}) logged in from {client_ip}!"
                add_alert("CRITICAL", "Breached Account Login", msg)
                record_breach_event("Breached Credential Login", "BREACH_ALERT", "/login", email, msg)
                push_notification("CRITICAL", "Breached Account Signed In!", f"{user['name']} ({user['role']})", "/login", msg)
            else:
                push_notification("INFO", "Staff Login", f"{user['name']} ({user['role']})", "/login", f"Successful login from {client_ip}.")

            if next_url == "/dashboard" and user["role"] == "Admin":
                return redirect(url_for("dashboard"))
            if next_url and next_url.startswith("/patient/"):
                return redirect(next_url)
            return redirect(url_for("records"))
        else:
            with state_lock:
                failed_attempts[client_ip] = failed_attempts.get(client_ip, 0) + 1
                count = failed_attempts[client_ip]
                if count >= MAX_FAILED_ATTEMPTS:
                    blocked_ips.add(client_ip)

            base_status = "WRONG_PASSWORD" if user else "UNKNOWN_EMAIL"
            label_text = "Incorrect password" if user else "Unknown email / wrong credentials"
            if is_breached_email:
                label_text += f" [LEAKED: {breach_source}]"
            if count >= MAX_FAILED_ATTEMPTS:
                reason = f"{label_text} (attempt {count}/{MAX_FAILED_ATTEMPTS} — IP AUTO-BLOCKED)"
            else:
                reason = f"{label_text} (attempt {count}/{MAX_FAILED_ATTEMPTS})"

            log_login_event(
                email,
                user["name"] if user else "Unknown",
                user["role"] if user else "Unknown",
                base_status,
                reason,
                breached_flag=is_breached_email,
                pwd_hint=pwd_hint,
            )

            if is_breached_email:
                add_alert("HIGH", "Breached Credential Probe", f"Wrong password tested on leaked email '{email}' ({breach_source}) from {client_ip}.")
                record_breach_event("Breached Credential Attempt", "BLOCKED", "/login", email, f"Wrong password tested against leaked account ({breach_source}).")

            if count >= MAX_FAILED_ATTEMPTS:
                msg = f"IP {client_ip} auto-blocked after {MAX_FAILED_ATTEMPTS} failed logins (Target: {email})."
                add_alert("CRITICAL", "Brute-Force Prevented", msg)
                record_breach_event("Brute-Force Attack", "BLOCKED", "/login", email or "Anonymous", msg)
                push_notification("CRITICAL", "Brute-Force IP Blocked", email or "Anonymous", "/login", msg)
                return render_template(
                    "login.html",
                    next_url=next_url,
                    error=f"ACCOUNT PROTECTION: IP {client_ip} blocked after {MAX_FAILED_ATTEMPTS} failed attempts."
                ), 403
            else:
                remaining = MAX_FAILED_ATTEMPTS - count
                sev = "HIGH" if is_breached_email else "MEDIUM"
                msg = f"{reason} from {client_ip}."
                add_alert(sev, "Failed Login / Wrong Password", msg)
                record_breach_event("Incorrect Password", "WARNING", "/login", email or "Anonymous", reason)
                push_notification(sev, "Incorrect Password Attempt", email or "Anonymous", "/login", msg)
                error = f"Invalid credentials. {remaining} attempt(s) remaining before IP block."

    return render_template("login.html", error=error, next_url=next_url)


@app.route("/records")
def records():
    if not is_session_valid():
        record_breach_event(
            "Unauthenticated Access", "WARNING", "/records",
            "Anonymous", "Tried to open patient directory without logging in."
        )
        push_notification("MEDIUM", "Unauthenticated /records Probe", "Anonymous", "/records", "Redirected to /login.")
        return redirect(url_for("login"))

    all_patients = load_patients()
    wards = sorted({p["ward"] for p in all_patients})
    q = request.args.get("q", "").strip().lower()
    ward_filter = request.args.get("ward", "").strip()
    role = session["role"]
    can_search_diagnosis = role in ("Doctor", "Admin")

    filtered = []
    for p in all_patients:
        if ward_filter and p["ward"] != ward_filter:
            continue
        if q:
            haystack = " ".join([
                p.get("patient_id", ""), p.get("name", ""),
                p.get("attending_doctor", ""), p.get("ward", ""),
                p.get("blood_group", ""),
                p.get("diagnosis", "") if can_search_diagnosis else "",
            ]).lower()
            if q not in haystack:
                continue
        row, _ = apply_rbac(p, role)
        filtered.append(row)

    total_filtered = len(filtered)
    if q or ward_filter:
        summary = f'Query="{request.args.get("q", "").strip()}"'
        if ward_filter:
            summary += f' | Ward="{ward_filter}"'
        with state_lock:
            patient_access_logs.insert(0, {
                "time": time_short(),
                "name": session["name"],
                "email": session["user"],
                "role": role,
                "ip": get_client_ip(),
                "patient_id": "SEARCH",
                "patient_name": summary,
                "fields_accessed": f"Returned {total_filtered} patient summary row(s)",
                "access_level": "DIRECTORY SEARCH",
                "is_alert": False,
            })
            del patient_access_logs[150:]

    total_pages = max(1, math.ceil(total_filtered / PER_PAGE))
    try:
        page = int(request.args.get("page", 1))
    except ValueError:
        page = 1
    page = max(1, min(page, total_pages))

    start = (page - 1) * PER_PAGE
    end = start + PER_PAGE

    return render_template(
        "records.html",
        patients=filtered[start:end],
        total_all=len(all_patients),
        total_filtered=total_filtered,
        start_idx=(start + 1 if total_filtered else 0),
        end_idx=min(end, total_filtered),
        page=page,
        total_pages=total_pages,
        q=request.args.get("q", "").strip(),
        ward_filter=ward_filter,
        wards=wards,
        name=session["name"],
        role=role,
        department=session.get("department", ""),
    )


@app.route("/patient/<patient_id>")
def patient_detail(patient_id):
    if not is_session_valid():
        record_breach_event(
            "Unauthenticated EHR Access", "WARNING", f"/patient/{patient_id}",
            "Anonymous", "Tried to access patient chart URL without login."
        )
        push_notification("HIGH", "Unauthenticated Patient URL Probe", "Anonymous", f"/patient/{patient_id}", "Blocked & redirected to /login.")
        return redirect(url_for("login", next=request.path))

    all_patients = load_patients()
    raw_patient = next((p for p in all_patients if p["patient_id"] == patient_id.upper()), None)
    if not raw_patient:
        record_breach_event(
            "Patient ID Enumeration", "BLOCKED", f"/patient/{patient_id}",
            session["user"], "Requested non-existent patient ID."
        )
        push_notification("MEDIUM", "Invalid Patient ID Probe", session["user"], f"/patient/{patient_id}", "Non-existent ID requested.")
        abort(404)

    role = session["role"]
    email = session["user"]
    client_ip = get_client_ip()
    export_req = request.args.get("export", "").strip().lower() == "full"
    is_sensitive = "sensitive" in raw_patient.get("diagnosis", "").lower()

    # Track recent patient IDs opened within window for insider scraping alerts
    now_epoch = time.time()
    with state_lock:
        recent = [(t, pid) for (t, pid) in view_history[email] if now_epoch - t <= VIEW_WINDOW_SECONDS]
        recent.append((now_epoch, raw_patient["patient_id"]))
        view_history[email] = recent
        recent_count = len(recent)
        recent_ids = ", ".join(dict.fromkeys(pid for (_, pid) in recent))

    if recent_count >= MAX_VIEWS_IN_WINDOW and recent_count % MAX_VIEWS_IN_WINDOW == 0:
        msg = f"{session['name']} ({role}) accessed {recent_count} charts in {VIEW_WINDOW_SECONDS}s: {recent_ids}."
        add_alert("CRITICAL", "Insider Exfiltration Risk", msg)
        record_breach_event("Mass Data Scraping", "BREACH_ALERT", f"/patient/{raw_patient['patient_id']}", email, msg)
        push_notification("CRITICAL", "Mass Patient Data Access Alert!", f"{session['name']} ({role})", recent_ids, msg)

    patient_view, access_level = apply_rbac(raw_patient, role)
    fields_summary = describe_accessed_fields(role)
    initials = "".join(part[0] for part in raw_patient["name"].split()[:2]).upper()
    denied_msg = None
    http_code = 200
    is_alert = False

    if export_req and role not in ("Doctor", "Admin"):
        access_level = "DENIED (EXPORT BLOCKED)"
        fields_summary = "BLOCKED attempt to export ALL unrestricted PHI/PII fields"
        denied_msg = (
            f"BLOCKED: Role '{role}' is not authorized to export unrestricted PHI for "
            f"{raw_patient['patient_id']}. Admin has been notified."
        )
        msg = f"{session['name']} ({role}) tried forced full export of {raw_patient['patient_id']} ({raw_patient['name']})."
        add_alert("CRITICAL", "Unauthorized PHI Export", msg)
        record_breach_event("Unauthorized PHI Export", "BLOCKED", f"/patient/{raw_patient['patient_id']}?export=full", email, msg)
        push_notification("CRITICAL", "Blocked Unauthorized Export!", f"{session['name']} ({role})", f"{raw_patient['patient_id']} - {raw_patient['name']}", fields_summary)
        http_code = 403
        is_alert = True
    elif export_req:
        access_level = "FULL EXPORT (AUDITED)"
        fields_summary = "EXPORTED FULL CHART (Clinical PHI + PII + National ID + Billing)"
        msg = f"{session['name']} ({role}) exported full chart of {raw_patient['patient_id']} ({raw_patient['name']})."
        add_alert("HIGH", "Sensitive Record Export", msg)
        record_breach_event("Full Chart Export", "WARNING", f"/patient/{raw_patient['patient_id']}?export=full", email, msg)
        push_notification("HIGH", "Patient Chart Exported", f"{session['name']} ({role})", f"{raw_patient['patient_id']} - {raw_patient['name']}", fields_summary)
        is_alert = True
    elif is_sensitive and role in ("Doctor", "Admin"):
        access_level = "FULL ACCESS [SENSITIVE]"
        msg = f"{session['name']} ({role}) opened sensitive chart {raw_patient['patient_id']} ({raw_patient['name']}) — {raw_patient['diagnosis']}."
        add_alert("HIGH", "Sensitive Chart Accessed", msg)
        push_notification("HIGH", "Sensitive Patient Record Viewed", f"{session['name']} ({role})", f"{raw_patient['patient_id']} - {raw_patient['name']}", fields_summary)
        is_alert = True
    else:
        push_notification(
            "INFO",
            "Patient Record Accessed",
            f"{session['name']} ({role})",
            f"{raw_patient['patient_id']} - {raw_patient['name']}",
            fields_summary
        )

    with state_lock:
        patient_access_logs.insert(0, {
            "time": time_short(),
            "name": session["name"],
            "email": email,
            "role": role,
            "ip": client_ip,
            "patient_id": raw_patient["patient_id"],
            "patient_name": raw_patient["name"],
            "fields_accessed": fields_summary,
            "access_level": access_level,
            "is_alert": is_alert,
        })
        del patient_access_logs[150:]

    digits = "".join(c for c in raw_patient["patient_id"] if c.isdigit()) or "0001"
    barcode_bars = [((int(d) * 3 + idx) % 4) + 1 for idx, d in enumerate(digits * 8)]

    return render_template(
        "patient_detail.html",
        p=patient_view,
        initials=initials,
        barcode_bars=barcode_bars,
        name=session["name"],
        role=role,
        access_level=access_level,
        denied_msg=denied_msg,
        is_privileged=(role in ("Doctor", "Admin")),
    ), http_code


@app.route("/dashboard")
def dashboard():
    if not is_session_valid():
        return redirect(url_for("login", next="/dashboard"))
    if session.get("role") != "Admin":
        msg = f"{session['name']} ({session['role']}) tried to open Admin /dashboard from {get_client_ip()}."
        add_alert("CRITICAL", "Unauthorized Admin Access", msg)
        record_breach_event("Privilege Escalation", "BLOCKED", "/dashboard", session["user"], msg)
        push_notification("CRITICAL", "Unauthorized /dashboard Attempt", f"{session['name']} ({session['role']})", "/dashboard", msg)
        return "403 Forbidden: Admin login required to view the Security Dashboard. This attempt has been logged.", 403
    return render_template("dashboard.html")


def _require_admin_api():
    if not is_session_valid():
        return jsonify({"error": "Authentication required"}), 401
    if session.get("role") != "Admin":
        record_breach_event(
            "Unauthorized API Access", "BLOCKED", request.path,
            session["user"], f"Non-admin role '{session['role']}' tried to call Admin API."
        )
        push_notification("CRITICAL", "Unauthorized Admin API Call", session["user"], request.path, "Blocked by RBAC.")
        return jsonify({"error": "Admin privileges required"}), 403
    return None


@app.route("/api/status")
def api_status():
    auth_err = _require_admin_api()
    if auth_err:
        return auth_err

    fim_report = {}
    any_tampered = False
    for key, path in (("patients", PATIENTS_FILE), ("staff", STAFF_FILE)):
        curr = get_file_hash(path)
        with state_lock:
            base = FIM_BASELINES[key]
            last = LAST_ALERTED_HASHES[key]
        status = "INTACT" if curr == base else "TAMPERED"
        if status == "TAMPERED":
            any_tampered = True
            if curr != last:
                msg = f"Unauthorized modification detected in {path}! SHA-256 hash mismatch."
                add_alert("CRITICAL", "File Integrity Breach", msg)
                record_breach_event("File Integrity Breach", "BREACH_ALERT", path, "System FIM", msg)
                push_notification("CRITICAL", "FILE TAMPERING BREACH!", "System FIM", path, msg)
                with state_lock:
                    LAST_ALERTED_HASHES[key] = curr
        fim_report[key] = {
            "file": path,
            "status": status,
            "baseline_hash": base[:16] + "...",
            "current_hash": (curr[:16] + "...") if curr != "FILE_DELETED" else "FILE_DELETED",
        }

    staff_db = load_staff()
    breached_db = load_breached()
    with state_lock:
        revoked_snapshot = sorted(revoked_users)
        blocked_snapshot = sorted(blocked_ips)
        alerts_snapshot = list(alerts[:40])
        logs_snapshot = list(login_logs[:60])
        audit_snapshot = list(patient_access_logs[:50])
        events_snapshot = list(breach_events[:60])
        notifs_snapshot = list(admin_notifications[:40])
        latest_notif_id = _notif_counter
        total_alerts = len(alerts)
        total_views = sum(1 for x in patient_access_logs if x["patient_id"] != "SEARCH")
        wrong_pwd_count = sum(1 for x in login_logs if x["status"] != "SUCCESS")
        blocked_events_count = sum(1 for e in breach_events if e["outcome"] == "BLOCKED")
        breach_alert_count = sum(1 for e in breach_events if e["outcome"] == "BREACH_ALERT")

    if any_tampered or breach_alert_count > 0:
        verdict = {
            "level": "BREACH_ALERT",
            "title": "BREACH ALERT — INVESTIGATE IMMEDIATELY",
            "summary": (
                f"FIM tampered or {breach_alert_count} high-risk breach event(s) detected "
                "(e.g., leaked account login, mass scraping, or file modification)."
            ),
        }
    elif blocked_events_count > 0:
        verdict = {
            "level": "ATTACKS_BLOCKED",
            "title": "ATTACKS BLOCKED — PATIENT DATA PROTECTED",
            "summary": (
                f"{blocked_events_count} attack/breach attempt(s) were blocked in real time. "
                "Both CSV files remain intact."
            ),
        }
    else:
        verdict = {
            "level": "SAFE",
            "title": "NO BREACH DETECTED — SYSTEM SECURE",
            "summary": "All file hashes match baseline and zero blocked attacks have occurred.",
        }

    staff_overview = []
    for email, s in staff_db.items():
        b = breached_db.get(email)
        staff_overview.append({
            "staff_id": s["staff_id"],
            "name": s["name"],
            "email": email,
            "role": s["role"],
            "department": s["department"],
            "breached": bool(b),
            "source": b["breach_source"] if b else "",
            "locked": email in revoked_snapshot,
        })

    return jsonify({
        "verdict": verdict,
        "latest_notif_id": latest_notif_id,
        "admin_notifications": notifs_snapshot,
        "counts": {
            "staff": len(staff_overview),
            "breached_staff": len(breached_db),
            "patients": len(load_patients()),
            "alerts": total_alerts,
            "wrong_passwords": wrong_pwd_count,
            "blocked_ips": len(blocked_snapshot),
            "blocked_attacks": blocked_events_count,
            "breach_alerts": breach_alert_count,
            "patient_views": total_views,
        },
        "fim": fim_report,
        "blocked_ips": blocked_snapshot,
        "revoked_users": revoked_snapshot,
        "alerts": alerts_snapshot,
        "breach_events": events_snapshot,
        "login_logs": logs_snapshot,
        "patient_access_logs": audit_snapshot,
        "staff_overview": staff_overview,
    })


@app.route("/api/unblock", methods=["POST"])
def unblock_ip():
    auth_err = _require_admin_api()
    if auth_err:
        return auth_err
    ip = (request.get_json(silent=True) or {}).get("ip", "").strip()
    with state_lock:
        if ip in blocked_ips:
            blocked_ips.remove(ip)
            failed_attempts[ip] = 0
    if ip:
        add_alert("INFO", "Admin Action", f"IP {ip} manually unblocked from dashboard.")
    return jsonify({"status": "unblocked"})


@app.route("/api/lock_user", methods=["POST"])
def lock_user():
    auth_err = _require_admin_api()
    if auth_err:
        return auth_err
    email = (request.get_json(silent=True) or {}).get("email", "").strip().lower()
    if email:
        with state_lock:
            revoked_users.add(email)
        add_alert("HIGH", "Account Locked", f"Admin suspended '{email}' and revoked sessions.")
        push_notification("HIGH", "Account Suspended", "Admin", email, "User locked and kicked out.")
    return jsonify({"status": "locked"})


@app.route("/api/unlock_user", methods=["POST"])
def unlock_user():
    auth_err = _require_admin_api()
    if auth_err:
        return auth_err
    email = (request.get_json(silent=True) or {}).get("email", "").strip().lower()
    if email:
        with state_lock:
            revoked_users.discard(email)
            view_history[email].clear()
        add_alert("INFO", "Admin Action", f"Admin restored account '{email}'.")
    return jsonify({"status": "unlocked"})


@app.route("/api/reset_fim", methods=["POST"])
def reset_fim():
    auth_err = _require_admin_api()
    if auth_err:
        return auth_err
    with state_lock:
        FIM_BASELINES["patients"] = get_file_hash(PATIENTS_FILE)
        FIM_BASELINES["staff"] = get_file_hash(STAFF_FILE)
        LAST_ALERTED_HASHES.update(FIM_BASELINES)
    add_alert("INFO", "FIM Baseline Reset", "Accepted current SHA-256 hashes as baseline.")
    return jsonify({"status": "reset"})


@app.route("/api/test_tamper", methods=["POST"])
def test_tamper():
    auth_err = _require_admin_api()
    if auth_err:
        return auth_err
    with open(PATIENTS_FILE, "a", encoding="utf-8") as f:
        f.write(
            "\nP9999,SIMULATED_TAMPER,99,Male,O+,+91-00000-00000,x@invalid,DEMO,DEMO,"
            "2026-12-17,ICU,ICU-999,Dr. Sharma,Injected Record,Critical,None,None,NA,NA,NA,NA,NA,INR 0,Pending,#dc2626"
        )
    return jsonify({"status": "tampered"})


@app.route("/api/restore_patients", methods=["POST"])
def restore_patients():
    auth_err = _require_admin_api()
    if auth_err:
        return auth_err
    with open(PATIENTS_FILE, "wb") as f:
        f.write(ORIGINAL_PATIENTS_BYTES)
    with state_lock:
        FIM_BASELINES["patients"] = get_file_hash(PATIENTS_FILE)
        LAST_ALERTED_HASHES["patients"] = FIM_BASELINES["patients"]
    add_alert("INFO", "Data Restored", "Restored clean patients.csv snapshot and reset FIM baseline.")
    return jsonify({"status": "restored"})


@app.route("/api/export_audit")
def export_audit():
    auth_err = _require_admin_api()
    if auth_err:
        return auth_err
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Timestamp", "IP", "Device", "Actor", "Target", "Attack Type", "Outcome", "Detail"])
    with state_lock:
        rows = list(breach_events)
    for e in rows:
        writer.writerow([
            csv_safe(e["timestamp"]), csv_safe(e["ip"]), csv_safe(e["device"]),
            csv_safe(e["actor"]), csv_safe(e["target"]), csv_safe(e["attack_type"]),
            csv_safe(e["outcome"]), csv_safe(e["detail"]),
        ])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=medshield_breach_audit.csv"},
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
