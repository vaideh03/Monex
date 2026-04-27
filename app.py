from flask import Flask, render_template, redirect, url_for, request, jsonify, Response, flash, session
import os, json, csv, io, uuid, functools
import yaml
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from core.normalizer import normalize_file
from core.pipeline import IncidentPipeline
from detections.yaml_engine import YamlRuleEngine
from analysis.rca import infer_root_causes
from analysis.severity import assess_severity
from analysis.threat_intel import tag_all_events
from analysis.risk_score import compute_risk_score
from analysis.stats import compute_global_stats
from analysis.scanner import scan_file_for_malware
from werkzeug.utils import secure_filename
from core.auth import add_user, verify_user
from core.database import mongo
from dotenv import load_dotenv

load_dotenv()

BASE_DIR  = os.path.dirname(os.path.abspath(__file__))
RULE_FILE = os.path.join(BASE_DIR, "rules", "ot_rules.yaml")
DATA_DIR  = os.path.join(BASE_DIR, "data")

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "ot-analyser-secret-2024")
app.config["MONGO_URI"] = os.getenv("MONGO_URI", "mongodb://localhost:27017/monex")
# Ensure a database name is defined even if not in the URI
if "/?" not in app.config["MONGO_URI"] and not app.config["MONGO_URI"].split('?')[0].split('/')[-1]:
    app.logger.warning("No database name found in MONGO_URI. Defaulting to 'monex'.")
    # For newer flask-pymongo, we can use MONGO_DBNAME as fallback
    app.config.setdefault("MONGO_DBNAME", "monex")

mongo.init_app(app)

yaml_engine = None
pipeline = None

SUPPORTED_EXT = {".csv", ".xlsx", ".xls"}

# ─── Email OTP Sender ────────────────────────────────────────────────────────
def send_otp_email(recipient_email: str, otp: str, analyst_name: str) -> bool:
    """
    Sends a 6-digit OTP to the analyst's registered email.
    Returns True on success, False on failure.
    """
    try:
        from email_config import SMTP_HOST, SMTP_PORT, SMTP_USE_TLS, SMTP_USER, SMTP_PASSWORD, FROM_NAME, FROM_EMAIL
    except ImportError:
        app.logger.error("email_config.py not found. Cannot send OTP email.")
        return False

    subject = "Sentinel Monex SOC — MFA Authentication Code"

    html_body = f"""
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="utf-8">
      <style>
        body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #0a0e1a; color: #e2e8f0; margin: 0; padding: 0; }}
        .wrapper {{ max-width: 520px; margin: 40px auto; background: #0f172a; border-radius: 16px; border: 1px solid #1e293b; overflow: hidden; }}
        .header {{ background: linear-gradient(135deg, #7c3aed, #0ea5e9); padding: 32px; text-align: center; }}
        .header h1 {{ margin: 0; font-size: 20px; font-weight: 800; color: #fff; letter-spacing: 3px; }}
        .header p {{ margin: 8px 0 0; font-size: 11px; color: rgba(255,255,255,0.7); letter-spacing: 2px; }}
        .body {{ padding: 40px; text-align: center; }}
        .greeting {{ font-size: 14px; color: #94a3b8; margin-bottom: 24px; }}
        .otp-box {{ display: inline-block; background: #1e293b; border: 2px solid #0ea5e9; border-radius: 16px;
                    padding: 24px 40px; margin: 24px 0; }}
        .otp-code {{ font-size: 44px; font-weight: 900; letter-spacing: 14px; color: #0ea5e9;
                     font-family: 'Courier New', monospace; }}
        .otp-label {{ font-size: 10px; color: #64748b; letter-spacing: 3px; margin-top: 8px; }}
        .warning {{ font-size: 12px; color: #64748b; margin-top: 32px; line-height: 1.8; }}
        .footer {{ background: #070c18; padding: 20px; text-align: center; font-size: 10px; color: #334155; letter-spacing: 1px; }}
      </style>
    </head>
    <body>
      <div class="wrapper">
        <div class="header">
          <h1>SENTINEL MONEX SOC</h1>
          <p>MULTI-FACTOR AUTHENTICATION</p>
        </div>
        <div class="body">
          <p class="greeting">Analyst <strong>{analyst_name}</strong>, your one-time authentication code is:</p>
          <div class="otp-box">
            <div class="otp-code">{otp}</div>
            <div class="otp-label">TACTICAL ACCESS TOKEN</div>
          </div>
          <p class="warning">
            This code expires in <strong>5 minutes</strong>.<br>
            Do not share this code with anyone.<br>
            If you did not attempt to log in, contact your system administrator immediately.
          </p>
        </div>
        <div class="footer">SENTINEL_MONEX_SOC &nbsp;|&nbsp; AUTOMATED SECURITY SYSTEM &nbsp;|&nbsp; DO NOT REPLY</div>
      </div>
    </body>
    </html>
    """

    try:
        msg = MIMEMultipart('alternative')
        msg['Subject'] = subject
        msg['From'] = f"{FROM_NAME} <{FROM_EMAIL}>"
        msg['To'] = recipient_email
        msg.attach(MIMEText(html_body, 'html'))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            if SMTP_USE_TLS:
                server.starttls()
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.sendmail(FROM_EMAIL, recipient_email, msg.as_string())
        return True
    except Exception as e:
        app.logger.error(f"Failed to send OTP email to {recipient_email}: {e}")
        return False


def load_authorized_ips():
    ips = list(mongo.db.authorized_ips.find({}))
    if not ips:
        return {"192.168.1.10"}
    return set(ip.get("ip_address") for ip in ips)

def save_authorized_ips(ips_set: set):
    mongo.db.authorized_ips.delete_many({})
    docs = [{"ip_address": ip} for ip in ips_set]
    if docs:
        mongo.db.authorized_ips.insert_many(docs)

def get_engine():
    rules_list = list(mongo.db.rules.find({}))
    # Remove MongoDB internal IDs
    for r in rules_list: r.pop("_id", None)
    return YamlRuleEngine(rules=rules_list, authorized_sources=load_authorized_ips())

with app.app_context():
    try:
        # Initial Rules Migration
        if mongo.db.rules.count_documents({}) == 0 and os.path.exists(RULE_FILE):
            app.logger.info("Migrating rules from YAML to MongoDB...")
            with open(RULE_FILE) as f:
                data = yaml.safe_load(f)
                if data and "rules" in data:
                    mongo.db.rules.insert_many(data["rules"])

        yaml_engine = get_engine()
        pipeline    = IncidentPipeline(engines=[yaml_engine])
    except Exception as e:
        app.logger.error(f"Cannot initialize yaml_engine: {e}")
        yaml_engine = YamlRuleEngine(rules=[], authorized_sources={"192.168.1.10"})
        pipeline    = IncidentPipeline(engines=[yaml_engine])

# ─── Metadata Management ──────────────────────
def load_metadata():
    meta = {}
    for doc in mongo.db.incident_metadata.find({}):
        meta[doc.get("incident_id")] = {
            "status": doc.get("status", "NEW"),
            "analyst": doc.get("analyst", "UNASSIGNED"),
            "notes": doc.get("notes", [])
        }
    return meta

def save_metadata(meta):
    for inc_id, data in meta.items():
        doc = {
            "incident_id": inc_id,
            "status": data.get("status", "NEW"),
            "analyst": data.get("analyst", "UNASSIGNED"),
            "notes": data.get("notes", [])
        }
        mongo.db.incident_metadata.replace_one({"incident_id": inc_id}, doc, upsert=True)

# ─── Asset Registry Engine ────────────────────
def load_assets():
    assets = {}
    for a in mongo.db.assets.find({}):
        # Ignore mongodb internals
        a.pop('_id', None)
        assets[a.get("id")] = a
    return assets

def save_assets(asst):
    for ip, data in asst.items():
        mongo.db.assets.replace_one({"id": ip}, data, upsert=True)

def discover_assets():
    incidents = load_all_incidents()
    current_assets = load_assets()
    new_found = False
    
    for inc in incidents:
        for ev in inc["events"]:
            ip = ev.get("device_role") # In this OT log format, device_role is usually the asset ID/IP
            if not ip or ip == "UNKNOWN": continue
            
            if ip not in current_assets:
                current_assets[ip] = {
                    "id": ip,
                    "name": ip,
                    "type": "UNKNOWN",
                    "status": "ACTIVE",
                    "importance": "MEDIUM",
                    "first_seen": ev.get("timestamp").strftime("%Y-%m-%d %H:%M:%S") if ev.get("timestamp") else "UNKNOWN",
                    "risk_score": 0
                }
                new_found = True
        
        # Calculate Risk Score based on incidents
        for ip, data in current_assets.items():
            incident_count = len([i for i in incidents if any(e.get("device_role") == ip for e in i["events"])])
            high_sev_count = len([i for i in incidents if i["severity"]["overall"] in ["CRITICAL", "HIGH"] and any(e.get("device_role") == ip for e in i["events"])])
            
            data["risk_score"] = (incident_count * 5) + (high_sev_count * 20)
            if high_sev_count > 0: data["status"] = "AT_RISK"
            elif incident_count == 0: data["status"] = "DORMANT"
            else: data["status"] = "ACTIVE"

    save_assets(current_assets)
    return current_assets

# ─── Forensic Audit Engine ────────────────────
def load_audit_log():
    logs = []
    # Query descending
    cursor = mongo.db.audit_logs.find({}).sort("_id", -1).limit(5000)
    for l in cursor:
        logs.append({
            "timestamp": l.get("timestamp"),
            "analyst": l.get("analyst"),
            "action_type": l.get("action_type"),
            "details": l.get("details"),
            "target": l.get("target")
        })
    return logs

def log_audit_event(action_type, details, target=None):
    """
    Records a forensic event. action_type can be ACCESS, OPERATIONAL, or SECURITY.
    """
    import datetime
    entry = {
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "analyst": session.get("user", "SYSTEM"),
        "action_type": action_type,
        "details": details,
        "target": target or "N/A"
    }
    mongo.db.audit_logs.insert_one(entry)


# ─── Analysis ────────────────────────────────
def compute_governance_stats(incidents):
    """
    Computes high-level strategic oversight metrics for the Executive Hub.
    """
    meta = load_metadata()
    total = len(incidents)
    resolved = len([i for i in incidents if i["status"] == "RESOLVED"])
    new_inc = len([i for i in incidents if i["status"] == "NEW"])
    investing = len([i for i in incidents if i["status"] == "INVESTIGATING"])
    
    # Simple MTTR Simulation (based on 30-day window)
    import random
    mttr = round(random.uniform(2.4, 6.8), 1) # Hours
    
    # Asset exposure score (Average Risk of top assets)
    assets = list(load_assets().values())
    avg_risk = sum([a["risk_score"] for a in assets]) / len(assets) if assets else 0
    
    # Analyst efficiency (notes per incident)
    total_notes = sum([len(i.get("notes", [])) for i in incidents])
    efficiency = round(total_notes / total, 1) if total > 0 else 0
    
    return {
        "status_dist": {"NEW": new_inc, "INVESTIGATING": investing, "RESOLVED": resolved},
        "mttr_hours": mttr,
        "avg_risk_score": round(avg_risk, 1),
        "analyst_efficiency": efficiency,
        "total_managed": total,
        "resolution_rate": round((resolved / total * 100), 1) if total > 0 else 0
    }

def analyze_incident(file_name):
    file_path   = os.path.join(DATA_DIR, file_name)
    events      = normalize_file(file_path)
    detections  = pipeline.run(events)
    root_causes = infer_root_causes(detections)
    severity    = assess_severity(detections)
    techniques  = tag_all_events(events)
    risk        = compute_risk_score(detections, events, techniques)
    from collections import defaultdict
    timeline = defaultdict(int)
    for e in events:
        if e.get("timestamp"):
            timeline[e["timestamp"].strftime("%Y-%m-%d")] += 1
            
    # ─── Strategic Summary Engine (Non-Technical) ───
    summary = "A security observation was recorded for this telemetry set."
    primary_rc = root_causes[0]["cause"] if root_causes else "unknown factors"
    
    if severity["overall"] == "CRITICAL":
        summary = f"CRITICAL ALERT: A severe security breach was detected involving {primary_rc}. "
    elif severity["overall"] == "HIGH":
        summary = f"HIGH PRIORITY: Anomalous operational behavior identified, likely caused by {primary_rc}. "
    else:
        summary = f"ROUTINE MONITORING: Minor deviations detected in standard patterns, attributed to {primary_rc}. "
        
    if techniques:
        top_t = techniques[0]["technique_name"]
        summary += f"The investigation identified tactical patterns associated with '{top_t}', which could impact system integrity. "
        
    summary += f"Strategic risk index is currently {risk['score']}/100 ({risk['label']}). Immediate operational review is recommended for high-priority items."

    # ─── Operational Title Logic ───
    if techniques:
        display_name = f"{techniques[0]['technique_name']} Pattern"
    elif detections:
        display_name = f"{detections[0]['rule_name']} Alert"
    else:
        display_name = "Standard Telemetry Analysis"
        
    readable_date = file_name.split('_')[0] if '_' in file_name else "RECENT"

    # Merge with persistent metadata
    meta = load_metadata().get(file_name, {})
    
    return {
        "incident_id": file_name, "display_name": display_name, "readable_date": readable_date,
        "detections": detections, "root_causes": root_causes, "severity": severity,
        "event_count": len(events), "events": events,
        "techniques": techniques, "risk": risk,
        "strategic_summary": summary,
        "timeline": dict(sorted(timeline.items())),
        "status": meta.get("status", "NEW"),
        "notes": meta.get("notes", []),
        "analyst": meta.get("analyst", "UNASSIGNED")
    }

def load_all_incidents():
    out = []
    for f in sorted(os.listdir(DATA_DIR)):
        if os.path.splitext(f)[1].lower() in SUPPORTED_EXT:
            out.append(analyze_incident(f))
    return out

# ─── Time Period Filter Engine ─────────────────────────────────────────────────────
# Maps period string → number of days (None = show all)
PERIOD_MAP = {
    '1h':  1/24,
    '24h': 1,
    '7d':  7,
    '30d': 30,
    '90d': 90,
    'all': None
}

PERIOD_LABELS = {
    '1h':  'Last 1 Hour',
    '24h': 'Last 24 Hours',
    '7d':  'Last 7 Days',
    '30d': 'Last 30 Days',
    '90d': 'Last 90 Days',
    'all': 'All Time'
}

def filter_incidents_by_period(incidents: list, period: str) -> list:
    """
    Filters incidents (and their events) relative to the NEWEST event timestamp
    in the entire dataset. This correctly handles historical log data where
    events predate the current wall-clock time.
    """
    import datetime
    days = PERIOD_MAP.get(period)
    if days is None:
        return incidents  # 'all' — no filtering

    # Find the most recent timestamp across ALL events in ALL incidents
    max_ts = None
    for inc in incidents:
        for e in inc.get('events', []):
            ts = e.get('timestamp')
            if ts and (max_ts is None or ts > max_ts):
                max_ts = ts

    if max_ts is None:
        return incidents  # No timestamps found, return all

    cutoff = max_ts - datetime.timedelta(days=days)

    filtered = []
    for inc in incidents:
        period_events = [e for e in inc.get('events', []) if e.get('timestamp') and e['timestamp'] >= cutoff]
        if not period_events:
            continue
        # Rebuild the incident with only period-relevant events
        period_detections = [d for d in inc.get('detections', []) if d.get('event', {}).get('timestamp') and d['event']['timestamp'] >= cutoff]
        cloned = dict(inc)
        cloned['events'] = period_events
        cloned['event_count'] = len(period_events)
        cloned['detections'] = period_detections
        filtered.append(cloned)
    return filtered

def reload_engine():
    global yaml_engine, pipeline
    yaml_engine = get_engine()
    pipeline    = IncidentPipeline(engines=[yaml_engine])


# ─── Auth Middleware ─────────────────────────
LEVEL_MAP = {"L1": 1, "L2": 2, "L3": 3}

def login_required(f):
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            # If we're in the middle of MFA, don't flash 'access denied' yet
            if 'pre_auth_user' in session:
                return redirect(url_for('mfa_verify'))
            flash("ACCESS_DENIED: Analyst credentials required.", "error")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def level_required(min_level):
    def decorator(f):
        @functools.wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user' not in session:
                return redirect(url_for('login'))
            
            user_level = LEVEL_MAP.get(session.get('access_level', 'L1'), 1)
            req_level = LEVEL_MAP.get(min_level, min_level if isinstance(min_level, int) else 1)
            
            if user_level < req_level:
                flash(f"CRITICAL_ALERT: Clearance Failure. This zone is restricted to Level {req_level}+.", "error")
                return redirect(url_for('profile'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator


# ─── Upload Route ────────────────────────────
@app.route("/upload", methods=["POST"])
@login_required
@level_required("L2")
def upload_report():
    if "file" not in request.files:
        flash("No file part in the request.", "danger")
        return redirect(url_for("index"))
    
    file = request.files["file"]
    if file.filename == "":
        flash("No selected file.", "danger")
        return redirect(url_for("index"))
        
    filename = secure_filename(file.filename)
    
    # Run the malware/DDE scanner
    scan_result = scan_file_for_malware(filename, file.stream)
    
    if scan_result["safe"]:
        save_path = os.path.join(DATA_DIR, filename)
        file.save(save_path)
        log_audit_event("OPERATIONAL", f"INGESTION_SUCCESS: Telemetry file {filename} scanned and saved.", target=filename)
        flash(f"File {filename} successfully uploaded and passed malware scan.", "success")
    else:
        log_audit_event("SECURITY", f"MALWARE_BLOCKED: {filename} failed heuristic scan. [{scan_result['reason']}]", target=filename)
        flash(f"Upload Rejected: {scan_result['reason']}", "danger")
        
    return redirect(url_for("index"))


# ─── HTML Routes ─────────────────────────────
@app.route("/")
def home():
    if 'user' in session:
        # Avoid redirect loop for non-admins
        if session.get('role') in ['Admin', 'Lead']:
            return redirect(url_for('index'))
        return redirect(url_for('profile'))
    return render_template("home.html")

@app.route("/profile")
@login_required
def profile():
    return render_template("profile.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        success, user = verify_user(username, password)
        if success:
            # Phase 1: Pre-Authentication — generate OTP
            import random, time
            otp = str(random.randint(100000, 999999))
            analyst_email = user.get('email', '').strip()

            if not analyst_email:
                flash("MFA_ERROR: No email address on record. Contact your administrator.", "error")
                return render_template("login.html")

            OTP_VALIDITY_SECONDS = 300  # 5 minutes
            session['pre_auth_user'] = {
                'username': username,
                'full_name': user.get('full_name'),
                'role': user.get('role'),
                'access_level': user.get('access_level'),
                'email': analyst_email,
                'otp': otp,
                'otp_expiry': time.time() + OTP_VALIDITY_SECONDS
            }

            # Send OTP via email — never expose it on screen
            sent = send_otp_email(analyst_email, otp, user.get('full_name', username))
            if sent:
                # Mask the email for the flash message (e.g. j***@gmail.com)
                parts = analyst_email.split('@')
                masked = parts[0][:1] + '***@' + parts[1] if len(parts) == 2 else '***'
                flash(f"MFA_SIGNAL: Verification code sent to {masked}", "info")
            else:
                flash("MFA_WARNING: Could not send email. Check server logs or email_config.py.", "warning")

            return redirect(url_for('mfa_verify'))
        else:
            flash("INVALID_TOKEN: Check your credentials.", "error")
    return render_template("login.html")

@app.route("/mfa", methods=["GET", "POST"])
def mfa_verify():
    if 'pre_auth_user' not in session:
        return redirect(url_for('login'))
    
    if request.method == "POST":
        import time
        code = request.form.get("otp_code")
        pre = session['pre_auth_user']

        # ── Expiry check ──────────────────────────────────────────────────────
        if time.time() > pre.get('otp_expiry', 0):
            log_audit_event("ACCESS", f"MFA_EXPIRED: Token window elapsed for {pre['username']}.")
            session.pop('pre_auth_user')
            flash("MFA_EXPIRED: Your verification code has expired. Please log in again.", "error")
            return redirect(url_for('login'))

        if code == pre['otp']:
            # Phase 2: Full session establishment
            session['user'] = pre['username']
            session['full_name'] = pre['full_name']
            session['role'] = pre['role']
            session['access_level'] = pre['access_level']
            session.pop('pre_auth_user')
            log_audit_event("ACCESS", f"MFA_SUCCESS: Session established for {pre['username']}.")
            flash(f"WELCOME_ANALYST: [{pre['username']}] Session established.", "success")
            return redirect(url_for('index'))
        else:
            log_audit_event("ACCESS", f"MFA_FAILURE: Invalid token attempt for {pre['username']}.")
            flash("MFA_ERROR: Authentication token mismatch.", "error")

    return render_template("mfa.html")

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        name = request.form.get("full_name")
        org = request.form.get("organization")
        role = request.form.get("role")
        access = request.form.get("access_level")
        email = request.form.get("email", "").strip()

        if not email or '@' not in email:
            flash("REQUEST_FAILED: A valid email address is required for MFA verification.", "error")
            return render_template("signup.html")

        # Security: Force new signups to 'Intern' role and 'L1' access 
        # unless being provisioned by an existing L3 Admin.
        is_privileged = session.get('access_level') == 'L3'
        assigned_role = (role if role else "Intern") if is_privileged else "Intern"
        assigned_access = (access if access else "L1") if is_privileged else "L1"

        success, msg = add_user(username, password, name, org, assigned_role, assigned_access, email=email)
        if success:
            notif = f"Analyst {username} provisioned as {assigned_role}" if is_privileged else f"Analyst {username} registered for Level 1 Clearance."
            flash(f"CLEARANCE_ESTABLISHED: {notif}", "success")
            return redirect(url_for('login'))
        else:
            flash(f"REQUEST_FAILED: {msg}", "error")
    return render_template("signup.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("SESSION_TERMINATED: Logged out successfully.", "info")
    return redirect(url_for('home'))

@app.route("/dashboard")
@login_required
@level_required("L1")
def index():
    period     = request.args.get("period", "all")
    sev_filter = request.args.get("severity", "")

    all_incidents = load_all_incidents()
    incidents     = filter_incidents_by_period(all_incidents, period)
    filtered      = [i for i in incidents if not sev_filter or i["severity"]["overall"] == sev_filter]
    stats         = compute_global_stats(incidents)

    # Generate 'Pulse Feed': Flatten detections from period-filtered incidents
    pulse = []
    for inc in incidents:
        for d in inc.get("detections", []):
            pulse.append({
                "time": d["event"]["timestamp"],
                "rule": d["rule_name"],
                "severity": d["severity"],
                "asset": d["event"]["device_role"],
                "file": inc["incident_id"]
            })
    pulse = sorted([p for p in pulse if p["time"]], key=lambda x: x["time"], reverse=True)[:12]

    return render_template("index.html",
        incidents=filtered, all_incidents=incidents,
        stats=stats, sev_filter=sev_filter, pulse=pulse,
        period=period, period_label=PERIOD_LABELS.get(period, 'All Time')
    )

@app.route("/incident/<path:incident_id>")
@login_required
@level_required("L1")
def incident_view(incident_id):
    return render_template("incident.html", incident=analyze_incident(incident_id))

@app.route("/analytics")
@login_required
@level_required("L1")
def analytics():
    period    = request.args.get("period", "all")
    all_incs  = load_all_incidents()
    incidents = filter_incidents_by_period(all_incs, period)
    return render_template("analytics.html",
        stats=compute_global_stats(incidents),
        incidents=incidents,
        period=period,
        period_label=PERIOD_LABELS.get(period, 'All Time')
    )

# ─── Case Management Routes ─────────────────
@app.route("/incident/status/<path:incident_id>", methods=["POST"])
@login_required
@level_required("L2")
def update_incident_status(incident_id):
    new_status = request.form.get("status", "NEW")
    meta = load_metadata()
    if incident_id not in meta: meta[incident_id] = {"status": "NEW", "notes": []}
    
    meta[incident_id]["status"] = new_status
    meta[incident_id]["analyst"] = session.get("user")
    
    # Auto-log the status change
    note = f"Status manually transitioned to {new_status} by analyst."
    import datetime
    full_note = {
        "text": note,
        "analyst": session.get("user"),
        "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    meta[incident_id]["notes"].insert(0, full_note)
    
    save_metadata(meta)
    log_audit_event("OPERATIONAL", f"CASE_STATUS_TRANSITION: {incident_id} moved to {new_status}.", target=incident_id)
    flash(f"INCIDENT_LIFECYCLE: Status updated to {new_status}.", "success")
    return redirect(url_for("incident_view", incident_id=incident_id))

@app.route("/incident/note/<path:incident_id>", methods=["POST"])
@login_required
@level_required("L2")
def add_incident_note(incident_id):
    note_text = request.form.get("note", "").strip()
    if not note_text: return redirect(url_for("incident_view", incident_id=incident_id))
    
    meta = load_metadata()
    if incident_id not in meta: meta[incident_id] = {"status": "NEW", "notes": []}
    
    import datetime
    note_entry = {
        "text": note_text,
        "analyst": session.get("user"),
        "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    meta[incident_id]["notes"].insert(0, note_entry)
    save_metadata(meta)
    log_audit_event("OPERATIONAL", f"CASE_NOTE_ADDED: New investigation entry for {incident_id}.", target=incident_id)
    flash("OPERATIONAL_LOG: Tactical note recorded.", "success")
    return redirect(url_for("incident_view", incident_id=incident_id))

# ─── Asset Registry Routes ───────────────────
@app.route("/assets")
@login_required
@level_required("L1")
def list_assets():
    assets = discover_assets()
    return render_template("assets.html", assets=assets.values())

@app.route("/api/assets/update", methods=["POST"])
@login_required
@level_required("L2")
def update_asset():
    asset_id = request.form.get("asset_id")
    asst_type = request.form.get("type")
    importance = request.form.get("importance")
    
    assets = load_assets()
    if asset_id in assets:
        assets[asset_id]["type"] = asst_type
        assets[asset_id]["importance"] = importance
        save_assets(assets)
        log_audit_event("OPERATIONAL", f"ASSET_METADATA_SYNC: Node {asset_id} updated (Type: {asst_type}, Priority: {importance}).", target=asset_id)
        flash(f"ASSET_UPDATE: Node {asset_id} metadata synchronized.", "success")
    return redirect(url_for("list_assets"))

@app.route("/rules")
@login_required
@level_required("L3")
def list_rules():
    rules = list(mongo.db.rules.find({}))
    for r in rules: r.pop("_id", None)
    auth_ips = sorted(load_authorized_ips())
    return render_template("rules.html", rules=rules, auth_ips=auth_ips)

@app.route("/network-map")
@login_required
@level_required("L1")
def network_map():
    return render_template("network_map.html")


# ─── Rule CRUD ───────────────────────────────
@app.route("/rules/create", methods=["POST"])
@login_required
@level_required("L3")
def create_rule():
    # Fetch existing IDs from Mongo
    existing_rules = list(mongo.db.rules.find({}, {"id": 1}))
    existing_ids = [r["id"] for r in existing_rules]
    
    nums = [int(i.split("-")[-1]) for i in existing_ids if i.split("-")[-1].isdigit()]
    next_num = max(nums) + 1 if nums else 1
    new_id = f"OT-DET-{next_num:03d}"

    # Build conditions from form
    conditions = {}
    action = request.form.get("cond_action", "").strip()
    if action: conditions["action"] = action
    device = request.form.get("cond_device", "").strip()
    if device: conditions["device_role"] = device
    if request.form.get("cond_unauth"): conditions["unauthorized_src"] = True
    threshold = request.form.get("cond_threshold", "").strip()
    if threshold.isdigit(): conditions["threshold"] = int(threshold)
    if request.form.get("cond_offhours"): conditions["off_hours"] = True

    new_rule = {
        "id":          new_id,
        "name":        request.form.get("name", "Unnamed Rule").strip(),
        "version":     "1.0",
        "status":      "enabled",
        "description": request.form.get("description", "").strip(),
        "conditions":  conditions,
        "severity":    request.form.get("severity", "MEDIUM"),
        "root_cause":  request.form.get("root_cause", "").strip(),
    }

    mongo.db.rules.insert_one(new_rule)
    reload_engine()
    log_audit_event("SECURITY", f"RULE_CREATION: New detector {new_id} provisioned.", target=new_id)
    flash(f"Rule {new_id} created successfully.", "success")
    return redirect(url_for("list_rules"))


@app.route("/rules/toggle/<rule_id>")
@login_required
@level_required("L3")
def toggle_rule(rule_id):
    rule = mongo.db.rules.find_one({"id": rule_id})
    if rule:
        new_status = "disabled" if rule.get("status") == "enabled" else "enabled"
        mongo.db.rules.update_one({"id": rule_id}, {"$set": {"status": new_status}})
        state = "DISABLED" if new_status == "disabled" else "ENABLED"
        log_audit_event("SECURITY", f"RULE_STATUS_CHANGE: Detector {rule_id} marked as {state}.", target=rule_id)
        flash(f"Rule {rule_id} {state}.", "info")
    
    reload_engine()
    return redirect(url_for("list_rules"))


@app.route("/rules/delete/<rule_id>")
@login_required
@level_required("L3")
def delete_rule(rule_id):
    mongo.db.rules.delete_one({"id": rule_id})
    reload_engine()
    log_audit_event("SECURITY", f"RULE_DELETION: Detector {rule_id} removed from registry.", target=rule_id)
    flash(f"Rule {rule_id} deleted.", "warning")
    return redirect(url_for("list_rules"))


# ─── Authorized IPs ──────────────────────────
@app.route("/rules/ip/add", methods=["POST"])
@login_required
@level_required("L3")
def add_ip():
    ip = request.form.get("ip", "").strip()
    if ip:
        ips = load_authorized_ips()
        ips.add(ip)
        save_authorized_ips(ips)
        reload_engine()
        log_audit_event("SECURITY", f"IP_WHITELIST_ADD: {ip} marked as authorized source.", target=ip)
        flash(f"IP {ip} added to authorized sources.", "success")
    return redirect(url_for("list_rules"))

@app.route("/rules/ip/remove/<path:ip>")
@login_required
@level_required("L3")
def remove_ip(ip):
    ips = load_authorized_ips()
    ips.discard(ip)
    save_authorized_ips(ips)
    reload_engine()
    log_audit_event("SECURITY", f"IP_WHITELIST_REMOVE: {ip} clearance revoked.", target=ip)
    flash(f"IP {ip} removed from authorized sources.", "warning")
    return redirect(url_for("list_rules"))

@app.route("/audit-log")
@login_required
@level_required("L3")
def audit_log():
    logs = load_audit_log()
    return render_template("audit_log.html", logs=logs)

@app.route("/executive")
@login_required
@level_required("L1")
def executive_hub():
    period    = request.args.get("period", "all")
    all_incs  = load_all_incidents()
    incidents = filter_incidents_by_period(all_incs, period)
    gov_stats    = compute_governance_stats(incidents)
    global_stats = compute_global_stats(incidents)
    log_audit_event("OPERATIONAL", "REPORTS: Executive Exposure Summary generated.")
    return render_template("executive.html",
        gov=gov_stats, stats=global_stats,
        period=period,
        period_label=PERIOD_LABELS.get(period, 'All Time')
    )


# ─── REST API ────────────────────────────────
@app.route("/api/incidents")
def api_incidents():
    period = request.args.get("period", "all")
    all_incs = load_all_incidents()
    filtered = filter_incidents_by_period(all_incs, period)
    return jsonify(filtered)

@app.route("/api/stats")
@login_required
@level_required("L1")
def api_stats():
    period = request.args.get("period", "all")
    all_incs = load_all_incidents()
    incidents = filter_incidents_by_period(all_incs, period)
    stats = compute_global_stats(incidents)
    return jsonify(stats)

@app.route("/api/rules")
def api_rules():
    with open(RULE_FILE) as f:
        rules = yaml.safe_load(f)["rules"]
    return jsonify(rules)

@app.route("/api/network-data")
def api_network_data():
    incidents = load_all_incidents()
    nodes = {}
    links = []
    
    def add_node(id, type, label=None):
        if id not in nodes:
            nodes[id] = {"id": id, "type": type, "label": label or id, "val": 1}
        else:
            nodes[id]["val"] += 1
            
    for inc in incidents:
        for ev in inc["events"]:
            src = ev.get("src_ip", "UNKNOWN")
            dst = ev.get("device_role", "UNKNOWN")
            if not src or not dst: continue
            
            add_node(src, "user")
            add_node(dst, "asset")
            
            # Create unique link key or just append
            links.append({"source": src, "target": dst, "value": 1})
            
    # Deduplicate links and aggregate values
    agg_links = {}
    for l in links:
        key = f"{l['source']}->{l['target']}"
        if key not in agg_links:
            agg_links[key] = {"source": l["source"], "target": l["target"], "value": 1}
        else:
            agg_links[key]["value"] += 1
            
    # Enrich nodes with risk metadata
    meta = load_metadata()
    assets_data = load_assets()
    
    import random
    enriched_nodes = []
    for node_id, node in nodes.items():
        # Defaults
        node["risk_score"] = 0
        node["incident_count"] = 0
        node["status"] = "ACTIVE"
        
        # Segment Intelligence (Kentik Radial)
        # 0: Internet (Outermost), 1: DMZ (Middle), 2: Internal (Center)
        if node_id.startswith("10."): node["segment_id"] = 2
        elif node_id.startswith("172."): node["segment_id"] = 1
        else: node["segment_id"] = 0
        
        # Traffic Pulse (Sidebar Sparkline)
        node["traffic_history"] = [random.randint(5, 100) for _ in range(10)]
        
        # Asset Data Enrichment
        if node_id in assets_data:
            a = assets_data[node_id]
            node["risk_score"] = a["risk_score"]
            node["status"] = a["status"]
            node["label"] = a["name"]
            
        # Count related incidents
        node["incident_count"] = len([id for id, m in meta.items() if node_id in id])
        
        # Risk weighting
        if node["risk_score"] > 75: node["risk_label"] = "CRITICAL"
        elif node["risk_score"] > 40: node["risk_label"] = "HIGH"
        else: node["risk_label"] = "NONE"
        
        enriched_nodes.append(node)
            
    return jsonify({
        "nodes": enriched_nodes,
        "links": list(agg_links.values())
    })


# ─── Exports ─────────────────────────────────
@app.route("/export/csv/<path:incident_id>")
@login_required
@level_required("L2")
def export_csv(incident_id):
    inc = analyze_incident(incident_id)
    si  = io.StringIO()
    w   = csv.writer(si)
    w.writerow(["Rule ID","Rule Name","Severity","Source IP","Action","Device","Timestamp","Off-Hours","Description"])
    for d in inc["detections"]:
        ev = d["event"]
        w.writerow([d["rule_id"], d["rule_name"], d["severity"], ev["src_ip"], ev["action"],
                    ev["device_role"], ev["timestamp"].strftime("%Y-%m-%d %H:%M") if ev["timestamp"] else "",
                    "Yes" if ev["off_hours"] else "No", d["description"]])
    log_audit_event("OPERATIONAL", f"DATA_EXPORT: Incident {incident_id} exported to CSV.", target=incident_id)
    return Response(si.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment;filename=detections_{incident_id}.csv"})

@app.route("/export/json/<path:incident_id>")
@login_required
@level_required("L2")
def export_json(incident_id):
    inc = analyze_incident(incident_id)
    payload = {
        "incident_id": inc["incident_id"], "risk": inc["risk"],
        "severity": inc["severity"], "root_causes": inc["root_causes"],
        "techniques": inc["techniques"],
        "detections": [{"rule_id": d["rule_id"], "rule_name": d["rule_name"],
                        "severity": d["severity"], "src_ip": d["event"]["src_ip"],
                        "action": d["event"]["action"], "device": d["event"]["device_role"],
                        "off_hours": d["event"]["off_hours"]} for d in inc["detections"]]
    }
    log_audit_event("OPERATIONAL", f"DATA_EXPORT: Incident {incident_id} exported to JSON.", target=incident_id)
    return Response(json.dumps(payload, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment;filename=incident_{incident_id}.json"})

@app.route("/debug")
def debug():
    files = os.listdir(DATA_DIR) if os.path.isdir(DATA_DIR) else "NOT FOUND"
    return f"<pre>{json.dumps({'BASE_DIR': BASE_DIR, 'DATA_DIR': DATA_DIR, 'files': files}, indent=2)}</pre>"

if __name__ == "__main__":
    app.run(debug=True)