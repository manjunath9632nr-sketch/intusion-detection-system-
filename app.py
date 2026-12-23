import csv
import io
import os
import random
import sqlite3
from datetime import datetime
from functools import wraps
from flask import (
    Flask, render_template, request, jsonify,
    redirect, url_for, session, send_file
)
from werkzeug.security import generate_password_hash, check_password_hash
import joblib
import numpy as np
import pandas as pd
from fpdf import FPDF

from model.train_model import train_and_save_model, FEATURES, ATTACK_LABELS
from real_sniffer import RealNetworkMonitor

app = Flask(__name__)
app.secret_key = os.environ.get("SECURENET_SECRET_KEY", "securenet-ids-v3-secret-2026")

DB_PATH = "securenet.db"
MODEL_PATH = "model/ids_model.joblib"
sniffer = RealNetworkMonitor()


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'Analyst',
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            source_mode TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            protocol TEXT NOT NULL,
            src_bytes REAL NOT NULL,
            dst_bytes REAL NOT NULL,
            prediction TEXT NOT NULL,
            is_threat INTEGER NOT NULL,
            confidence REAL NOT NULL,
            severity TEXT NOT NULL,
            incident_status TEXT DEFAULT 'Open',
            notes TEXT DEFAULT '',
            socket_status TEXT DEFAULT 'N/A',
            pid INTEGER DEFAULT 0
        )
    """)
    # Safely migrate older DBs missing socket_status or pid
    cols = [r[1] for r in cur.execute("PRAGMA table_info(detections)").fetchall()]
    if "socket_status" not in cols:
        cur.execute("ALTER TABLE detections ADD COLUMN socket_status TEXT DEFAULT 'N/A'")
    if "pid" not in cols:
        cur.execute("ALTER TABLE detections ADD COLUMN pid INTEGER DEFAULT 0")

    cur.execute("""
        INSERT OR IGNORE INTO users (username, password_hash, role, created_at)
        VALUES (?, ?, ?, ?)
    """, (
        "admin",
        generate_password_hash("admin123"),
        "SOC Admin",
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    ))
    conn.commit()
    conn.close()


def load_or_train_model():
    if not os.path.exists(MODEL_PATH):
        train_and_save_model()
    return joblib.load(MODEL_PATH)


init_db()
artifact = load_or_train_model()
model = artifact["model"]
scaler = artifact["scaler"]
model_accuracy = artifact.get("accuracy", 98.5)


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def classify_flow(
    feature_dict,
    src_ip="127.0.0.1",
    dst_ip="0.0.0.0",
    source_mode="Real Live Monitor",
    socket_status="N/A",
    pid=0,
):
    row = pd.DataFrame([[float(feature_dict.get(f, 0.0)) for f in FEATURES]], columns=FEATURES)
    row_scaled = scaler.transform(row)
    pred_class = int(model.predict(row_scaled)[0])
    probs = model.predict_proba(row_scaled)[0]
    confidence = round(float(np.max(probs)) * 100, 2)

    proto_map = {0: "TCP", 1: "UDP", 2: "ICMP"}
    severity_map = {0: "Low", 1: "Critical", 2: "Medium", 3: "High", 4: "Critical"}

    scan_id = f"SCN-{random.randint(100000, 999999)}"
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    pred_label = ATTACK_LABELS[pred_class]
    is_threat = 1 if pred_class != 0 else 0
    severity = severity_map[pred_class]
    proto_name = proto_map.get(int(feature_dict.get("protocol_type", 0)), "TCP")
    src_bytes = round(float(feature_dict.get("src_bytes", 0)), 2)
    dst_bytes = round(float(feature_dict.get("dst_bytes", 0)), 2)

    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO detections (
            scan_id, timestamp, source_mode, src_ip, dst_ip, protocol,
            src_bytes, dst_bytes, prediction, is_threat, confidence, severity,
            incident_status, socket_status, pid
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_id, ts, source_mode, src_ip, dst_ip, proto_name,
        src_bytes, dst_bytes, pred_label, is_threat, confidence, severity,
        "Open" if is_threat else "Resolved",
        str(socket_status),
        int(pid or 0),
    ))
    row_id = cur.lastrowid
    conn.commit()
    conn.close()

    return {
        "id": row_id,
        "scan_id": scan_id,
        "timestamp": ts,
        "source_mode": source_mode,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": proto_name,
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "prediction": pred_label,
        "is_threat": bool(is_threat),
        "confidence": confidence,
        "severity": severity,
        "incident_status": "Open" if is_threat else "Resolved",
        "socket_status": str(socket_status),
        "pid": int(pid or 0),
    }


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], password):
            session["user"] = user["username"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))
        return render_template("login.html", error="Invalid username or password.")
    return render_template("login.html", error=None)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if len(username) < 3 or len(password) < 4:
            return render_template("register.html", error="Username (min 3 chars) and password (min 4 chars) required.")
        conn = get_db()
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (username, generate_password_hash(password), "Analyst", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            )
            conn.commit()
            conn.close()
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            conn.close()
            return render_template("register.html", error="Username already exists.")
    return render_template("register.html", error=None)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    conn = get_db()
    total_scans = conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0]
    total_threats = conn.execute("SELECT COUNT(*) FROM detections WHERE is_threat = 1").fetchone()[0]
    recent_scans = [dict(r) for r in conn.execute("SELECT * FROM detections ORDER BY id DESC LIMIT 10").fetchall()]
    conn.close()
    return render_template(
        "dashboard.html",
        user=session.get("user"),
        role=session.get("role"),
        model_accuracy=model_accuracy,
        total_scans=total_scans,
        total_threats=total_threats,
        recent_scans=recent_scans,
    )


@app.route("/api/interfaces")
@login_required
def api_interfaces():
    return jsonify(sniffer.get_interfaces())


@app.route("/api/real-monitor/tick")
@login_required
def api_real_monitor_tick():
    iface = request.args.get("interface", "ALL")
    persist = request.args.get("persist", "true").lower() == "true"
    captured = sniffer.capture_real_flows(interface_filter=iface, limit=6)
    classified_flows = []

    for f in captured["flows"]:
        if persist:
            res = classify_flow(
                f["features"],
                src_ip=f"{f['src_ip']}:{f['src_port']}",
                dst_ip=f"{f['dst_ip']}:{f['dst_port']}",
                source_mode=f"Real OS ({iface})",
                socket_status=f["status"],
                pid=f["pid"],
            )
        else:
            row = pd.DataFrame([[f["features"][k] for k in FEATURES]], columns=FEATURES)
            pred_class = int(model.predict(scaler.transform(row))[0])
            conf = round(float(np.max(model.predict_proba(scaler.transform(row))[0])) * 100, 2)
            res = {
                "scan_id": f"LIVE-{random.randint(1000,9999)}",
                "timestamp": captured["timestamp"],
                "src_ip": f"{f['src_ip']}:{f['src_port']}",
                "dst_ip": f"{f['dst_ip']}:{f['dst_port']}",
                "protocol": f["protocol"],
                "src_bytes": f["features"]["src_bytes"],
                "dst_bytes": f["features"]["dst_bytes"],
                "prediction": ATTACK_LABELS[pred_class],
                "is_threat": pred_class != 0,
                "confidence": conf,
                "severity": "Low" if pred_class == 0 else "High",
                "socket_status": f["status"],
                "pid": f["pid"],
            }
        res["tx_rate_bps"] = f["tx_rate_bps"]
        res["rx_rate_bps"] = f["rx_rate_bps"]
        classified_flows.append(res)

    return jsonify({
        "timestamp": captured["timestamp"],
        "total_active_sockets": captured["total_active_sockets"],
        "total_tx_rate_bps": captured["total_tx_rate_bps"],
        "total_rx_rate_bps": captured["total_rx_rate_bps"],
        "flows": classified_flows,
    })


@app.route("/api/detect", methods=["POST"])
@login_required
def api_detect():
    data = request.get_json() or {}
    features = {k: float(data.get(k, 0.0)) for k in FEATURES}
    src_ip = data.get("src_ip", "192.168.1.50")
    dst_ip = data.get("dst_ip", "192.168.1.10")
    result = classify_flow(features, src_ip=src_ip, dst_ip=dst_ip, source_mode="Manual / API")
    return jsonify({"status": "success", "result": result})


@app.route("/api/detect-csv", methods=["POST"])
@login_required
def api_detect_csv():
    if "file" not in request.files:
        return jsonify({"status": "error", "message": "No CSV file uploaded."}), 400
    file = request.files["file"]
    try:
        df = pd.read_csv(file)
        missing = [c for c in FEATURES if c not in df.columns]
        if missing:
            return jsonify({"status": "error", "message": f"Missing required columns: {', '.join(missing)}"}), 400
        results = []
        for _, r in df.head(200).iterrows():
            feat = {k: float(r[k]) for k in FEATURES}
            src_ip = str(r["src_ip"]) if "src_ip" in df.columns else "10.0.0.15"
            dst_ip = str(r["dst_ip"]) if "dst_ip" in df.columns else "192.168.1.10"
            results.append(classify_flow(feat, src_ip=src_ip, dst_ip=dst_ip, source_mode="CSV Batch"))
        return jsonify({"status": "success", "count": len(results), "results": results})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/history")
@login_required
def api_history():
    conn = get_db()
    rows = [dict(r) for r in conn.execute("SELECT * FROM detections ORDER BY id DESC LIMIT 200").fetchall()]
    conn.close()
    return jsonify(rows)


@app.route("/api/analytics")
@login_required
def api_analytics():
    conn = get_db()
    rows = [dict(r) for r in conn.execute("SELECT * FROM detections").fetchall()]
    conn.close()

    by_attack = {}
    by_protocol = {}
    by_severity = {}
    threat_count = 0

    for r in rows:
        p = r["prediction"]
        by_attack[p] = by_attack.get(p, 0) + 1
        pr = r["protocol"]
        by_protocol[pr] = by_protocol.get(pr, 0) + 1
        sv = r["severity"]
        by_severity[sv] = by_severity.get(sv, 0) + 1
        if r["is_threat"]:
            threat_count += 1

    return jsonify({
        "total_records": len(rows),
        "threat_records": threat_count,
        "normal_records": len(rows) - threat_count,
        "by_attack": by_attack,
        "by_protocol": by_protocol,
        "by_severity": by_severity,
    })


@app.route("/api/train", methods=["POST"])
@login_required
def api_train():
    global artifact, model, scaler, model_accuracy
    payload = request.get_json() or {}
    samples = int(payload.get("samples", 6000))
    n_estimators = int(payload.get("n_estimators", 150))
    artifact = train_and_save_model(samples=samples, n_estimators=n_estimators)
    model = artifact["model"]
    scaler = artifact["scaler"]
    model_accuracy = artifact["accuracy"]
    return jsonify({
        "status": "success",
        "accuracy": model_accuracy,
        "samples": samples,
        "n_estimators": n_estimators,
    })


@app.route("/api/incidents")
@login_required
def api_incidents():
    date_filter = request.args.get("date", "").strip()       # YYYY-MM-DD
    time_from = request.args.get("time_from", "").strip()    # HH:MM or HH:MM:SS
    time_to = request.args.get("time_to", "").strip()        # HH:MM or HH:MM:SS
    q = request.args.get("q", "").strip()                    # scan_id, ip, or threat

    query = "SELECT * FROM detections WHERE is_threat = 1"
    params = []

    if date_filter:
        query += " AND substr(timestamp, 1, 10) = ?"
        params.append(date_filter)
    if time_from:
        tf = time_from if len(time_from) == 8 else f"{time_from}:00"
        query += " AND substr(timestamp, 12, 8) >= ?"
        params.append(tf)
    if time_to:
        tt = time_to if len(time_to) == 8 else f"{time_to}:59"
        query += " AND substr(timestamp, 12, 8) <= ?"
        params.append(tt)
    if q:
        like_q = f"%{q}%"
        query += " AND (scan_id LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR prediction LIKE ?)"
        params.extend([like_q, like_q, like_q, like_q])

    query += " ORDER BY id DESC LIMIT 200"

    conn = get_db()
    rows = [dict(r) for r in conn.execute(query, params).fetchall()]
    conn.close()
    return jsonify(rows)


@app.route("/api/incidents/<int:row_id>", methods=["GET"])
@login_required
def api_get_incident(row_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM detections WHERE id = ?", (row_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Incident not found"}), 404
    return jsonify(dict(row))


@app.route("/api/incidents/<int:row_id>", methods=["POST"])
@login_required
def api_update_incident(row_id):
    data = request.get_json() or {}
    conn = get_db()
    existing = conn.execute("SELECT incident_status, notes FROM detections WHERE id = ?", (row_id,)).fetchone()
    if not existing:
        conn.close()
        return jsonify({"error": "Incident not found"}), 404

    status = data.get("incident_status", existing["incident_status"])
    notes = data.get("notes", existing["notes"])
    conn.execute(
        "UPDATE detections SET incident_status = ?, notes = ? WHERE id = ?",
        (status, notes, row_id),
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "updated", "id": row_id, "incident_status": status, "notes": notes})


@app.route("/export/csv")
@login_required
def export_csv():
    conn = get_db()
    rows = conn.execute("SELECT * FROM detections ORDER BY id DESC").fetchall()
    conn.close()

    si = io.StringIO()
    writer = csv.writer(si)
    writer.writerow([
        "ID", "Scan ID", "Timestamp", "Source Mode", "Source IP", "Destination IP",
        "Protocol", "Src Bytes", "Dst Bytes", "Prediction", "Is Threat",
        "Confidence (%)", "Severity", "Incident Status", "Socket State", "PID", "Notes"
    ])
    for r in rows:
        writer.writerow([
            r["id"], r["scan_id"], r["timestamp"], r["source_mode"],
            r["src_ip"], r["dst_ip"], r["protocol"], r["src_bytes"],
            r["dst_bytes"], r["prediction"], r["is_threat"], r["confidence"],
            r["severity"], r["incident_status"], r["socket_status"], r["pid"], r["notes"]
        ])

    mem = io.BytesIO()
    mem.write(si.getvalue().encode("utf-8"))
    mem.seek(0)
    return send_file(
        mem,
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"SecureNet_IDS_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
    )


@app.route("/export/pdf")
@login_required
def export_pdf():
    conn = get_db()
    total_scans = conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0]
    total_threats = conn.execute("SELECT COUNT(*) FROM detections WHERE is_threat = 1").fetchone()[0]
    recent = conn.execute("SELECT * FROM detections ORDER BY id DESC LIMIT 25").fetchall()
    conn.close()

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=12)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "SecureNet IDS - Security & Intrusion Report", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 7, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Model Accuracy: {model_accuracy}%", ln=True)
    pdf.cell(0, 7, f"Total Scans: {total_scans} | Threats Detected: {total_threats}", ln=True)
    pdf.ln(5)

    pdf.set_font("Helvetica", "B", 9)
    pdf.cell(28, 7, "Scan ID", border=1)
    pdf.cell(36, 7, "Source IP", border=1)
    pdf.cell(54, 7, "Classification", border=1)
    pdf.cell(22, 7, "Conf %", border=1)
    pdf.cell(24, 7, "Severity", border=1)
    pdf.cell(26, 7, "Status", border=1, ln=True)

    pdf.set_font("Helvetica", "", 8)
    for r in recent:
        pdf.cell(28, 6, str(r["scan_id"])[:14], border=1)
        pdf.cell(36, 6, str(r["src_ip"])[:21], border=1)
        pdf.cell(54, 6, str(r["prediction"])[:28], border=1)
        pdf.cell(22, 6, f"{r['confidence']}%", border=1)
        pdf.cell(24, 6, str(r["severity"])[:12], border=1)
        pdf.cell(26, 6, str(r["incident_status"])[:14], border=1, ln=True)

    pdf_bytes = bytes(pdf.output())
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"SecureNet_IDS_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
    )


if __name__ == "__main__":
    app.run(debug=False, host="0.0.0.0", port=5000)
