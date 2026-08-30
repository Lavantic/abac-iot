import os
from flask import Flask, request, jsonify, render_template, session, redirect, url_for
import sqlite3
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "abac.db")
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")

# Explicitly bind template folder to prevent 404 template lookup errors
app = Flask(__name__, template_folder=TEMPLATE_DIR)
app.secret_key = "abac_iot_secure_session_key"  # Required for managing login sessions

# Map security labels to numeric weights for attribute comparison
SECURITY_LABELS = {
    "Low": 1,
    "Medium": 3,
    "High": 5
}

@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "service": "ABAC Policy Decision Point (PDP)",
        "status": "running",
        "endpoints": {
            "authorize": "POST /authorize",
            "dashboard": "GET /dashboard",
            "login": "GET/POST /login",
            "logout": "GET/POST /logout",
            "register_device": "POST /register/device",
            "register_subject": "POST /register/subject"
        }
    }), 200

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        user_id = request.form.get("user_id")
        
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute("SELECT user_id, role, clearance_level FROM subjects WHERE user_id = ? AND role = 'Admin'", (user_id,))
        admin = cur.fetchone()
        
        if admin:
            session["user_id"] = admin[0]
            session["role"] = admin[1]
            login_time = datetime.now().isoformat()
            session["login_time"] = login_time
            
            # Log admin login event
            cur.execute(
                "INSERT INTO admin_audit_trail (admin_id, login_time, action_performed, target_entity, timestamp) VALUES (?, ?, ?, ?, ?)",
                (admin[0], login_time, "LOGIN", "Admin Portal", login_time)
            )
            conn.commit()
            conn.close()
            return redirect(url_for("dashboard"))
        else:
            conn.close()
            error = "Access Denied: Invalid Admin User ID or insufficient privileges."
            
    return render_template("login.html", error=error)

@app.route("/logout")
def logout():
    if "user_id" in session:
        admin_id = session.get("user_id")
        logout_time = datetime.now().isoformat()
        
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO admin_audit_trail (admin_id, login_time, logout_time, action_performed, target_entity, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
            (admin_id, session.get("login_time"), logout_time, "LOGOUT", "Admin Portal", logout_time)
        )
        conn.commit()
        conn.close()
        
    session.clear()
    return redirect(url_for("login"))
@app.route("/dashboard", methods=["GET"])
def dashboard():
    if "user_id" not in session or session.get("role") != "Admin":
        return redirect(url_for("login"))

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    
    # Fetch audit logs
    cur.execute("SELECT log_id, timestamp, subject_id, resource_id, operation, decision, reason FROM audit_log ORDER BY log_id DESC LIMIT 20")
    logs = cur.fetchall()
    
    # Fetch registered devices/resources
    cur.execute("SELECT device_id, device_type, security_label, location FROM resources")
    resources = cur.fetchall()
    
    # Fetch registered subjects
    cur.execute("SELECT user_id, role, clearance_level FROM subjects")
    subjects = cur.fetchall()
    
    # Fetch admin session & accountability trail
    cur.execute("SELECT session_id, admin_id, login_time, logout_time, action_performed, target_entity FROM admin_audit_trail ORDER BY session_id DESC LIMIT 20")
    admin_logs = cur.fetchall()

    conn.close()
    
    return render_template("dashboard.html", logs=logs, resources=resources, subjects=subjects, admin_logs=admin_logs)

@app.route("/authorize", methods=["POST"])
def authorize():
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id")
    device_id = data.get("device_id")
    operation = data.get("operation")

    valid_operations = ["Read", "Write", "Execute", "Configure", "Delete"]

    if not user_id or not device_id or operation not in valid_operations:
        return jsonify({
            "decision": "Deny",
            "reason": "Malformed or incomplete request — missing/invalid required fields"
        })

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # Retrieve subject attributes (Role and Clearance Level)
    cur.execute("SELECT role, clearance_level FROM subjects WHERE user_id=?", (user_id,))
    subject = cur.fetchone()

    # Retrieve resource attributes (Security Label)
    cur.execute("SELECT security_label FROM resources WHERE device_id=?", (device_id,))
    resource = cur.fetchone()

    decision = "Deny"
    reason = "Subject or resource not found"

    if subject and resource:
        role, clearance_level = subject
        security_label = resource[0]
        required_clearance = SECURITY_LABELS.get(security_label, 5)

        # ABAC Evaluation Logic
        if role == "Admin":
            decision = "Permit"
            reason = "Admin role overrides clearance restrictions"
        elif clearance_level >= required_clearance:
            if role == "Maintenance" and operation in ("Read", "Configure", "Write"):
                decision = "Permit"
                reason = f"Clearance ({clearance_level}) meets resource label ({security_label}) and operation allowed for Maintenance."
            elif role == "Guest" and operation == "Read":
                decision = "Permit"
                reason = f"Clearance ({clearance_level}) meets resource label ({security_label}) for Guest Read access."
            else:
                reason = f"Role '{role}' is not permitted to perform operation '{operation}'."
        else:
            reason = f"Insufficient clearance level ({clearance_level}). Required: {required_clearance} ({security_label})."

    # Record the decision in the audit log
    cur.execute(
        "INSERT INTO audit_log (timestamp, subject_id, resource_id, operation, decision, reason) VALUES (?,?,?,?,?,?)",
        (datetime.now().isoformat(), user_id, device_id, operation, decision, reason)
    )
    conn.commit()
    conn.close()

    return jsonify({"decision": decision, "reason": reason})

@app.route("/register/device", methods=["POST"])
def register_device():
    data = request.get_json(silent=True) or {}
    device_id = data.get("device_id")
    device_type = data.get("device_type")
    security_label = data.get("security_label")
    location = data.get("location")

    valid_labels = ["Low", "Medium", "High"]

    if not device_id or not device_type or security_label not in valid_labels or not location:
        return jsonify({
            "status": "error",
            "reason": "Malformed or incomplete request. Required: device_id, device_type, security_label (Low/Medium/High), location."
        }), 400

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    try:
        cur.execute(
            "INSERT INTO resources (device_id, device_type, security_label, location) VALUES (?, ?, ?, ?)",
            (device_id, device_type, security_label, location)
        )
        conn.commit()
        status = "Success"
        reason = f"Device '{device_id}' registered successfully."
    except sqlite3.IntegrityError:
        status = "Error"
        reason = f"Device ID '{device_id}' already exists."
    finally:
        conn.close()

    status_code = 200 if status == "Success" else 400
    return jsonify({"status": status, "reason": reason}), status_code

@app.route("/device/update", methods=["POST"])
def update_device():
    if "user_id" not in session or session.get("role") != "Admin":
        return jsonify({"status": "Error", "reason": "Unauthorized"}), 403

    admin_id = session.get("user_id")
    data = request.get_json(silent=True) or {}
    device_id = data.get("device_id")
    device_type = data.get("device_type")
    security_label = data.get("security_label")
    location = data.get("location")

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    try:
        cur.execute(
            "UPDATE resources SET device_type=?, security_label=?, location=? WHERE device_id=?",
            (device_type, security_label, location, device_id)
        )
        # Track action in admin audit trail
        action_desc = f"Updated device {device_id} (Type: {device_type}, Label: {security_label}, Loc: {location})"
        cur.execute(
            "INSERT INTO admin_audit_trail (admin_id, login_time, action_performed, target_entity, timestamp) VALUES (?, ?, ?, ?, ?)",
            (admin_id, session.get("login_time"), action_desc, f"Device:{device_id}", datetime.now().isoformat())
        )
        conn.commit()
        success = cur.rowcount > 0
    except Exception as e:
        success = False
    finally:
        conn.close()

    if success:
        return jsonify({"status": "Success", "reason": f"Device {device_id} updated successfully."})
    return jsonify({"status": "Error", "reason": "Device update failed."}), 400

@app.route("/device/delete/<device_id>", methods=["POST", "DELETE"])
def delete_device(device_id):
    if "user_id" not in session or session.get("role") != "Admin":
        return jsonify({"status": "Error", "reason": "Unauthorized"}), 403
    
    admin_id = session.get("user_id")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM resources WHERE device_id = ?", (device_id,))
        # Track action in admin audit trail
        action_desc = f"Deleted device {device_id}"
        cur.execute(
            "INSERT INTO admin_audit_trail (admin_id, login_time, action_performed, target_entity, timestamp) VALUES (?, ?, ?, ?, ?)",
            (admin_id, session.get("login_time"), action_desc, f"Device:{device_id}", datetime.now().isoformat())
        )
        conn.commit()
        success = cur.rowcount > 0
    except Exception as e:
        success = False
    finally:
        conn.close()
        
    if success:
        return jsonify({"status": "Success", "reason": f"Device {device_id} removed."})
    return jsonify({"status": "Error", "reason": "Device not found or could not be deleted."}), 404

@app.route("/register/subject", methods=["POST"])
def register_subject():
    if "user_id" not in session or session.get("role") != "Admin":
        return jsonify({"status": "Error", "reason": "Unauthorized"}), 403

    data = request.get_json(silent=True) or {}
    admin_id = session.get("user_id")
    user_id = data.get("user_id")
    role = data.get("role")
    clearance_level = data.get("clearance_level")

    if not user_id or not role or clearance_level is None:
        return jsonify({
            "status": "error",
            "reason": "Malformed or incomplete request. Required: user_id, role, clearance_level."
        }), 400

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    try:
        cur.execute(
            "INSERT INTO subjects (user_id, role, clearance_level) VALUES (?, ?, ?)",
            (user_id, role, clearance_level)
        )
        
        # Track creation in admin audit trail
        action_desc = f"Created new user account '{user_id}' (Role: {role}, Clearance: {clearance_level})"
        cur.execute(
            "INSERT INTO admin_audit_trail (admin_id, login_time, action_performed, target_entity, timestamp) VALUES (?, ?, ?, ?, ?)",
            (admin_id, session.get("login_time"), action_desc, f"Subject:{user_id}", datetime.now().isoformat())
        )
        
        conn.commit()
        status = "Success"
        reason = f"Subject '{user_id}' registered successfully by {admin_id}."
    except sqlite3.IntegrityError:
        status = "Error"
        reason = f"Subject ID '{user_id}' already exists."
    finally:
        conn.close()

    status_code = 200 if status == "Success" else 400
    return jsonify({"status": status, "reason": reason}), status_code


@app.route("/subject/update", methods=["POST"])
def update_subject():
    if "user_id" not in session or session.get("role") != "Admin":
        return jsonify({"status": "Error", "reason": "Unauthorized"}), 403

    data = request.get_json(silent=True) or {}
    admin_id = session.get("user_id")
    user_id = data.get("user_id")
    role = data.get("role")
    clearance_level = data.get("clearance_level")

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    try:
        cur.execute(
            "UPDATE subjects SET role=?, clearance_level=? WHERE user_id=?",
            (role, clearance_level, user_id)
        )
        
        # Track update in admin audit trail
        action_desc = f"Updated user '{user_id}' attributes (Role: {role}, Clearance: {clearance_level})"
        cur.execute(
            "INSERT INTO admin_audit_trail (admin_id, login_time, action_performed, target_entity, timestamp) VALUES (?, ?, ?, ?, ?)",
            (admin_id, session.get("login_time"), action_desc, f"Subject:{user_id}", datetime.now().isoformat())
        )
        
        conn.commit()
        success = cur.rowcount > 0
    except Exception as e:
        success = False
    finally:
        conn.close()

    if success:
        return jsonify({"status": "Success", "reason": f"Subject {user_id} updated by {admin_id}."})
    return jsonify({"status": "Error", "reason": "Subject update failed."}), 400


@app.route("/subject/delete/<user_id>", methods=["POST", "DELETE"])
def delete_subject(user_id):
    if "user_id" not in session or session.get("role") != "Admin":
        return jsonify({"status": "Error", "reason": "Unauthorized"}), 403

    admin_id = session.get("user_id")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM subjects WHERE user_id = ?", (user_id,))
        
        # Track deletion in admin audit trail
        action_desc = f"Deleted user account '{user_id}'"
        cur.execute(
            "INSERT INTO admin_audit_trail (admin_id, login_time, action_performed, target_entity, timestamp) VALUES (?, ?, ?, ?, ?)",
            (admin_id, session.get("login_time"), action_desc, f"Subject:{user_id}", datetime.now().isoformat())
        )
        
        conn.commit()
        success = cur.rowcount > 0
    except Exception as e:
        success = False
    finally:
        conn.close()
        
    if success:
        return jsonify({"status": "Success", "reason": f"Subject {user_id} removed by {admin_id}."})
    return jsonify({"status": "Error", "reason": "Subject not found."}), 404



def init_admin_audit_table():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS admin_audit_trail (
            session_id INTEGER PRIMARY KEY AUTOINCREMENT,
            admin_id TEXT,
            login_time TEXT,
            logout_time TEXT,
            action_performed TEXT,
            target_entity TEXT,
            timestamp TEXT
        )
    """)
    conn.commit()
    conn.close()

# Call this right after setting up your DB path
init_admin_audit_table()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)