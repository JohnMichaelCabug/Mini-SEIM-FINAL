from flask import Flask, render_template, request, redirect, url_for, session, jsonify
import time
import os

app = Flask(__name__)
app.secret_key = "secretkey123"

LOG_FILE = "logs.txt"
BLOCKED_FILE = "blocked_ips.txt"

# ── Credentials ──
USERS = {
    "admin": "1234",
    "user": "password"
}

# Fake Google accounts (honeypot)
GOOGLE_USERS = {
    "admin@gmail.com": "admin123",
    "user@gmail.com": "pass1234",
}

FAILED_ATTEMPTS = {}
GOOGLE_ATTEMPTS = {}

THREATS = [
    "FAILED LOGIN",
    "ATTACK",
    "GOOGLE FAILED LOGIN",
    "GOOGLE BRUTE-FORCE"
]

# ══════════════════════════════════════
# HELPERS
# ══════════════════════════════════════

def load_blocked_ips():
    if not os.path.exists(BLOCKED_FILE):
        open(BLOCKED_FILE, "w").close()

    with open(BLOCKED_FILE, "r") as f:
        return set(line.strip() for line in f if line.strip())


def save_blocked_ip(ip):
    blocked = load_blocked_ips()
    blocked.add(ip)

    with open(BLOCKED_FILE, "w") as f:
        for b in blocked:
            f.write(b + "\n")


def unblock_ip(ip):
    blocked = load_blocked_ips()

    if ip in blocked:
        blocked.remove(ip)

    with open(BLOCKED_FILE, "w") as f:
        for b in blocked:
            f.write(b + "\n")


def is_blocked(ip):
    return ip in load_blocked_ips()


def write_log(event, severity, source, description):
    timestamp = time.strftime('%Y-%m-%d %H:%M:%S')

    log = f"{timestamp}|{event}|{severity}|{source}|{description}\n"

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(log)


def get_logs():
    if not os.path.exists(LOG_FILE):
        open(LOG_FILE, "w", encoding="utf-8").close()

    with open(LOG_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()

    logs = []

    for line in lines[-30:]:
        parts = line.strip().split("|")

        if len(parts) == 5:
            logs.append({
                "timestamp": parts[0],
                "event": parts[1],
                "severity": parts[2],
                "source": parts[3],
                "description": parts[4]
            })

    return logs


def get_alerts(logs):
    blocked = load_blocked_ips()
    alerts = []

    for log in logs:
        if log["event"] in THREATS and log["source"] not in blocked:
            alerts.append(log)

    return alerts


# ══════════════════════════════════════
# HOME
# ══════════════════════════════════════

@app.route("/")
def home():
    if "user" in session:
        return redirect(url_for("dashboard"))

    return render_template("login.html")


# ══════════════════════════════════════
# LOGIN
# ══════════════════════════════════════

@app.route("/login", methods=["POST"])
def login():

    username = request.form["username"]
    password = request.form["password"]
    ip = request.remote_addr

    # Allow localhost even if blocked
    if is_blocked(ip) and ip not in ["127.0.0.1", "::1", "localhost"]:

        write_log(
            "BLOCKED ACCESS",
            "CRITICAL",
            ip,
            f"Blocked IP tried login as '{username}'"
        )

        return render_template(
            "login.html",
            error="⛔ Your IP has been blocked. Access denied."
        )

    # initialize attempts
    if username not in FAILED_ATTEMPTS:
        FAILED_ATTEMPTS[username] = 0

    # success login
    if username in USERS and USERS[username] == password:

        session["user"] = username
        FAILED_ATTEMPTS[username] = 0

        write_log(
            "LOGIN SUCCESS",
            "LOW",
            ip,
            f"'{username}' logged in successfully"
        )

        return redirect(url_for("dashboard"))

    # failed login
    FAILED_ATTEMPTS[username] += 1
    attempts = FAILED_ATTEMPTS[username]

    write_log(
        "FAILED LOGIN",
        "HIGH",
        ip,
        f"'{username}' wrong credentials (attempt #{attempts})"
    )

    # brute force detection
    if attempts >= 3:

        write_log(
            "ATTACK",
            "CRITICAL",
            ip,
            f"Brute-force detected on '{username}'"
        )

        # AUTO BLOCK
        save_blocked_ip(ip)

    return render_template(
        "login.html",
        error=f"Wrong username or password. Attempt #{attempts}"
    )


# ══════════════════════════════════════
# GOOGLE LOGIN
# ══════════════════════════════════════

@app.route("/google")
def google_login_page():

    ip = request.remote_addr

    if is_blocked(ip):
        return render_template("google_login.html", blocked=True)

    return render_template("google_login.html", blocked=False)


@app.route("/google_login", methods=["POST"])
def google_login():

    ip = request.remote_addr

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()

    if is_blocked(ip):

        write_log(
            "BLOCKED ACCESS",
            "CRITICAL",
            ip,
            f"Blocked Google login from '{username}'"
        )

        return render_template(
            "google_login.html",
            blocked=True
        )

    if ip not in GOOGLE_ATTEMPTS:
        GOOGLE_ATTEMPTS[ip] = 0

    # success
    if username in GOOGLE_USERS and GOOGLE_USERS[username] == password:

        GOOGLE_ATTEMPTS[ip] = 0

        write_log(
            "GOOGLE LOGIN SUCCESS",
            "LOW",
            ip,
            f"'{username}' signed in"
        )

        return render_template(
            "google_login.html",
            blocked=False,
            success=True
        )

    # failed
    GOOGLE_ATTEMPTS[ip] += 1
    attempts = GOOGLE_ATTEMPTS[ip]

    write_log(
        "GOOGLE FAILED LOGIN",
        "HIGH",
        ip,
        f"'{username}' wrong Google credentials"
    )

    if attempts >= 3:

        write_log(
            "GOOGLE BRUTE-FORCE",
            "CRITICAL",
            ip,
            f"Google brute-force from {ip}"
        )

        save_blocked_ip(ip)

    return render_template(
        "google_login.html",
        blocked=False,
        error=f"Wrong password. Attempt #{attempts}"
    )


# ══════════════════════════════════════
# DASHBOARD
# ══════════════════════════════════════

@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect(url_for("home"))

    logs = get_logs()
    alerts = get_alerts(logs)

    return render_template(
        "index.html",
        logs=logs,
        alerts=alerts
    )


@app.route("/logs")
def logs_api():

    if "user" not in session:
        return jsonify([])

    return jsonify(get_logs())


@app.route("/alerts")
def alerts_api():

    if "user" not in session:
        return jsonify([])

    logs = get_logs()
    alerts = get_alerts(logs)

    return jsonify(alerts)


# ══════════════════════════════════════
# BLOCK / UNBLOCK
# ══════════════════════════════════════

@app.route("/block_ip", methods=["POST"])
def block_ip():

    if "user" not in session:
        return jsonify({
            "success": False,
            "message": "Not authenticated"
        }), 401

    data = request.get_json()
    ip = data.get("ip", "").strip()

    if not ip:
        return jsonify({
            "success": False,
            "message": "No IP provided"
        })

    save_blocked_ip(ip)

    write_log(
        "IP BLOCKED",
        "CRITICAL",
        ip,
        f"Admin blocked IP {ip}"
    )

    return jsonify({
        "success": True,
        "message": f"{ip} blocked successfully"
    })


@app.route("/unblock_ip", methods=["POST"])
def unblock_ip_route():

    if "user" not in session:
        return jsonify({
            "success": False,
            "message": "Not authenticated"
        }), 401

    data = request.get_json()
    ip = data.get("ip", "").strip()

    if not ip:
        return jsonify({
            "success": False,
            "message": "No IP provided"
        })

    unblock_ip(ip)

    write_log(
        "IP UNBLOCKED",
        "LOW",
        ip,
        f"Admin unblocked IP {ip}"
    )

    return jsonify({
        "success": True,
        "message": f"{ip} unblocked successfully"
    })


@app.route("/blocked_ips")
def blocked_ips_api():

    if "user" not in session:
        return jsonify([])

    return jsonify(list(load_blocked_ips()))


# ══════════════════════════════════════
# LOGOUT
# ══════════════════════════════════════

@app.route("/logout")
def logout():

    session.pop("user", None)

    return redirect(url_for("home"))


# ══════════════════════════════════════
# RUN
# ══════════════════════════════════════

if __name__ == "__main__":

    # clear blocked IPs every restart (for testing)
    open(BLOCKED_FILE, "w").close()

    app.run(debug=True)