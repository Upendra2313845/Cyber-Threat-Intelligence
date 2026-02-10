from flask import Flask, jsonify, request
from flask_cors import CORS
from flask import session
from scheduler.collector_scheduler import start_scheduler
from data_collector.nvd_collector import fetch_vulnerabilities
from data_processing.cleaner import clean_vulnerability
from analysis.risk_analyzer import analyze_risk
from alerts.alert_manager import generate_alert
from database.db import vulnerabilities_col, alerts_col
from stats.trend_service import (
    high_risk_trend,
    total_cve_trend,
    alert_trend
)

app = Flask(__name__)
CORS(app)
app.secret_key = "cti_super_secret_key"

# start scheduler
start_scheduler()

# -------------------------------------------------
# Health check
# -------------------------------------------------

@app.route("/api/login", methods=["POST"])
def login():
    data = request.json

    # TEMP: hardcoded user (replace later with DB)
    if data["username"] == "admin" and data["password"] == "admin123":
        session["user"] = data["username"]
        return jsonify({"status": "success", "user": data["username"]})

    return jsonify({"status": "failed"}), 401


@app.route("/api/logout", methods=["POST"])
def logout():
    session.pop("user", None)
    return jsonify({"status": "logged_out"})


@app.route("/api/me")
def me():
    if "user" in session:
        return jsonify({"user": session["user"]})
    return jsonify({"user": None})



@app.route("/")
def home():
    return "Cyber Threat Intelligence Backend Running"


# -------------------------------------------------
# Collect CVE data
# -------------------------------------------------
@app.route("/api/collect", methods=["GET"])
def collect_data():
    raw_data = fetch_vulnerabilities(50)
    inserted = 0

    for item in raw_data:
        clean = clean_vulnerability(item)
        clean["risk_level"] = analyze_risk(clean["cvss_score"])

        if vulnerabilities_col.find_one({"cve_id": clean["cve_id"]}):
            continue

        vulnerabilities_col.insert_one(clean)
        inserted += 1

        if clean["risk_level"] == "HIGH":
            alert = generate_alert(clean)
            if alert and not alerts_col.find_one({"cve_id": alert["cve_id"]}):
                alerts_col.insert_one(alert)

    return jsonify({
        "status": "success",
        "inserted": inserted
    })


# -------------------------------------------------
# Get vulnerabilities
# -------------------------------------------------
@app.route("/api/vulnerabilities", methods=["GET"])
def get_vulnerabilities():
    product = request.args.get("product", "all")
    timeline = request.args.get("timeline", "normalized")

    page = int(request.args.get("page", 1))
    limit = int(request.args.get("limit", 20))
    skip = (page - 1) * limit

    date_field = (
        "published_original"
        if timeline == "original"
        else "published_normalized"
    )

    query = {}
    if product.lower() != "all":
        query["product"] = {
            "$regex": f"^{product}$",
            "$options": "i"
        }

    cursor = (
        vulnerabilities_col.find(query, {"_id": 0})
        .sort(date_field, -1)
        .skip(skip)
        .limit(limit)
    )

    data = list(cursor)
    total = vulnerabilities_col.count_documents(query)

    return jsonify({
        "page": page,
        "limit": limit,
        "total": total,
        "data": data
    })


# -------------------------------------------------
# Alerts
# -------------------------------------------------
@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    alerts = list(
        alerts_col.find({}, {"_id": 0})
        .sort("alert_date", -1)
        .limit(5)
    )
    return jsonify(alerts)


# -------------------------------------------------
# Snapshot Statistics
# -------------------------------------------------
@app.route("/api/stats/total", methods=["GET"])
def total_vulnerabilities():
    return jsonify({
        "total_vulnerabilities": vulnerabilities_col.count_documents({})
    })


@app.route("/api/stats/risks", methods=["GET"])
def risk_stats():
    pipeline = [
        {"$group": {"_id": "$risk_level", "count": {"$sum": 1}}}
    ]
    result = vulnerabilities_col.aggregate(pipeline)
    return jsonify({r["_id"]: r["count"] for r in result})


# -------------------------------------------------
# Trend Routes
# -------------------------------------------------
app.add_url_rule(
    "/api/stats/trends/high-risk",
    view_func=high_risk_trend,
    methods=["GET"]
)

app.add_url_rule(
    "/api/stats/trends/total-cves",
    view_func=total_cve_trend,
    methods=["GET"]
)

app.add_url_rule(
    "/api/stats/trends/alerts",
    view_func=alert_trend,
    methods=["GET"]
)


if __name__ == "__main__":
    # ⚠️ IMPORTANT: debug False for scheduler
    app.run(debug=False)
