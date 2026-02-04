from flask_cors import CORS
from flask import Flask, jsonify
from data_collector.nvd_collector import fetch_vulnerabilities
from data_processing.cleaner import clean_vulnerability
from analysis.risk_analyzer import analyze_risk
from alerts.alert_manager import generate_alert
from database.db import vuln_collection, alert_collection
from flask import request
from analysis.scheduler import start_scheduler





app = Flask(__name__)
CORS(app)
start_scheduler()



@app.route("/api/collect", methods=["GET"])
@app.route("/api/collect", methods=["GET"])
def collect_data():
    raw_data = fetch_vulnerabilities(10)

    processed = []
    for item in raw_data:
        clean = clean_vulnerability(item)
        clean["risk_level"] = analyze_risk(clean["cvss_score"])

        result = vuln_collection.insert_one(clean)

        # 🔥 FIX HERE
        clean["_id"] = str(result.inserted_id)

        alert = generate_alert(clean)
        if alert:
            alert_collection.insert_one(alert)

        processed.append(clean)

    return jsonify({
        "status": "success",
        "count": len(processed),
        "data": processed
    })



@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    alerts = list(alert_collection.find({}, {"_id": 0}))
    return jsonify(alerts)


@app.route("/api/stats/risks", methods=["GET"])
def risk_stats():
    pipeline = [
        {"$group": {"_id": "$risk_level", "count": {"$sum": 1}}}
    ]

    result = vuln_collection.aggregate(pipeline)

    stats = {}
    for item in result:
        stats[item["_id"]] = item["count"]

    return jsonify(stats)

@app.route("/api/stats/total", methods=["GET"])
def total_vulnerabilities():
    total = vuln_collection.count_documents({})
    return jsonify({"total_vulnerabilities": total})

@app.route("/api/stats/latest-alerts", methods=["GET"])
def latest_alerts():
    alerts = list(
        alert_collection.find({}, {"_id": 0})
        .sort("_id", -1)
        .limit(5)
    )
    return jsonify(alerts)



@app.route("/api/vulnerabilities", methods=["GET"])
def get_vulnerabilities():
    product = request.args.get("product")

    query = {}

    if product:
        keywords = {
            "windows": ["windows", "microsoft", "win32", "edge"],
            "android": ["android", "google", "apk"],
            "linux": ["linux", "ubuntu", "debian", "kernel"],
            "chrome": ["chrome", "chromium", "google chrome"]
        }

        regex_words = keywords.get(product.lower(), [product])
        query["description"] = {
            "$regex": "|".join(regex_words),
            "$options": "i"
        }

    data = list(vuln_collection.find(query, {"_id": 0}).limit(50))

    return jsonify({
        "product": product if product else "ALL",
        "count": len(data),
        "data": data
    })

