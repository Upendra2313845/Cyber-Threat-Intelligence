from pymongo import MongoClient
from config import MONGO_URI, DB_NAME

client = MongoClient(MONGO_URI)
db = client[DB_NAME]

vuln_collection = db.vulnerabilities
alert_collection = db.alerts
