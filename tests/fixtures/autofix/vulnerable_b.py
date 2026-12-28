# VULN TLS-001 COOKIE-001 SQLI-001
import requests
import sqlite3

requests.get(url, verify=False)
response.set_cookie("session_id", token)
connection = sqlite3.connect(":memory:")
cursor = connection.cursor()
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
