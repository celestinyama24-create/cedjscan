# SAFE
import requests
import sqlite3

requests.get(url, verify=True)
response.set_cookie("session_id", token, secure=True, httponly=True, samesite="Lax")
connection = sqlite3.connect(":memory:")
cursor = connection.cursor()
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
