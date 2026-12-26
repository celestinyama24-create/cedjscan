from flask import redirect, request
from urllib.parse import urlsplit

def login():
    next_url = request.args.get("next")
    if not next_url or urlsplit(next_url).netloc:
        next_url = "/home"
    return redirect(next_url)
