from flask import redirect, request
from urllib.parse import urlsplit

ALLOWED_HOSTS = {"example.org", "www.example.org"}

def login():
    next_url = request.args.get("next")
    if urlsplit(next_url).hostname not in ALLOWED_HOSTS:
        return redirect("/home")
    return redirect(next_url)
