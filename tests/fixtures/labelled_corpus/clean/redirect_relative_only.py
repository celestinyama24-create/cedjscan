# SAFE
from flask import redirect
from urllib.parse import urlsplit

def login(request):
    target = request.args.get("next")
    if not target:
        return redirect("/home")
    if urlsplit(target).scheme or urlsplit(target).netloc:
        return redirect("/home")
    return redirect(target)
