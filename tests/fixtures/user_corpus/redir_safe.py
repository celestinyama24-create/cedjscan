from flask import redirect, url_for
from django.shortcuts import redirect as django_redirect
from django.urls import reverse
from urllib.parse import urlsplit

# SAFE
def constant_internal():
    return redirect("/dashboard")

# SAFE
def flask_route_builder():
    return redirect(url_for("account.profile"))

# SAFE
def django_route_builder():
    return django_redirect(reverse("account:profile"))

# SAFE
def relative_path_only(request):
    target = request.args.get("next")
    if not target:
        return redirect("/home")
    if urlsplit(target).scheme or urlsplit(target).netloc:
        return redirect("/home")
    return redirect(target)
