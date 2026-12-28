from flask import redirect
from django.shortcuts import redirect as django_redirect
from fastapi.responses import RedirectResponse

# VULN REDIR-001
def flask_unvalidated(request):
    return redirect(request.args.get("next"))

# VULN REDIR-001
def django_unvalidated(request):
    destination = request.GET.get("return_to")
    return django_redirect(destination)

# VULN REDIR-001
def fastapi_unvalidated(request):
    target = request.query_params.get("next")
    return RedirectResponse(target)

# VULN REDIR-001
def netloc_only_guard(request):
    from urllib.parse import urlsplit
    target = request.args.get("next")
    if not target or urlsplit(target).netloc != "":
        return redirect("/home")
    return redirect(target)
