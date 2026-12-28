import os
import shlex
import subprocess
import sqlite3
import requests
import httpx
import urllib.request
import urllib3
import aiohttp
from flask import request, redirect, url_for, render_template, render_template_string, jsonify
from django.shortcuts import redirect as django_redirect, get_object_or_404
from django.urls import reverse
from django.http import HttpResponse, JsonResponse
from fastapi.responses import RedirectResponse
from markupsafe import Markup, escape

# SAFE
def sqli_safe_01(request, cursor):
    value = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id = ?", (value,))

# SAFE
def sqli_safe_02(request, session):
    value = request.args.get("id")
    return session.query(User).filter(User.id == value).all()

# SAFE
def sqli_safe_03(cursor):
    cursor.execute("SELECT id, name FROM users")

# SAFE
def sqli_safe_04(request, cursor):
    value = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id = :id", {"id": value})

# SAFE
def sqli_safe_05(request, cursor):
    value = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id = %s", (value,))

# SAFE
def cmd_safe_01(request):
    value = request.args.get("host")
    subprocess.run(["ping", "-c", "1", value], check=True)

# SAFE
def cmd_safe_02(request):
    value = request.args.get("value")
    subprocess.Popen(["echo", value])

# SAFE
def cmd_safe_03():
    subprocess.run("date", shell=True, check=True)

# SAFE
def cmd_safe_04(request):
    value = request.args.get("pattern")
    subprocess.run(["grep", "--", value, "/var/log/app.log"], check=True)

# SAFE
def cmd_safe_05():
    os.system("true")

# SAFE
def xss_safe_01(request):
    return render_template("page.html", name=request.args.get("name"))

# SAFE
def xss_safe_02(request):
    return escape(request.args.get("name"))

# SAFE
def xss_safe_03(request):
    return jsonify(name=request.args.get("name"))

# SAFE
def xss_safe_04(request):
    return Markup.escape(request.args.get("name"))

# SAFE
def ssrf_safe_01():
    return requests.get("https://api.example.com/status")

# SAFE
def ssrf_safe_02():
    return httpx.get("https://api.example.com/status")

# SAFE
def ssrf_safe_03():
    return urllib.request.urlopen("https://example.com/health")

# SAFE
def ssrf_safe_04():
    return urllib3.PoolManager().request("GET", "https://api.example.com/status")

# SAFE
def redir_safe_01():
    return redirect("/dashboard")

# SAFE
def redir_safe_02():
    return redirect(url_for("account.profile"))

# SAFE
def redir_safe_03():
    return django_redirect(reverse("account:profile"))

# SAFE
def redir_safe_04(request):
    target = request.args.get("next")
    if not target:
        return redirect("/home")
    from urllib.parse import urlsplit
    if urlsplit(target).scheme or urlsplit(target).netloc:
        return redirect("/home")
    return redirect(target)

# SAFE
def cookie_safe_01(token):
    response = HttpResponse("ok")
    response.set_cookie("sessionid", token, secure=True, httponly=True)
    return response

# SAFE
def cookie_safe_02(token):
    response = HttpResponse("ok")
    options = {"secure": True, "httponly": True, "samesite": "Lax"}
    response.set_cookie("sessionid", token, **options)
    return response

# SAFE
def cookie_safe_03():
    response = HttpResponse("ok")
    response.delete_cookie("sessionid")
    return response

# SAFE
def cookie_safe_04():
    response = JsonResponse({"ok": True})
    response.set_cookie("theme", "dark")
    return response

# SAFE
def idor_safe_01(document_id, request):
    Document.objects.filter(pk=document_id, owner=request.user).delete()

# SAFE
def idor_safe_02(document_id, request):
    document = get_object_or_404(Document, pk=document_id, owner=request.user)
    document.delete()

# SAFE
def idor_safe_03(pk, request):
    return request.user.documents.get(pk=pk)

# SAFE
@public_route
def idor_safe_04(id):
    return Document.objects.get(pk=id)
