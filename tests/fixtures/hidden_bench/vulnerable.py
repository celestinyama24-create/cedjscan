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

# VULN SQLI
def sqli_01(request, cursor):
    value = request.args.get("id")
    query = "SELECT * FROM users WHERE id = " + value
    cursor.execute(query)

# VULN SQLI
def sqli_02(request, cursor):
    value = request.args.get("id")
    cursor.execute(f"SELECT * FROM users WHERE id = {value}")

# VULN SQLI
def sqli_03(request, cursor):
    value = request.args.get("id")
    query = "SELECT * FROM users WHERE id = {}".format(value)
    cursor.execute(query)

# VULN SQLI
def sqli_04(request, cursor):
    value = request.args.get("id")
    query = "SELECT * FROM users WHERE id = '%s'" % value
    cursor.execute(query)

# VULN SQLI
def sqli_05(request, cursor):
    value = request.args["id"]
    cursor.execute("SELECT * FROM users WHERE id = " + value)

# VULN CMD
def cmd_01(request):
    value = request.args.get("host")
    os.system("ping " + value)

# VULN CMD
def cmd_02(request):
    value = request.args.get("value")
    subprocess.run(f"echo {value}", shell=True)

# VULN CMD
def cmd_03(request):
    value = request.args.get("path")
    subprocess.Popen("cat " + value, shell=True)

# VULN CMD
def cmd_04(request):
    value = request.args.get("pattern")
    os.popen("grep " + value)

# VULN CMD
def cmd_05(request):
    value = request.args.get("name")
    subprocess.call("tool " + value, shell=True)

# VULN XSS
def xss_01(request):
    return Markup(request.args.get("name"))

# VULN XSS
def xss_02(request):
    return "<p>" + request.args.get("name") + "</p>"

# VULN XSS
def xss_03(request):
    name = request.args.get("name")
    return render_template_string(f"<p>{name}</p>")

# VULN XSS
def xss_04(request):
    name = request.args.get("name")
    return render_template_string("<p>" + name + "</p>")

# VULN SSRF
def ssrf_01(request):
    url = request.args.get("url")
    return requests.get(url)

# VULN SSRF
def ssrf_02(request):
    return httpx.get(request.args.get("url"))

# VULN SSRF
def ssrf_03(request):
    url = request.args.get("url")
    return urllib.request.urlopen(url)

# VULN SSRF
def ssrf_04(request):
    url = request.args.get("url")
    return urllib3.PoolManager().request("GET", url)

# VULN REDIR
def redir_01(request):
    return redirect(request.args.get("next"))

# VULN REDIR
def redir_02(request):
    target = request.GET.get("next")
    return django_redirect(target)

# VULN REDIR
def redir_03(request):
    return RedirectResponse(request.query_params.get("next"))

# VULN REDIR
def redir_04(request):
    target = request.form.get("next")
    return redirect(target)

# VULN COOKIE
def cookie_01(token):
    response = HttpResponse("ok")
    response.set_cookie("sessionid", token)
    return response

# VULN COOKIE
def cookie_02(token):
    response = HttpResponse("ok")
    response.set_cookie("auth_token", token, secure=False, httponly=False)
    return response

# VULN COOKIE
def cookie_03(token):
    response = JsonResponse({"ok": True})
    response.set_cookie("access_token", token, secure=True)
    return response

# VULN COOKIE
def cookie_04(token):
    response = JsonResponse({"ok": True})
    response.set_cookie("refresh_token", token, httponly=True)
    return response

# VULN IDOR
def idor_01(document_id):
    Document.objects.filter(pk=document_id).delete()

# VULN IDOR
def idor_02(document_id):
    document = get_object_or_404(Document, pk=document_id)
    document.delete()

# VULN IDOR
def idor_03(document_id):
    Document.query.filter_by(id=document_id).delete()

# VULN IDOR
def idor_04(id):
    document = db.get_or_404(id)
    document.title = "changed"
    document.save()
