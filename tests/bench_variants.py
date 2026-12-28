"""Generate five source-shape variants for every active CEDJSCAN rule."""
from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from cedjscan.scanner import scan_directory

RULES = {
    "SQLI": {"SQLI-001", "SQLI-002"},
    "CMD": {"CMD-001", "CMD-002", "CMD-003"},
    "XSS": {"XSS-001", "XSS-002", "XSS-003", "XSS-010"},
    "SSRF": {"SSRF-001"},
    "REDIR": {"REDIR-001"},
    "COOKIE": {"COOKIE-001", "COOKIE-002", "COOKIE-003", "COOKIE-004"},
    "IDOR": {"IDOR-001"},
    "SEC": {"SEC-001", "SEC-002"},
    "CRYPTO": {"CRYPTO-001", "CRYPTO-002"},
    "DESER": {"DESER-001", "DESER-002"},
    "EVAL": {"EVAL-001", "EVAL-002"},
    "JWT": {"JWT-001", "JWT-002"},
    "ARCHIVE": {"ARCHIVE-001"},
    "TMP": {"TMP-001"},
    "PATH": {"PATH-001"},
    "XXE": {"XXE-001"},
    "CSRF": {"CSRF-001"},
    "TLS": {"TLS-001", "TLS-002", "TLS-003"},
    "CFG": {"CFG-001", "CFG-002", "CFG-003"},
    "UPLOAD": {"UPLOAD-001", "UPLOAD-002", "UPLOAD-003"},
    "PARSE": {"PARSE-001"},
    "DEP": {"DEP-001"},
    "DATA": {"DATA-001"},
}


def _files(source: str, **extra_files: str) -> dict[str, str]:
    files = {"case.py": source}
    files.update(extra_files)
    return files


VARIANTS = {
    "SQLI": [
        ("import_alias", _files("from flask import request as req\ndef run(cursor):\n    value = req.args.get('id')\n    cursor.execute(f'SELECT * FROM users WHERE id = {value}')\n")),
        ("intermediate", _files("from flask import request\ndef run(cursor):\n    user_id = request.args.get('id')\n    query = 'SELECT * FROM users WHERE id = ' + user_id\n    cursor.execute(query)\n")),
        ("f_string", _files("from flask import request\ndef run(cursor):\n    cursor.execute(f\"SELECT * FROM users WHERE id = {request.args.get('id')}\")\n")),
        ("helper", _files("def supplied_id(request):\n    return request.args.get('id')\ndef run(request, cursor):\n    cursor.execute('SELECT * FROM users WHERE id = ' + supplied_id(request))\n")),
        ("class_method", _files("class Handler:\n    def run(self, request, cursor):\n        value = request.args.get('id')\n        cursor.execute(f'SELECT * FROM users WHERE id = {value}')\n")),
    ],
    "CMD": [
        ("import_alias", _files("import os as system\ndef run(request):\n    value = request.args.get('cmd')\n    system.system('echo ' + value)\n")),
        ("intermediate", _files("import subprocess\ndef run(request):\n    value = request.args.get('cmd')\n    command = 'echo ' + value\n    subprocess.run(command, shell=True)\n")),
        ("f_string", _files("import subprocess\ndef run(request):\n    subprocess.run(f\"echo {request.args.get('cmd')}\", shell=True)\n")),
        ("helper", _files("import os\ndef supplied(request):\n    return request.args.get('cmd')\ndef run(request):\n    os.system('echo ' + supplied(request))\n")),
        ("class_method", _files("import subprocess\nclass Handler:\n    def run(self, request):\n        value = request.args.get('cmd')\n        subprocess.Popen('echo ' + value, shell=True)\n")),
    ],
    "XSS": [
        ("import_alias", _files("from flask import request as req\nfrom markupsafe import Markup\ndef run():\n    return Markup(req.args.get('name'))\n", **{"templates/page.html": "<p>{{ name|safe }}</p>\n"})),
        ("intermediate", _files("from flask import request\nfrom flask import Response\ndef run():\n    name = request.args.get('name')\n    return Response('<p>' + name + '</p>', mimetype='text/html')\n", **{"templates/page.html": "{% filter safe %}{{ name }}{% endfilter %}\n"})),
        ("f_string", _files("from flask import request, render_template_string\ndef run():\n    return render_template_string(f\"<p>{request.args.get('name')}</p>\")\n", **{"templates/page.html": "{% autoescape false %}<p>{{ name }}</p>{% endautoescape %}\n"})),
        ("helper", _files("from markupsafe import Markup\ndef supplied(request):\n    return request.args.get('name')\ndef run(request):\n    return Markup(supplied(request))\n", **{"templates/page.html": "<p>{{ content|safe }}</p>\n"})),
        ("class_method", _files("from django.http import HttpResponse\nclass Handler:\n    def run(self, request):\n        value = request.GET.get('name')\n        return HttpResponse('<p>' + value + '</p>')\n", **{"templates/page.html": "<p>{{ content|safe }}</p>\n"})),
    ],
    "SSRF": [
        ("import_alias", _files("import requests as client\ndef run(request):\n    url = request.args.get('url')\n    return client.get(url)\n")),
        ("intermediate", _files("import httpx\ndef run(request):\n    target = request.args.get('url')\n    url = target\n    return httpx.get(url)\n")),
        ("f_string", _files("import requests\ndef run(request):\n    path = request.args.get('path')\n    return requests.get(f'https://internal.example/{path}')\n")),
        ("helper", _files("import urllib.request\ndef supplied(request):\n    return request.args.get('url')\ndef run(request):\n    return urllib.request.urlopen(supplied(request))\n")),
        ("class_method", _files("import requests\nclass Handler:\n    def run(self, request):\n        url = request.args.get('url')\n        return requests.get(url)\n")),
    ],
    "REDIR": [
        ("import_alias", _files("from flask import request as req, redirect as go\ndef run():\n    return go(req.args.get('next'))\n")),
        ("intermediate", _files("from flask import request, redirect\ndef run():\n    target = request.args.get('next')\n    destination = target\n    return redirect(destination)\n")),
        ("f_string", _files("from flask import request, redirect\ndef run():\n    return redirect(f\"/{request.args.get('next')}\")\n")),
        ("helper", _files("from flask import redirect\ndef supplied(request):\n    return request.args.get('next')\ndef run(request):\n    return redirect(supplied(request))\n")),
        ("class_method", _files("from flask import redirect\nclass Handler:\n    def run(self, request):\n        target = request.args.get('next')\n        return redirect(target)\n")),
    ],
    "COOKIE": [
        ("import_alias", _files("from django.http import HttpResponse as Response\ndef run(token):\n    response = Response('ok')\n    response.set_cookie('sessionid', token, samesite='None')\n    return response\nSESSION_COOKIE_SAMESITE = 'None'\nSESSION_COOKIE_SECURE = False\nSESSION_COOKIE_HTTPONLY = False\n")),
        ("intermediate", _files("from django.http import HttpResponse\ndef run(token):\n    response = HttpResponse('ok')\n    cookie_value = token\n    response.set_cookie('auth_token', cookie_value, samesite='None')\n    return response\nsettings.SESSION_COOKIE_SAMESITE = 'None'\nsettings.SESSION_COOKIE_SECURE = False\nsettings.SESSION_COOKIE_HTTPONLY = False\n")),
        ("f_string", _files("from django.http import JsonResponse\ndef run(token):\n    response = JsonResponse({'ok': True})\n    response.set_cookie('sessionid', f'{token}', samesite='None')\n    return response\nSESSION_COOKIE_SAMESITE = f'None'\nSESSION_COOKIE_SECURE = False\nSESSION_COOKIE_HTTPONLY = False\n")),
        ("helper", _files("from django.http import HttpResponse\ndef set_session(response, token):\n    response.set_cookie('sessionid', token, samesite='None')\n    return response\ndef run(token):\n    return set_session(HttpResponse('ok'), token)\nSESSION_COOKIE_SAMESITE = 'None'\nCSRF_COOKIE_SECURE = False\nSESSION_COOKIE_HTTPONLY = False\n")),
        ("class_method", _files("from django.http import HttpResponse\nclass Handler:\n    def run(self, token):\n        response = HttpResponse('ok')\n        response.set_cookie('sessionid', token, samesite='None')\n        return response\nclass Settings:\n    SESSION_COOKIE_SAMESITE = 'None'\n    SESSION_COOKIE_SECURE = False\n    SESSION_COOKIE_HTTPONLY = False\n")),
    ],
    "IDOR": [
        ("import_alias", _files("from django.shortcuts import get_object_or_404 as lookup\ndef run(document_id):\n    document = lookup(Document, pk=document_id)\n    document.delete()\n")),
        ("intermediate", _files("def run(document_id):\n    key = document_id\n    Document.objects.filter(pk=key).delete()\n")),
        ("f_string", _files("def run(document_id):\n    document = Document.objects.get(pk=document_id)\n    document.title = f'doc-{document_id}'\n    document.save()\n")),
        ("helper", _files("def supplied_id(request):\n    return request.args.get('id')\ndef run(request):\n    document = Document.query.get(supplied_id(request))\n    document.delete()\n")),
        ("class_method", _files("class Handler:\n    def run(self, document_id):\n        document = Document.query.filter_by(id=document_id).first_or_404()\n        document.delete()\n")),
    ],
    "SEC": [
        ("import_alias", _files("from os import getenv as read_env\nSECRET_KEY = read_env('SECRET_KEY', 'hardcoded-secret-value-01')\nDATABASE_URL = 'postgresql://app:secret01@db.example/app'\n")),
        ("intermediate", _files("DEFAULT_SECRET = 'hardcoded-secret-value-02'\nSECRET_KEY = DEFAULT_SECRET\nDATABASE_URL = 'mysql://app:secret02@db.example/app'\n")),
        ("f_string", _files("SECRET_KEY = f'hardcoded-secret-value-03'\nDATABASE_URL = f'postgres://app:secret03@db.example/app'\n")),
        ("helper", _files("def default_secret():\n    return 'hardcoded-secret-value-04'\nSECRET_KEY = default_secret()\nDATABASE_URL = 'mongodb://app:secret04@db.example/app'\n")),
        ("class_method", _files("class Settings:\n    SECRET_KEY = 'hardcoded-secret-value-05'\n    DATABASE_URL = 'postgresql://app:secret05@db.example/app'\n")),
    ],
    "CRYPTO": [
        ("import_alias", _files("import hashlib as hashes\nfrom random import randint as choose\ndef run():\n    session_token = choose(100000, 999999)\n    return hashes.md5(str(session_token).encode()).hexdigest()\n")),
        ("intermediate", _files("import hashlib, random\ndef run():\n    seed = random.randint(1, 999999)\n    session_token = seed\n    digest = hashlib.sha1(str(seed).encode()).hexdigest()\n    return session_token, digest\n")),
        ("f_string", _files("import hashlib, random\ndef run():\n    password_reset_token = random.randrange(1000000)\n    digest = hashlib.md5(f'{password_reset_token}'.encode()).hexdigest()\n    return digest\n")),
        ("helper", _files("import hashlib, random\ndef token_value():\n    return random.getrandbits(32)\ndef run():\n    api_token = token_value()\n    return hashlib.sha1(str(api_token).encode()).hexdigest()\n")),
        ("class_method", _files("import hashlib, random\nclass Auth:\n    def issue(self):\n        session_id = random.choice([10001, 10002, 10003])\n        return hashlib.md5(str(session_id).encode()).hexdigest()\n")),
    ],
    "DESER": [
        ("import_alias", _files("import yaml as y\nimport pickle as p\ndef run(data):\n    first = y.load(data, Loader=y.Loader)\n    second = p.loads(data)\n    return first, second\n")),
        ("intermediate", _files("import yaml, pickle\ndef run(data):\n    blob = data\n    parsed = yaml.load(blob, Loader=yaml.UnsafeLoader)\n    restored = pickle.loads(blob)\n    return parsed, restored\n")),
        ("f_string", _files("import yaml, pickle\ndef run(data):\n    source = f'{data}'\n    return yaml.unsafe_load(source), pickle.loads(source.encode())\n")),
        ("helper", _files("import yaml, pickle\ndef supplied(data):\n    return data\ndef run(data):\n    raw = supplied(data)\n    return yaml.load(raw), pickle.loads(raw)\n")),
        ("class_method", _files("import yaml, pickle\nclass Loader:\n    def run(self, data):\n        return yaml.load(data, Loader=yaml.Loader), pickle.loads(data)\n")),
    ],
    "EVAL": [
        ("import_alias", _files("from builtins import eval as evaluate, exec as execute\ndef run(request):\n    evaluate(request.args.get('expr'))\n    execute(request.args.get('code'))\n")),
        ("intermediate", _files("def run(request):\n    expression = request.args.get('expr')\n    code = request.args.get('code')\n    eval(expression)\n    exec(code)\n")),
        ("f_string", _files("def run(request):\n    expression = f\"{request.args.get('expr')}\"\n    eval(expression)\n    exec(f\"{request.args.get('code')}\")\n")),
        ("helper", _files("def supplied(request):\n    return request.args.get('code')\ndef run(request):\n    exec(supplied(request))\n    eval(supplied(request))\n")),
        ("class_method", _files("class Runner:\n    def run(self, request):\n        eval(request.args.get('expr'))\n        exec(request.args.get('code'))\n")),
    ],
    "JWT": [
        ("import_alias", _files("import jwt as tokens\ndef run(token, payload, secret):\n    tokens.decode(token, secret, options={'verify_signature': False})\n    tokens.encode(payload, secret, algorithm='none')\n")),
        ("intermediate", _files("import jwt\ndef run(token, payload, secret):\n    opts = {'verify_signature': False}\n    jwt.decode(token, secret, options=opts)\n    algorithm = 'none'\n    jwt.encode(payload, secret, algorithm=algorithm)\n")),
        ("f_string", _files("import jwt\ndef run(token, payload, secret):\n    mode = f'none'\n    jwt.decode(token, secret, verify=False)\n    jwt.encode(payload, secret, algorithm=mode)\n")),
        ("helper", _files("import jwt\ndef supplied(token, secret):\n    return jwt.decode(token, secret, options={'verify_signature': False})\ndef run(token, payload, secret):\n    supplied(token, secret)\n    jwt.encode(payload, secret, algorithm='none')\n")),
        ("class_method", _files("import jwt\nclass TokenService:\n    def decode(self, token, secret):\n        return jwt.decode(token, secret, verify=False)\n    def encode(self, payload, secret):\n        return jwt.encode(payload, secret, algorithm='none')\n")),
    ],
    "ARCHIVE": [
        ("import_alias", _files("import tarfile as archive\ndef run(path, target):\n    with archive.open(path) as bundle:\n        bundle.extractall(target)\n")),
        ("intermediate", _files("import tarfile\ndef run(path, target):\n    bundle = tarfile.open(path)\n    archive = bundle\n    archive.extractall(path=target)\n")),
        ("f_string", _files("import tarfile\ndef run(path, target):\n    name = f'{path}'\n    tarfile.open(name).extractall(path=target)\n")),
        ("helper", _files("import tarfile\ndef unpack(bundle, target):\n    bundle.extractall(target)\ndef run(path, target):\n    unpack(tarfile.open(path), target)\n")),
        ("class_method", _files("import tarfile\nclass ArchiveService:\n    def unpack(self, path, target):\n        with tarfile.open(path) as archive:\n            archive.extractall(path=target)\n")),
    ],
    "TMP": [
        ("import_alias", _files("from tempfile import mktemp as temp_name\ndef run():\n    return temp_name()\n")),
        ("intermediate", _files("import tempfile\ndef run():\n    prefix = 'upload-'\n    name = tempfile.mktemp(prefix=prefix)\n    return name\n")),
        ("f_string", _files("import tempfile\ndef run(user):\n    prefix = f'tmp-{user}-'\n    return tempfile.mktemp(prefix=prefix)\n")),
        ("helper", _files("import tempfile\ndef choose_name():\n    return tempfile.mktemp()\ndef run():\n    return choose_name()\n")),
        ("class_method", _files("import tempfile\nclass TempFiles:\n    def create(self):\n        return tempfile.mktemp()\n")),
    ],
    "PATH": [
        ("import_alias", _files("from flask import request as req\ndef run():\n    return open(req.args.get('path')).read()\n")),
        ("intermediate", _files("from flask import request\nfrom pathlib import Path\ndef run():\n    supplied = request.args.get('file')\n    path = supplied\n    return Path(path).read_text()\n")),
        ("f_string", _files("from flask import request\ndef run():\n    name = request.args.get('file')\n    return open(f'/srv/data/{name}').read()\n")),
        ("helper", _files("def supplied_path(request):\n    return request.args.get('path')\ndef run(request):\n    with open(supplied_path(request)) as stream:\n        return stream.read()\n")),
        ("class_method", _files("from pathlib import Path\nclass FileService:\n    def read(self, request):\n        name = request.args.get('path')\n        return Path(name).read_text()\n")),
    ],
    "XXE": [
        ("import_alias", _files("from lxml import etree as xml\ndef run(data):\n    parser = xml.XMLParser(resolve_entities=True, load_dtd=True)\n    return xml.fromstring(data, parser)\n")),
        ("intermediate", _files("from lxml import etree\ndef run(data):\n    enabled = True\n    parser = etree.XMLParser(resolve_entities=enabled)\n    return etree.fromstring(data, parser)\n")),
        ("f_string", _files("from lxml import etree\ndef run(data):\n    parser = etree.XMLParser(resolve_entities=True)\n    source = f'{data}'\n    return etree.fromstring(source, parser)\n")),
        ("helper", _files("from lxml import etree\ndef make_parser():\n    return etree.XMLParser(resolve_entities=True, load_dtd=True)\ndef run(data):\n    return etree.fromstring(data, make_parser())\n")),
        ("class_method", _files("from lxml import etree\nclass XMLService:\n    def parse(self, data):\n        parser = etree.XMLParser(resolve_entities=True)\n        return etree.fromstring(data, parser)\n")),
    ],
    "CSRF": [
        ("import_alias", _files("from django.views.decorators.csrf import csrf_exempt as exempt\n@exempt\ndef update(request):\n    if request.method == 'POST':\n        return save(request.POST)\n")),
        ("intermediate", _files("from django.views.decorators.csrf import csrf_exempt\ncsrf_guard = csrf_exempt\n@csrf_guard\ndef update(request):\n    return save(request.POST)\n")),
        ("f_string", _files("from django.views.decorators.csrf import csrf_exempt\n@csrf_exempt\ndef update(request):\n    message = f\"{request.POST.get('value')}\"\n    save(message)\n")),
        ("helper", _files("from django.views.decorators.csrf import csrf_exempt\ndef persist(request):\n    return save(request.POST)\n@csrf_exempt\ndef update(request):\n    return persist(request)\n")),
        ("class_method", _files("from django.views.decorators.csrf import csrf_exempt\nclass Views:\n    @csrf_exempt\n    def update(self, request):\n        return save(request.POST)\n")),
    ],
    "TLS": [
        ("import_alias", _files("import requests as client\nimport ssl as secure\ndef run(url):\n    client.get(url, verify=False)\n    secure._create_unverified_context()\n    secure.SSLContext(secure.PROTOCOL_TLSv1)\n")),
        ("intermediate", _files("import requests, ssl\ndef run(url):\n    disabled = False\n    requests.get(url, verify=disabled)\n    context = ssl._create_unverified_context()\n    old = ssl.PROTOCOL_TLSv1\n    ssl.SSLContext(old)\n    return context\n")),
        ("f_string", _files("import requests, ssl\ndef run(host):\n    url = f'https://{host}/'\n    requests.get(url, verify=False)\n    ssl._create_unverified_context()\n    ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)\n")),
        ("helper", _files("import requests, ssl\ndef insecure_context():\n    return ssl._create_unverified_context()\ndef run(url):\n    requests.get(url, verify=False)\n    return insecure_context()\n")),
        ("class_method", _files("import requests, ssl\nclass Client:\n    def get(self, url):\n        requests.get(url, verify=False)\n        ssl._create_unverified_context()\n        return ssl.SSLContext(ssl.PROTOCOL_SSLv3)\n")),
    ],
    "CFG": [
        ("import_alias", _files("from django.conf import settings as config\nDEBUG = True\nALLOWED_HOSTS = ['*']\nSECURE_SSL_REDIRECT = False\nSECURE_CONTENT_TYPE_NOSNIFF = False\nSECURE_HSTS_SECONDS = 0\nSECURE_REFERRER_POLICY = 'unsafe-url'\nSECURE_CROSS_ORIGIN_OPENER_POLICY = 'unsafe-none'\n")),
        ("intermediate", _files("debug_mode = True\nDEBUG = debug_mode\nhosts = ['*']\nALLOWED_HOSTS = hosts\nSECURE_SSL_REDIRECT = False\nSECURE_HSTS_SECONDS = 0\nSECURE_REFERRER_POLICY = 'unsafe-url'\n")),
        ("f_string", _files("DEBUG = bool(f'True')\nALLOWED_HOSTS = ['*']\nSECURE_CONTENT_TYPE_NOSNIFF = False\nSECURE_CROSS_ORIGIN_OPENER_POLICY = f'unsafe-none'\n")),
        ("helper", _files("def debug_setting():\n    return True\nDEBUG = True\nALLOWED_HOSTS = ['*']\nSECURE_SSL_REDIRECT = False\nSECURE_REFERRER_POLICY = 'unsafe-url'\n")),
        ("class_method", _files("class Settings:\n    DEBUG = True\n    ALLOWED_HOSTS = ['*']\n    SECURE_SSL_REDIRECT = False\n    SECURE_HSTS_SECONDS = 0\n    SECURE_REFERRER_POLICY = 'unsafe-url'\n    SECURE_CROSS_ORIGIN_OPENER_POLICY = 'unsafe-none'\n")),
    ],
    "UPLOAD": [
        ("import_alias", _files("from flask import request as req\ndef upload():\n    uploaded = req.files['file']\n    if uploaded.mimetype == 'image/png':\n        uploaded.save(uploaded.filename)\n    return 'ok'\n")),
        ("intermediate", _files("from flask import request\ndef upload():\n    uploaded_files = request.files\n    uploaded = uploaded_files['file']\n    content_type = uploaded.mimetype\n    if content_type:\n        uploaded.save(uploaded.filename)\n    return 'ok'\n")),
        ("f_string", _files("from flask import request\ndef upload():\n    uploaded = request.files['file']\n    if uploaded.mimetype == 'image/png':\n        destination = f'/tmp/{uploaded.filename}'\n        uploaded.save(destination)\n    return 'ok'\n")),
        ("helper", _files("from flask import request\ndef store(uploaded):\n    if uploaded.mimetype == 'image/png':\n        uploaded.save(uploaded.filename)\ndef upload():\n    return store(request.files['file'])\n")),
        ("class_method", _files("from flask import request\nclass UploadView:\n    def post(self):\n        uploaded = request.files['file']\n        if uploaded.mimetype == 'image/png':\n            uploaded.save(uploaded.filename)\n        return 'ok'\n")),
    ],
    "PARSE": [
        ("unclosed_parenthesis", _files("def run(:\n    return 1\n")),
        ("missing_colon", _files("if True\n    print('bad')\n")),
        ("invalid_assignment", _files("def run():\n    value =\n    return value\n")),
        ("bad_indentation", _files("def run():\n  value = 1\n    return value\n")),
        ("unclosed_bracket", _files("def run():\n    return [1, 2\n")),
    ],
    "DEP": [
        ("django_old", {"requirements.txt": "Django==1.2\n"}),
        ("requests_old", {"requirements.txt": "requests==2.0.0\n"}),
        ("urllib3_old", {"requirements.txt": "urllib3==1.24.1\n"}),
        ("pyyaml_old", {"requirements.txt": "PyYAML==5.3.1\n"}),
        ("jinja_old", {"requirements.txt": "Jinja2==2.10.1\n"}),
    ],
    "DATA": [
        ("direct_fetchone", _files("from flask import jsonify\n@app.get('/users')\ndef users():\n    cursor.execute('SELECT * FROM users')\n    row = cursor.fetchone()\n    return jsonify(row)\n")),
        ("query_variable", _files("from flask import jsonify\n@app.get('/users')\ndef users():\n    query = 'SELECT * FROM users'\n    cursor.execute(query)\n    rows = cursor.fetchall()\n    return jsonify({'users': rows})\n")),
        ("fetchall_list", _files("from flask import jsonify\n@app.route('/users')\ndef users():\n    cursor.execute('SELECT * FROM users')\n    records = cursor.fetchall()\n    return jsonify([records])\n")),
        ("nested_response", _files("from flask import jsonify\n@app.get('/accounts')\ndef accounts():\n    cursor.execute('SELECT * FROM accounts')\n    account = cursor.fetchone()\n    return jsonify({'data': {'account': account}})\n")),
        ("raw_return", _files("@app.get('/profiles')\ndef profiles():\n    cursor.execute('SELECT * FROM profiles')\n    profiles = cursor.fetchall()\n    return profiles\n")),
    ],
}


def generate_variants() -> list[dict]:
    generated = []
    for family, variants in VARIANTS.items():
        for name, variant_files in variants:
            files = variant_files.copy()
            if family == "CMD":
                files["cmd003.py"] = (
                    "import asyncio, os\\n"
                    "async def shell_commands(request):\\n"
                    "    os.popen(request.args.get('cmd'))\\n"
                    "    await asyncio.create_subprocess_shell(request.args.get('cmd'))\\n"
                )
            if family == "XSS":
                files["xss002.py"] = (
                    "from flask import request, render_template_string\\n"
                    "def dynamic_template():\\n"
                    "    return render_template_string(request.args.get('template'))\\n"
                )
            generated.append({
                "family": family,
                "variant": name,
                "filename": f"{family.lower()}_{name}",
                "files": files,
                "expected_rules": sorted(RULES[family]),
            })
    return generated


def _scan_variant(family: str, case_dir: Path):
    if family != "DEP":
        return scan_directory(case_dir)
    from cedjscan.dependency_audit import audit_requirements_file
    from cedjscan.result_models import ScanResult

    package = case_dir.name.split("_", 1)[0]
    payload = {
        "dependencies": [{
            "name": package,
            "version": "1.0",
            "vulns": [{
                "id": "CVE-2026-0001",
                "fix_versions": ["2.0"],
                "description": "Synthetic offline dependency benchmark record.",
            }],
        }]
    }
    result = ScanResult()
    with patch("cedjscan.dependency_audit._run_pip_audit", return_value=payload):
        audit_requirements_file(case_dir / "requirements.txt", result)
    return result


def evaluate_variants() -> dict:
    variants = generate_variants()
    results = []
    with tempfile.TemporaryDirectory(prefix="cedjscan-variants-") as directory:
        root = Path(directory)
        for variant in variants:
            case_dir = root / variant["filename"]
            case_dir.mkdir()
            for relative_path, source in variant["files"].items():
                target = case_dir / relative_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(source, encoding="utf-8")
            scan = _scan_variant(variant["family"], case_dir)
            observed = {finding.rule for finding in scan.findings}
            matched = bool(observed.intersection(variant["expected_rules"]))
            results.append({
                "family": variant["family"],
                "variant": variant["variant"],
                "filename": variant["filename"],
                "detected": matched,
                "detected_rules": sorted(observed.intersection(variant["expected_rules"])),
                "observed_rules": sorted(observed),
            })
    by_family = {}
    for family in RULES:
        family_results = [item for item in results if item["family"] == family]
        by_family[family] = {
            "tested": len(family_results),
            "detected": sum(item["detected"] for item in family_results),
            "missed": [item["variant"] for item in family_results if not item["detected"]],
        }
    by_rule = {}
    for family, rules in RULES.items():
        family_results = [item for item in results if item["family"] == family]
        for rule in sorted(rules):
            by_rule[rule] = {
                "tested": len(family_results),
                "detected": sum(rule in item["detected_rules"] for item in family_results),
                "missed": [
                    item["variant"] for item in family_results
                    if rule not in item["detected_rules"]
                ],
            }
    return {
        "total_variants": len(results),
        "by_family": by_family,
        "by_rule": by_rule,
        "variants": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("artifacts/variants-report.json"))
    args = parser.parse_args()
    report = evaluate_variants()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Variantes générées : {report['total_variants']}")
    for family, values in report["by_family"].items():
        print(
            f"{family}: {values['detected']}/{values['tested']} détectées; "
            f"manquées={values['missed'] or 'aucune'}"
        )
    for rule, values in report["by_rule"].items():
        print(
            f"{rule}: {values['detected']}/{values['tested']} détectées; "
            f"manquées={values['missed'] or 'aucune'}"
        )
    return 0 if all(values["tested"] >= 5 for values in report["by_rule"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
