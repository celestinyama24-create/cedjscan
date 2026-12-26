"""Tests de la règle prudente DATA-001."""
from pathlib import Path

from secuscan.scanner import scan_directory


def _scan(tmp_path: Path, source: str):
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    return scan_directory(tmp_path)


def test_detects_select_star_row_returned_by_flask_route(tmp_path):
    result = _scan(
        tmp_path,
        "from flask import Flask, jsonify\n"
        "app = Flask(__name__)\n"
        "@app.route('/profile/<int:user_id>')\n"
        "def profile(user_id):\n"
        "    query = 'SELECT * FROM users WHERE id = ?'\n"
        "    cursor.execute(query)\n"
        "    user = cursor.fetchone()\n"
        "    return jsonify(dict(user))\n",
    )
    assert any(item.rule == "DATA-001" for item in result.findings)


def test_detects_select_star_row_returned_by_fastapi_route(tmp_path):
    result = _scan(
        tmp_path,
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/profile/{user_id}')\n"
        "def profile(user_id):\n"
        "    cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n"
        "    row = cursor.fetchone()\n"
        "    return {'profile': row}\n",
    )
    assert any(item.rule == "DATA-001" for item in result.findings)


def test_does_not_flag_explicit_public_columns(tmp_path):
    result = _scan(
        tmp_path,
        "from flask import Flask, jsonify\n"
        "app = Flask(__name__)\n"
        "@app.route('/profile/<int:user_id>')\n"
        "def profile(user_id):\n"
        "    cursor.execute('SELECT id, display_name FROM users WHERE id = ?', (user_id,))\n"
        "    user = cursor.fetchone()\n"
        "    return jsonify(user)\n",
    )
    assert not any(item.rule == "DATA-001" for item in result.findings)


def test_does_not_flag_select_star_in_non_route_helper(tmp_path):
    result = _scan(
        tmp_path,
        "def load_user(user_id):\n"
        "    cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n"
        "    return cursor.fetchone()\n",
    )
    assert not any(item.rule == "DATA-001" for item in result.findings)


def test_does_not_flag_route_when_row_is_not_returned(tmp_path):
    result = _scan(
        tmp_path,
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "@app.route('/profile')\n"
        "def profile():\n"
        "    cursor.execute('SELECT * FROM users')\n"
        "    user = cursor.fetchone()\n"
        "    return {'ok': True}\n",
    )
    assert not any(item.rule == "DATA-001" for item in result.findings)


def test_does_not_flag_explicit_projection_from_full_row(tmp_path):
    result = _scan(
        tmp_path,
        "from flask import Flask, jsonify\n"
        "app = Flask(__name__)\n"
        "@app.route('/profile/<int:user_id>')\n"
        "def profile(user_id):\n"
        "    cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n"
        "    user = cursor.fetchone()\n"
        "    return jsonify({'id': user['id'], 'display_name': user['display_name']})\n",
    )
    assert not any(item.rule == "DATA-001" for item in result.findings)

def test_does_not_flag_row_after_safe_reassignment(tmp_path):
    result = _scan(
        tmp_path,
        "from flask import Flask\\n"
        "app = Flask(__name__)\\n"
        "@app.route('/profile')\\n"
        "def profile():\\n"
        "    cursor.execute('SELECT * FROM users')\\n"
        "    user = cursor.fetchone()\\n"
        "    user = {'id': user['id'], 'display_name': user['display_name']}\\n"
        "    return user\\n",
    )
    assert not any(item.rule == "DATA-001" for item in result.findings)


def test_detects_full_row_alias_returned_by_route(tmp_path):
    result = _scan(
        tmp_path,
        "from flask import Flask\\n"
        "app = Flask(__name__)\\n"
        "@app.route('/profile')\\n"
        "def profile():\\n"
        "    cursor.execute('SELECT * FROM users')\\n"
        "    user = cursor.fetchone()\\n"
        "    response_user = user\\n"
        "    return {'profile': response_user}\\n",
    )
    assert any(item.rule == "DATA-001" for item in result.findings)
