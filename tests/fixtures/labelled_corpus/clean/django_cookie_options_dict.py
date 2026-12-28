# SAFE
def set_session_cookie(response, token):
    options = {"secure": True, "httponly": True, "samesite": "Lax"}
    response.set_cookie("sessionid", token, **options)
