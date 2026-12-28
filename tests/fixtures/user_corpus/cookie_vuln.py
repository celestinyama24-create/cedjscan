from django.http import HttpResponse, JsonResponse

# VULN COOKIE-001
def missing_both(token):
    response = HttpResponse("ok")
    response.set_cookie("sessionid", token)
    return response

# VULN COOKIE-001
def explicitly_disabled(token):
    response = HttpResponse("ok")
    response.set_cookie("auth_token", token, secure=False, httponly=False)
    return response

# VULN COOKIE-001
def missing_httponly(token):
    response = JsonResponse({"ok": True})
    response.set_cookie("access_token", token, secure=True)
    return response

# VULN COOKIE-001
def missing_secure(token):
    response = JsonResponse({"ok": True})
    response.set_cookie("refresh_token", token, httponly=True)
    return response
