from django.http import HttpResponse, JsonResponse

# SAFE
def explicit_flags(token):
    response = HttpResponse("ok")
    response.set_cookie("sessionid", token, secure=True, httponly=True, samesite="Lax")
    return response

# SAFE
def options_dictionary(token):
    response = HttpResponse("ok")
    options = {"secure": True, "httponly": True, "samesite": "Lax"}
    response.set_cookie("sessionid", token, **options)
    return response

# SAFE
def delete_session_cookie():
    response = HttpResponse("ok")
    response.delete_cookie("sessionid")
    return response

# SAFE
def non_sensitive_cookie():
    response = JsonResponse({"ok": True})
    response.set_cookie("theme", "dark")
    return response
