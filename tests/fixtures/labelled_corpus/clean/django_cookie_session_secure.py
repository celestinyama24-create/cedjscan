from django.http import HttpResponse

def view(request):
    response = HttpResponse("ok")
    response.set_cookie("sessionid", "opaque", secure=True, httponly=True, samesite="Lax")
    return response
