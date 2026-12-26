from django.http import HttpResponse

def view(request):
    response = HttpResponse("ok")
    response.set_cookie("auth_token", request.GET.get("token"), secure=False)
    return response
