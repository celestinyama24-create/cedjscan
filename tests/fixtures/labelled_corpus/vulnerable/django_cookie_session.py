from django.http import HttpResponse

def view(request):
    response = HttpResponse("ok")
    response.set_cookie("sessionid", request.GET.get("token"))
    return response
