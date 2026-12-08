from django.urls import path

from app import api, dev_login
from app.auth import dev_login_allowed

urlpatterns = [
    path("api/healthz", api.healthz),
    path("api/v1/me", api.me),
    path("api/v1/login", api.login_view),
    path("api/v1/logout", api.logout_view),
    path("api/v1/call", api.call),
]

if dev_login_allowed():
    urlpatterns += [
        path("api/dev/login", dev_login.page),
        path("api/dev/login/choose", dev_login.choose),
        path("api/dev/logout", dev_login.logout),
    ]
