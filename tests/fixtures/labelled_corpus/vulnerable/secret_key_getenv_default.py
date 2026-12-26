import os

SECRET_KEY = os.getenv("SECRET_KEY", "fallback-signing-secret-123")
