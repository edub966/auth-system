import os
from datetime import timedelta

DEV_SECRET_KEY = "dev-secret-change-in-production"
DEV_JWT_SECRET_KEY = "jwt-secret-change-in-production"


def _env_flag(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    # "development" (default) allows the built-in placeholder secrets so the
    # demo runs out of the box. "production" refuses to start without real ones.
    APP_ENV = os.environ.get("APP_ENV", "development")

    SECRET_KEY = os.environ.get("SECRET_KEY", DEV_SECRET_KEY)
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///auth.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY", DEV_JWT_SECRET_KEY)
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(minutes=15)
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(days=7)

    # Send the refresh cookie only over HTTPS. Off by default for http://127.0.0.1.
    REFRESH_COOKIE_SECURE = _env_flag("REFRESH_COOKIE_SECURE", APP_ENV == "production")

    # Flask-Limiter keeps counters in memory unless a shared store is configured.
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
