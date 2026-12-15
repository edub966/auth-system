from flask import Flask
from app.extensions import db, bcrypt, jwt
from config import Config, DEV_JWT_SECRET_KEY, DEV_SECRET_KEY


def check_secrets(config):
    """Refuse to run in production with missing or placeholder secrets."""
    if config.get("APP_ENV") != "production":
        return
    for name, placeholder in (("SECRET_KEY", DEV_SECRET_KEY),
                              ("JWT_SECRET_KEY", DEV_JWT_SECRET_KEY)):
        value = config.get(name)
        if not isinstance(value, str) or not value or value == placeholder:
            raise RuntimeError(f"{name} must be set to a real secret when APP_ENV=production")


def create_app(config_overrides=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if config_overrides:
        app.config.update(config_overrides)
    check_secrets(app.config)
    from app.extensions import db, bcrypt, jwt, limiter

    limiter.init_app(app)
    db.init_app(app)
    bcrypt.init_app(app)
    jwt.init_app(app)

    from app.models import TokenBlocklist

    @jwt.token_in_blocklist_loader
    def check_if_token_revoked(jwt_header, jwt_payload):
        jti = jwt_payload["jti"]
        token = TokenBlocklist.query.filter_by(jti=jti).first()
        return token is not None

    from app.auth import auth_bp
    from app.protected import protected_bp

    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(protected_bp, url_prefix="/api")

    # create db tables if they don't exist
    with app.app_context():
        db.create_all()

    from flask import send_from_directory

    @app.route("/")
    def index():
        return send_from_directory("../frontend", "index.html")
    
    return app