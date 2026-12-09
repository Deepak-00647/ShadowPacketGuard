"""
ShadowPacketGuard – Real-Time Network Packet Analysis and Threat Detection Platform
Application entry point / factory.
"""
import os
import click
from flask import Flask, render_template, jsonify
from flask_login import LoginManager
from flask_wtf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix
from extensions import limiter

from config import DevelopmentConfig, ProductionConfig
from models import db, User
from services.packet_capture import PacketCaptureEngine
from services.packet_parser import PacketParser
from services.packet_storage import PacketStorage
from services.threat_detection import ThreatDetector
from services.alert_manager import AlertManager
from services.report_generator import ReportGenerator
from services.utils import setup_logger

from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.capture import capture_bp
from routes.api import api_bp
from routes.reports import reports_bp
from routes.agents import agents_bp
from routes.agent_api import agent_api_bp

csrf = CSRFProtect()
login_manager = LoginManager()
login_manager.login_view = "auth.login"  # type: ignore[assignment]
login_manager.login_message_category = "info"


def create_app(config_class=None):
    if config_class is None:
        config_class = (
            ProductionConfig
            if os.environ.get("SHADOWPACKETGUARD_ENV", "").lower() == "production"
            else DevelopmentConfig
        )

    app = Flask(__name__)
    app.config.from_object(config_class)
    if config_class is ProductionConfig:
        # Render terminates TLS at its edge proxy and forwards client metadata.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    if config_class is ProductionConfig:
        ProductionConfig.validate()

    database_uri = app.config["SQLALCHEMY_DATABASE_URI"]
    if database_uri.startswith("sqlite:///"):
        database_path = database_uri.replace("sqlite:///", "", 1)
        os.makedirs(os.path.dirname(os.path.abspath(database_path)), exist_ok=True)

    os.makedirs(app.config["LOG_DIR"], exist_ok=True)
    os.makedirs(app.config["REPORT_DIR"], exist_ok=True)

    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    # Agent requests use bearer credentials rather than browser cookies/CSRF.
    csrf.exempt(agent_api_bp)
    login_manager.init_app(app)

    logger = setup_logger("shadowpacketguard", app.config["LOG_DIR"])
    app.logger.handlers = logger.handlers
    app.logger.setLevel(logger.level)

    @login_manager.user_loader
    def load_user(user_id):
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    parser = PacketParser()
    storage = PacketStorage(
        app,
        batch_size=app.config["CAPTURE_BATCH_FLUSH_SIZE"],
        start_background=app.config["ENABLE_LOCAL_CAPTURE"],
    )
    alert_manager = AlertManager(app)

    def on_alert(alert_type, severity, source_ip, description):
        engine = app.extensions["netscope_capture_engine"]
        sid = engine.session.session_id or "unknown"
        alert_manager.raise_alert(sid, alert_type, severity, source_ip, description)
        logger.warning("ALERT [%s/%s] src=%s :: %s", severity, alert_type, source_ip, description)

    threat_detector = ThreatDetector(app.config, on_alert)
    capture_engine = PacketCaptureEngine(app, storage, parser, threat_detector, app.config)
    report_generator = ReportGenerator(app.config["REPORT_DIR"])

    app.extensions["netscope_capture_engine"] = capture_engine
    app.extensions["netscope_report_generator"] = report_generator

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(capture_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(agents_bp)
    app.register_blueprint(agent_api_bp)

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "service": "ShadowPacketGuard"}), 200

    with app.app_context():
        db.create_all()

    @app.cli.command("create-admin")
    @click.option("--username", "username", prompt=True, required=True)
    @click.option("--email", "email", prompt=True, required=True)
    @click.option("--password", "password", prompt=True, hide_input=True, confirmation_prompt=False, required=True)
    def create_admin(username, email, password):
        """Create an admin user using an explicit CLI operation."""
        if User.query.filter_by(username=username).first():
            click.echo("A user with that username already exists.")
            return
        if User.query.filter_by(email=email.lower()).first():
            click.echo("A user with that email already exists.")
            return
        user = User(username=username, email=email.lower(), role="admin")
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        click.echo(f"Admin user '{username}' created.")

    @app.errorhandler(404)
    def not_found(e):
        message = getattr(e, "description", None) or "The page you requested could not be found."
        return render_template("404.html", message=message), 404

    @app.errorhandler(500)
    def server_error(e):
        logger.exception("Unhandled server error")
        return render_template("500.html"), 500

    return app


app = create_app()

if __name__ == "__main__":
    debug = os.environ.get("SHADOWPACKETGUARD_DEBUG", "").lower() in {"1", "true", "yes"}
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=debug, use_reloader=False, threaded=True)
