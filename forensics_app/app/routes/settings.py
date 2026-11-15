"""
app/routes/settings.py - Application Settings Routes
"""
from flask import Blueprint, render_template, current_app

settings_bp = Blueprint("settings", __name__)


@settings_bp.route("/")
def settings_home():
    """Settings and configuration overview page."""
    app_config = {
        "APP_NAME": current_app.config.get("APP_NAME"),
        "APP_VERSION": current_app.config.get("APP_VERSION"),
        "APP_DESCRIPTION": current_app.config.get("APP_DESCRIPTION"),
        "ORGANIZATION": current_app.config.get("ORGANIZATION"),
        "MAX_CONTENT_LENGTH_MB": current_app.config.get("MAX_CONTENT_LENGTH", 0) // (1024 * 1024),
        "ALLOWED_EXTENSIONS": sorted(current_app.config.get("ALLOWED_EXTENSIONS", [])),
        "UPLOAD_FOLDER": str(current_app.config.get("UPLOAD_FOLDER", "")),
        "DATABASE_URI": current_app.config.get("SQLALCHEMY_DATABASE_URI", ""),
    }
    return render_template(
        "settings/home.html",
        page_title="Settings",
        app_config=app_config,
    )
