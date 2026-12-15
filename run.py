import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    # Debug mode (auto-reload and the interactive debugger) is for local use only.
    app.run(debug=os.environ.get("FLASK_DEBUG", "1") == "1" and app.config["APP_ENV"] != "production")