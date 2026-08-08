from __future__ import annotations

import argparse

from password_manager.cli import main as cli_main
from password_manager.desktop import run_desktop_app
from password_manager.web import create_app


def run() -> int:
    parser = argparse.ArgumentParser(description="Password manager")
    parser.add_argument(
        "mode",
        choices=["cli", "web", "desktop"],
        help="Run command-line, local web, or desktop mode",
    )
    parser.add_argument("args", nargs="*")
    parsed = parser.parse_args()

    if parsed.mode == "web":
        app = create_app()
        app.run(host="127.0.0.1", port=5000, debug=False)
        return 0

    if parsed.mode == "desktop":
        run_desktop_app()
        return 0

    return cli_main(parsed.args)


if __name__ == "__main__":
    raise SystemExit(run())
