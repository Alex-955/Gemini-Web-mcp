"""Start the workspace tools over local stdin/stdout, never HTTP."""

import argparse
import os
from pathlib import Path

from .config import load_settings, require_external_control_plane
from .server import create_stdio_mcp


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    arguments = parser.parse_args()
    os.umask(0o077)
    settings = load_settings(arguments.config)
    require_external_control_plane(settings, arguments.config.parent)
    create_stdio_mcp(settings).run(transport="stdio", show_banner=False)


if __name__ == "__main__":
    main()
