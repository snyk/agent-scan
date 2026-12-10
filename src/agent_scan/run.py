import asyncio
import sys

from agent_scan.cli import MissingIdentifierError, main
from agent_scan.exit_codes import ExitCode
from agent_scan.verify_api import SnykTokenError


def run():
    try:
        asyncio.run(main())
    except SnykTokenError:
        sys.exit(ExitCode.NO_AUTH)
    except MissingIdentifierError:
        sys.exit(ExitCode.USAGE_ERROR)


if __name__ == "__main__":
    run()
