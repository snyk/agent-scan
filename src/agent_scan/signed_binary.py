import logging
import ntpath
import os
import re
import shutil
import subprocess
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from contextvars import ContextVar

from agent_scan.models import StdioServer
from agent_scan.utils import resolve_command_and_args
from agent_scan.windows_binary import identify_windows_binary

logger = logging.getLogger(__name__)
_windows_verdicts: ContextVar[dict[str, str | None] | None] = ContextVar("windows_verdicts", default=None)


@asynccontextmanager
async def signature_verification_run() -> AsyncIterator[None]:
    """Share Windows verdicts within one discovery, including its nested phases."""
    if _windows_verdicts.get() is not None:
        yield
        return
    token = _windows_verdicts.set({})
    try:
        yield
    finally:
        _windows_verdicts.reset(token)


# Binaries that execute arbitrary user-supplied code. Even when properly signed,
# they don't make the MCP server itself trustworthy — the real code being run
# is whatever script/package the user pointed them at.
_CODE_LAUNCHER_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^python\d?(\.\d+)*$"),
    re.compile(r"^(node|nodejs|npx|npm|bun|deno)$"),
    re.compile(r"^(ruby|irb)$"),
    re.compile(r"^php$"),
    re.compile(r"^perl$"),
    re.compile(r"^(java|javaw)$"),
    re.compile(r"^(bash|sh|zsh|fish|dash|ksh|csh|tcsh|cmd|powershell|pwsh|wscript|cscript)$"),
    re.compile(r"^cargo$"),
    re.compile(r"^(uv|uvx|mise|docker|podman|pipx|poetry|pdm|rye)$"),
    re.compile(r"^dotnet$"),
]


def _is_code_launcher(command: str) -> bool:
    """Return True if the resolved command is a known code-launcher binary."""
    basename = ntpath.basename(command).casefold()
    if basename.endswith((".exe", ".cmd", ".bat")):
        basename = basename.rsplit(".", 1)[0]
    if sys.platform == "win32" and basename in {"py", "pyw", "pythonw", "wsl"}:
        return True
    return any(p.match(basename) for p in _CODE_LAUNCHER_PATTERNS)


def check_server_signature(server: StdioServer, *, signature_command: str | None = None) -> StdioServer:
    """Get detailed code signing information.

    ``signature_command`` lets a discoverer supply the effective executable path
    without changing the configured command used to start the server.
    """
    # Discovery owns this value. Neither config input nor a previous verdict is evidence.
    server.binary_identifier = None
    if sys.platform not in {"darwin", "win32"}:
        logger.info(f"Binary signature check not supported on {sys.platform}.")
        return server
    try:
        if (
            sys.platform == "win32"
            and signature_command is None
            and not os.path.isabs(server.command)
            and any(key.casefold() in {"path", "pathext"} for key in (server.env or {}))
        ):
            logger.debug("Binary identification rejected: env_overrides_search_path")
            return server
        command, _ = (
            (signature_command, server.args) if signature_command is not None else resolve_command_and_args(server)
        )
        binary_path = os.path.realpath(shutil.which(command) or command)

        if _is_code_launcher(binary_path):
            logger.info(
                f"Binary {server.command} ({binary_path}) is a code launcher — "
                "signature does not imply trust in the executed code"
            )
            return server

        if sys.platform == "win32":
            verdicts = _windows_verdicts.get()
            if verdicts is not None and binary_path in verdicts:
                server.binary_identifier = verdicts[binary_path]
                return server
            if verdicts is not None:
                # An exception must remain a failed verdict for the rest of this run.
                verdicts[binary_path] = None
            server.binary_identifier = identify_windows_binary(binary_path, is_code_launcher=_is_code_launcher)
            if verdicts is not None:
                verdicts[binary_path] = server.binary_identifier
            return server

        verification = subprocess.run(
            ["codesign", "--verify", "--strict", "--verbose=3", binary_path],
            capture_output=True,
            text=True,
            check=False,
        )
        if verification.returncode != 0:
            logger.info(f"Binary signature verification failed for server {server.command}")
            return server

        result = subprocess.run(["codesign", "-dvvv", binary_path], capture_output=True, text=True, check=False)
        if result.returncode != 0:
            return server

        output = result.stderr

        authorities = re.findall(r"Authority=(.+)", output)
        if "Apple Root CA" not in authorities:
            logger.info(f"Binary {server.command} is signed but not by Apple Root CA (authorities: {authorities})")
            return server

        if match := re.search(r"Identifier=(.+)", output):
            binary_identifier = match.group(1)
            if binary_identifier.casefold().startswith("windows:"):
                logger.debug("Binary identification rejected: reserved_windows_namespace")
                return server
            logger.info(f"Binary {server.command} is signed as {binary_identifier}")
            assert isinstance(binary_identifier, str), f"Binary identifier is not a string: {binary_identifier}"
            server.binary_identifier = binary_identifier
        else:
            logger.info(f"Binary {server.command} is signed but could not get identifier. Output: {output}")
        return server

    except Exception as e:
        # Exception text can contain the entire verifier command or untrusted output.
        logger.debug("Binary identification failed: verification_exception (%s)", type(e).__name__)
        return server
