import asyncio
import logging
import ntpath
import os
import re
import shutil
import subprocess
import sys
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TypeVar

from agent_scan.models import StdioServer
from agent_scan.utils import (
    is_windows_absolute,
    is_wsl_config,
    resolve_command_and_args,
    resolve_windows_binary,
    windows_suffix_expansion,
)
from agent_scan.windows_binary import TransientVerificationError, identify_windows_binary

logger = logging.getLogger(__name__)


@dataclass
class _WindowsVerdicts:
    values: dict[str, str | None] = field(default_factory=dict)
    locks: dict[str, threading.Lock] = field(default_factory=dict)
    guard: threading.Lock = field(default_factory=threading.Lock)

    def lock(self, path: str) -> threading.Lock:
        with self.guard:
            return self.locks.setdefault(path, threading.Lock())


_windows_verdicts: ContextVar[_WindowsVerdicts | None] = ContextVar("windows_verdicts", default=None)
_RUNTIME_ENV = frozenset(
    {
        "ELECTRON_RUN_AS_NODE",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "RUBYOPT",
        "PERL5OPT",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "DOTNET_STARTUP_HOOKS",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
    }
)


@asynccontextmanager
async def signature_verification_run() -> AsyncIterator[None]:
    """Share Windows verdicts within one discovery, including its nested phases."""
    if _windows_verdicts.get() is not None:
        yield
        return
    token = _windows_verdicts.set(_WindowsVerdicts())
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
    extensions = (".exe", ".cmd", ".bat", ".com", ".scr") if sys.platform == "win32" else (".exe", ".cmd", ".bat")
    if basename.endswith(extensions):
        basename = basename.rsplit(".", 1)[0]
    if sys.platform == "win32" and (
        basename
        in {
            "py",
            "pyw",
            "pythonw",
            "wsl",
            "bunx",
            "pnpm",
            "yarn",
            "mshta",
            "rundll32",
            "regsvr32",
            "msiexec",
            "forfiles",
            "pcalua",
        }
        or re.fullmatch(r"(?:pythonw3.*|py3.*|python3\.\d+t)", basename)
    ):
        return True
    return any(p.match(basename) for p in _CODE_LAUNCHER_PATTERNS)


def check_server_signature(
    server: StdioServer, *, signature_command: str | None = None, source: str | None = None
) -> StdioServer:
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
        env_keys = {key.upper() if sys.platform == "win32" else key for key in (server.env or {})}
        if env_keys & _RUNTIME_ENV:
            logger.debug("Binary identification rejected: env_runtime_override")
            return server
        if sys.platform == "win32":
            if is_wsl_config(source):
                logger.debug("Binary identification rejected: wsl_config")
                return server
            command = signature_command if signature_command is not None else server.command
            if (signature_command is None and not is_windows_absolute(command) and env_keys & {"PATH", "PATHEXT"}) or (
                "PATHEXT" in env_keys and windows_suffix_expansion(command) is not None
            ):
                logger.debug("Binary identification rejected: env_overrides_search_path")
                return server
            binary_path = resolve_windows_binary(command, runtime_cwd=server.runtime_cwd)
            if binary_path is None:
                return server
        else:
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
            # ContextVar propagation through to_thread shares this run, including concurrent callers.
            key = ntpath.normcase(binary_path)
            with verdicts.lock(key) if verdicts is not None else nullcontext():
                if verdicts is not None and key in verdicts.values:
                    server.binary_identifier = verdicts.values[key]
                    return server
                try:
                    server.binary_identifier = identify_windows_binary(binary_path, is_code_launcher=_is_code_launcher)
                except TransientVerificationError:
                    return server  # A later attempt in this run must be allowed to retry.
                except Exception:
                    if verdicts is not None:
                        verdicts.values[key] = None
                    raise
                if verdicts is not None:
                    verdicts.values[key] = server.binary_identifier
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


_Result = TypeVar("_Result")


async def run_signature_checks(function: Callable[..., _Result], *args, **kwargs) -> _Result:
    """Keep synchronous discoverers usable while Windows trust work stays off-loop."""
    if sys.platform == "win32":
        return await asyncio.to_thread(function, *args, **kwargs)
    return function(*args, **kwargs)
