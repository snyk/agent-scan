import contextlib
import getpass
import glob
import logging
import ntpath
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from rapidfuzz.distance import Levenshtein

from agent_scan.models import ControlServer, StdioServer


def is_windows_absolute(path: str) -> bool:
    """Accept drive-letter absolute paths, excluding UNC and device namespaces."""
    return re.match(r"^[A-Za-z]:[\\/]", path) is not None


def is_wsl_config(source: str | None) -> bool:
    # Discoverers sometimes pass a diagnostic label containing the config path.
    normalized = (source or "").replace("/", "\\").casefold()
    normalized = normalized.replace("\\\\?\\unc\\", "\\\\")
    return any(prefix in normalized for prefix in ("\\\\wsl.localhost\\", "\\\\wsl$\\"))


def windows_suffix_expansion(command: str) -> list[str] | None:
    """Return ordered PATHEXT suffixes, or None for an already executable name."""
    extensions = [
        ext
        for ext in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";")
        if ext.startswith(".") and not any(c in ext for c in "\\/:")
    ]
    if command.casefold().endswith(tuple(ext.casefold() for ext in extensions)):
        return None
    return extensions


def resolve_windows_binary(command: str, *, runtime_cwd: str | None = None) -> str | None:
    """Identify a local executable only when earlier search locations are unambiguous."""
    suffixes = windows_suffix_expansion(command)

    def match(path: str) -> str | None:
        for suffix in [""] if suffixes is None else suffixes:
            if os.path.isfile(path + suffix):
                return os.path.realpath(path + suffix)
        return None

    if is_windows_absolute(command):
        return match(command)
    if ntpath.dirname(command) or ntpath.splitdrive(command)[0]:
        return None

    cwd = os.getcwd()
    working_dirs = [cwd]
    if runtime_cwd and ntpath.normcase(runtime_cwd) != ntpath.normcase(cwd):
        working_dirs.append(runtime_cwd)
    if not all(is_windows_absolute(wd) for wd in working_dirs):
        return None

    # The MCP SDK also tries these explicit extensions if its first lookup fails.
    shadow_suffixes = [""]
    if suffixes is not None:
        known = {suffix.casefold() for suffix in suffixes}
        shadow_suffixes = [*suffixes, *(ext for ext in (".cmd", ".bat", ".exe", ".ps1") if ext not in known)]
    for wd in working_dirs:
        if any(os.path.isfile(ntpath.join(wd, command + suffix)) for suffix in shadow_suffixes):
            return None

    for directory in os.environ.get("PATH", "").split(";"):
        if not directory:
            continue  # An empty segment refers to the working directory checked above.
        # shutil.which (and so the MCP SDK) keeps quotes while cmd.exe strips them, so a quoted entry is ambiguous.
        # An unexpanded %VAR% may name a different directory in a client that expands it.
        if not is_windows_absolute(directory) or '"' in directory or re.search(r"%[^%]+%", directory):
            return None
        if found := match(ntpath.join(directory, command)):
            return found
    return None


def get_environment() -> str | None:
    return os.getenv("AGENT_SCAN_ENVIRONMENT", os.getenv("MCP_SCAN_ENVIRONMENT"))


def get_hostname() -> str:
    ci_hostname = os.getenv("AGENT_SCAN_CI_HOSTNAME")
    if get_environment() == "ci" and ci_hostname:
        return ci_hostname
    try:
        return platform.node() or "unknown"
    except Exception:
        return "unknown"


def get_username() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


# Wall-clock cap for the `Get-CimInstance Win32_UserProfile` query that
# enumerates Windows user profiles under --scan-all-users. WMI/CIM is known
# to hang when the local repository is corrupted, the WinMgmt service is
# unresponsive, or a domain controller round-trip stalls; 10s is generous
# enough for healthy hosts (typical query is <500ms) while still preventing
# scan startup from blocking indefinitely.
_WINDOWS_PROFILE_QUERY_TIMEOUT = 10.0

_PROFILE_LIST_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
# Local, domain and Entra ID accounts. Skips SYSTEM and service profiles, like
# Win32_UserProfile's Special flag.
_USER_SID_PREFIXES = ("S-1-5-21-", "S-1-12-1-")


def ensure_unicode_console() -> None:
    """On Windows, reconfigure stdout/stderr to UTF-8 so Unicode (e.g. emoji) prints without UnicodeEncodeError.
    Uses errors='replace' so unsupported chars are replaced instead of raising. Safe to call on all platforms.
    See https://github.com/pallets/click/issues/2121#issuecomment-1691716436"""
    if sys.platform != "win32":
        return
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            with contextlib.suppress(AttributeError, OSError):
                stream.reconfigure(encoding="utf-8", errors="replace")


logger = logging.getLogger(__name__)


def toml_escape(value: str) -> str:
    """Return a TOML basic string containing *value*."""
    escapes = {
        "\\": "\\\\",
        '"': '\\"',
        "\b": "\\b",
        "\t": "\\t",
        "\n": "\\n",
        "\f": "\\f",
        "\r": "\\r",
    }
    rendered: list[str] = ['"']
    for char in value:
        if char in escapes:
            rendered.append(escapes[char])
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            rendered.append(f"\\u{ord(char):04X}")
        else:
            rendered.append(char)
    rendered.append('"')
    return "".join(rendered)


def toml_unescape(value: str) -> str:
    """Decode TOML basic-string escapes while preserving unknown escapes."""
    escapes = {
        "b": "\b",
        "t": "\t",
        "n": "\n",
        "f": "\f",
        "r": "\r",
        '"': '"',
        "\\": "\\",
    }
    unescaped: list[str] = []
    index = 0
    while index < len(value):
        char = value[index]
        if char != "\\":
            unescaped.append(char)
            index += 1
            continue
        if index + 1 == len(value):
            unescaped.append("\\")
            break

        escape = value[index + 1]
        if escape in escapes:
            unescaped.append(escapes[escape])
            index += 2
            continue
        if escape in {"u", "U"}:
            width = 4 if escape == "u" else 8
            end = index + 2 + width
            codepoint = value[index + 2 : end]
            if len(codepoint) == width and all(char in "0123456789abcdefABCDEF" for char in codepoint):
                try:
                    unescaped.append(chr(int(codepoint, 16)))
                except ValueError:
                    pass
                else:
                    index = end
                    continue

        unescaped.extend(("\\", escape))
        index += 2
    return "".join(unescaped)


def get_relative_path(path: str) -> str:
    try:
        original_path = path.replace("\\", "/")
        expanded_path = os.path.expanduser(path).replace("\\", "/")
        home_dir = os.path.expanduser("~").replace("\\", "/").rstrip("/")
        if sys.platform == "win32":
            path_parts = expanded_path.split("/")
            home_parts = home_dir.split("/")
            if len(path_parts) >= len(home_parts) and all(
                ntpath.normcase(path_part) == ntpath.normcase(home_part)
                for path_part, home_part in zip(path_parts[: len(home_parts)], home_parts, strict=True)
            ):
                suffix = "/".join(path_parts[len(home_parts) :])
                return "~" + (f"/{suffix}" if suffix else "")
        else:
            if expanded_path == home_dir:
                return "~"
            if home_dir and expanded_path.startswith(home_dir + "/"):
                return "~" + expanded_path[len(home_dir) :]
        return original_path
    except Exception:
        return path.replace("\\", "/")


def calculate_distance(responses: list[str], reference: str):
    return sorted([(w, Levenshtein.distance(w, reference)) for w in responses], key=lambda x: x[1])


class TempFile:
    """A windows compatible version of tempfile.NamedTemporaryFile."""

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.file = None

    def __enter__(self):
        args = self.kwargs.copy()
        args["delete"] = False
        self.file = tempfile.NamedTemporaryFile(**args)
        return self.file

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.file.close()
        os.unlink(self.file.name)


def parse_headers(headers: list[str] | None) -> dict:
    if headers is None:
        return {}
    headers = [header.strip() for header in headers]
    for header in headers:
        if ":" not in header:
            raise ValueError("Invalid header format: expected 'Name: Value'")
    return {header.split(":")[0]: header.split(":")[1] for header in headers}


def check_executable_exists(command: str) -> bool:
    path = Path(command)
    return path.exists() or shutil.which(command) is not None


def resolve_command_and_args(server_config: StdioServer) -> tuple[str, list[str]]:
    """
    Resolve the command and arguments for a StdioServer.
    """
    # check if command points to an executable and whether it exists absolute or on the path
    if check_executable_exists(server_config.command):
        return server_config.command, server_config.args

    command, args = server_config.command, server_config.args
    if os.path.sep in command:
        logger.warning(f"Path does not exist: {command}")
        raise ValueError(f"Path does not exist: {command}")

    # attempt to find the command in well-known directories
    # npx via nvm - look for node versions directory
    nvm_pattern = os.path.expanduser("~/.nvm/versions/node/*/bin")
    nvm_dirs = sorted(glob.glob(nvm_pattern), reverse=True)
    fallback_dirs = [
        # node / npx
        *nvm_dirs,
        os.path.expanduser("~/.npm-global/bin"),
        os.path.expanduser("~/.yarn/bin"),
        os.path.expanduser("~/.local/share/pnpm"),
        os.path.expanduser("~/.config/yarn/global/node_modules/.bin"),
        # python / uvx
        os.path.expanduser("~/.cargo/bin"),
        os.path.expanduser("~/.pyenv/shims"),
        # user local paths
        os.path.expanduser("~/.local/bin"),
        os.path.expanduser("~/.bin"),
        os.path.expanduser("~/bin"),
        # package manager paths
        "/opt/homebrew/bin",
        "/opt/local/bin",
        "/snap/bin",
        # system paths
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
        # docker path
        "/Applications/Docker.app/Contents/Resources/bin",
    ]

    for d in fallback_dirs:
        potential_path = os.path.join(d, command)
        if check_executable_exists(potential_path):
            logger.debug(f"Found {command} at fallback location: {potential_path}")
            return potential_path, args

    logger.warning(f"Command {command} not found in any fallback location")
    raise ValueError(f"Command {command} not found")


@contextlib.contextmanager
def suppress_stdout():
    with open(os.devnull, "w") as devnull:
        with contextlib.redirect_stdout(devnull):
            yield


def get_push_key(control_servers: list[ControlServer] | list[dict[str, Any]]) -> str | None:
    parsed_control_servers: list[ControlServer] = []
    for control_server in control_servers:
        if isinstance(control_server, dict):
            parsed_control_servers.append(
                ControlServer(
                    url=control_server["url"],
                    headers=parse_headers(control_server["headers"]),
                    identifier=control_server["identifier"],
                )
            )
        else:
            parsed_control_servers.append(control_server)
    for control_server in parsed_control_servers:
        for header in control_server.headers:
            if "x-client-id" in header.lower():
                return control_server.headers[header]
    return None


def get_readable_home_directories(all_users: bool = False) -> list[tuple[Path, str]]:
    """
    Retrieve a list of all human user home directories on the machine
    that the current process actually has permission to read and traverse.
    Logs the access status for each found directory.

    Returns a list of (home_directory_path, username) tuples.
    """
    if not all_users:
        return [(Path.home(), getpass.getuser())]

    system = platform.system()
    home_dirs: dict[Path, str] = {}

    if system in ("Linux", "Darwin"):
        import pwd

        # macOS usually starts human UIDs at 500, Linux at 1000
        uid_threshold = 500 if system == "Darwin" else 1000

        for user in pwd.getpwall():
            if user.pw_uid >= uid_threshold and user.pw_name != "nobody":
                dir_path = Path(user.pw_dir)

                if dir_path.is_dir():
                    # Check for Read (R_OK) and Traverse/Execute (X_OK) permissions
                    if os.access(dir_path, os.R_OK | os.X_OK):
                        logger.info(f"Found user '{user.pw_name}' at {dir_path} -> Access: GRANTED")
                        home_dirs[dir_path] = user.pw_name
                    else:
                        logger.info(f"Found user '{user.pw_name}' at {dir_path} -> Access: DENIED")

    elif system == "Windows":
        try:
            profile_paths = _windows_profile_paths_from_registry()
        except OSError as e:
            logger.warning("Reading Windows profiles from the registry failed (%s); trying Win32_UserProfile.", e)
            profile_paths = []
        if not profile_paths:
            profile_paths = _windows_profile_paths_from_cim()

        for profile_path in profile_paths:
            dir_path = Path(profile_path)
            if dir_path.is_dir():
                # Windows primarily relies on R_OK for basic directory readability
                if os.access(dir_path, os.R_OK):
                    username = dir_path.name
                    logger.info(f"Found profile at {dir_path} -> Access: GRANTED")
                    home_dirs[dir_path] = username
                else:
                    logger.info(f"Found profile at {dir_path} -> Access: DENIED")

        for wsl_home, wsl_user in get_wsl_home_directories():
            if wsl_home in home_dirs:
                continue
            home_dirs[wsl_home] = wsl_user

    else:
        raise NotImplementedError(f"Unsupported OS: {system}")

    return list(home_dirs.items())


def _windows_profile_paths_from_registry() -> list[str]:
    """User profile folders from the registry ``ProfileList``. Fast, with no PowerShell
    or WMI. Raises ``OSError`` if the key can't be read."""
    if sys.platform != "win32":
        return []
    import winreg

    paths: list[str] = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _PROFILE_LIST_KEY) as profile_list:
        for index in range(winreg.QueryInfoKey(profile_list)[0]):
            sid = winreg.EnumKey(profile_list, index)
            # A ``.bak`` key is left over from a profile that failed to load.
            if not sid.startswith(_USER_SID_PREFIXES) or sid.endswith(".bak"):
                continue
            try:
                with winreg.OpenKey(profile_list, sid) as profile:
                    value, kind = winreg.QueryValueEx(profile, "ProfileImagePath")
            except OSError:
                continue
            if isinstance(value, str) and value:
                paths.append(winreg.ExpandEnvironmentStrings(value) if kind == winreg.REG_EXPAND_SZ else value)
    return paths


def _windows_profile_paths_from_cim() -> list[str]:
    """User profile folders from ``Win32_UserProfile``. Slower; empty on failure."""
    cmd = [
        "powershell",
        "-NoProfile",
        "-Command",
        "Get-CimInstance Win32_UserProfile | Where-Object { $_.Special -eq $false } | Select-Object -ExpandProperty LocalPath",
    ]
    try:
        # Cap the CIM query at 10s. Win32_UserProfile via WMI/CIM can hang
        # indefinitely when the WMI repository is corrupted, the WinMgmt
        # service is unresponsive, or a domain controller round-trip
        # stalls. Without this cap, scan discovery could block before any
        # network timeout could fire.
        # On timeout we fall through to WSL enumeration and return an
        # empty Windows profile set rather than aborting the scan.
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=True,
            timeout=_WINDOWS_PROFILE_QUERY_TIMEOUT,
        )
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        logger.error(f"Failed to fetch Windows profiles: {e}")
        return []
    except subprocess.TimeoutExpired as e:
        logger.warning(
            "Windows profile query timed out after %ss; reporting no Win32 profiles "
            "(WSL enumeration still proceeds). Likely cause: WMI/CIM is slow or stuck.",
            _WINDOWS_PROFILE_QUERY_TIMEOUT,
        )
        logger.debug("Win32_UserProfile timeout detail: %s", e)
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def _list_wsl_distros() -> list[str]:
    """
    Return the list of installed, non-hidden WSL distro names (e.g. "Ubuntu-24.04").
    Returns an empty list if WSL is not installed or the call fails.
    """
    try:
        # `wsl.exe -l -q` emits one distro name per line in UTF-16LE.
        proc = subprocess.run(
            ["wsl.exe", "--list", "--quiet"],
            capture_output=True,
            check=True,
            timeout=10,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        logger.info(f"WSL not available or failed to list distros: {e}")
        return []

    raw = proc.stdout
    # wsl.exe output is UTF-16LE on most Windows builds; fall back to utf-8.
    for encoding in ("utf-16-le", "utf-16", "utf-8"):
        try:
            text = raw.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    else:
        return []

    distros: list[str] = []
    for line in text.splitlines():
        name = line.strip().replace("\x00", "")
        if name:
            distros.append(name)
    return distros


def get_wsl_home_directories() -> list[tuple[Path, str]]:
    """
    Enumerate human home directories that live inside WSL distros, exposed to
    Windows via the `\\\\wsl.localhost\\<Distro>\\home\\<user>` UNC share.

    Only runs on Windows; returns an empty list otherwise. Silently returns []
    if WSL is not installed, no distros are registered, or the filesystem is
    not reachable (e.g. the distro cannot be started).
    """
    if platform.system() != "Windows":
        return []

    results: dict[Path, str] = {}
    for distro in _list_wsl_distros():
        # Prefer the modern \wsl.localhost alias; fall back to \wsl$ which is
        # what older Windows builds expose.
        for prefix in (r"\\wsl.localhost", r"\\wsl$"):
            distro_home = Path(f"{prefix}\\{distro}\\home")
            try:
                if not distro_home.is_dir():
                    continue
                user_dirs = list(distro_home.iterdir())
            except OSError as e:
                logger.info(f"WSL home unreachable for {distro} via {prefix}: {e}")
                continue

            for user_dir in user_dirs:
                try:
                    if not user_dir.is_dir():
                        continue
                    if not os.access(user_dir, os.R_OK | os.X_OK):
                        logger.info(f"WSL home {user_dir} -> Access: DENIED")
                        continue
                except OSError as e:
                    logger.info(f"WSL home {user_dir} not inspectable: {e}")
                    continue

                logger.info(f"Found WSL user '{user_dir.name}' in distro '{distro}' -> Access: GRANTED")
                results[user_dir] = user_dir.name
            # Found a working prefix for this distro; no need to try the alias.
            break

    return list(results.items())
