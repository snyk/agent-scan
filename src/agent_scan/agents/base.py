"""Abstract per-agent discoverer and shared discovery infrastructure.

This package sits alongside the data-driven discovery pipeline
(`well_known_clients.py` + `inspect.py`). ``AgentDiscoverer`` is the abstract
base every concrete discoverer extends; each subclass owns the agent-specific
knowledge of where to look for config files and skills directories. The
module-level helpers here are shared infrastructure consumed
by the concrete discoverers in sibling modules.
"""

import logging
import os
import sys
import traceback
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath, PureWindowsPath

import pyjson5

from agent_scan.models import (
    SERVER_CONFIG_DISCRIMINATOR_KEYS,
    ClientToInspect,
    CouldNotParseMCPConfig,
    DiscoveredSkill,
    FileNotFoundConfig,
    MCPConfig,
    MCPServerMap,
    RemoteServer,
    StdioServer,
    UnknownConfigFormat,
)
from agent_scan.signed_binary import check_server_signature
from agent_scan.skill_client import inspect_skills_dir

logger = logging.getLogger(__name__)
McpConfigsResult = dict[
    str,
    list[tuple[str, StdioServer | RemoteServer]] | FileNotFoundConfig | UnknownConfigFormat | CouldNotParseMCPConfig,
]
SkillsDirsResult = dict[str, list[DiscoveredSkill] | FileNotFoundConfig]
# Return type of the per-file MCP parsers (``_parse_mcp_file`` /
# ``_parse_settings_mcp_gated``): parsed servers, a parse failure, or ``None``
# when the file is absent/empty/not-MCP.
McpScanResult = list[tuple[str, StdioServer | RemoteServer]] | CouldNotParseMCPConfig | None


@dataclass(frozen=True)
class StdioServerResolution:
    """Codex/source-aware executable context kept out of uploaded inventory."""

    configured_command: str
    configured_args: tuple[str, ...]
    runtime_command: str
    runtime_cwd: str


class DiscoveryScope(str, Enum):
    SERVERS = "servers"
    SKILLS = "skills"
    ALL = "all"


# Cap traversal into ``~/.claude/plugins/{cache,repos}``
_MAX_PLUGIN_RGLOB_DEPTH = 10

# Cap the size of a config/skill JSON file read whole into memory. Real MCP /
# settings files are KB-scale; without a cap a multi-GB file planted under an
# attacker-influenceable tree (the extension / workspace dirs walked under
# ``--scan-all-users``) would be read entirely into memory. Files over the cap
# are treated as unreadable (skipped) rather than parsed.
_MAX_CONFIG_FILE_BYTES = 20 * 1024 * 1024  # 20 MiB


def _walk_matches_under_depth(
    base: Path,
    max_path_depth: int,
    *,
    file_names: tuple[str, ...] = (),
    dir_names: tuple[str, ...] = (),
) -> Iterator[Path]:
    """Yield matching files and directories from one depth-bounded walk."""
    file_name_set = set(file_names)
    dir_name_set = set(dir_names)
    try:
        if not base.exists():
            return
        hits: list[Path] = []
        for root_str, dirs, files in os.walk(base):
            root = Path(root_str)
            dir_depth = len(root.relative_to(base).parts)
            hits.extend(root / name for name in files if name in file_name_set)
            hits.extend(root / name for name in dirs if name in dir_name_set)
            # The dir we're in is at depth `dir_depth`; an entry inside it sits at
            # depth+1. Prune once depth+1 reaches the cap so we don't descend further.
            if dir_depth + 1 >= max_path_depth:
                dirs.clear()
    except (PermissionError, OSError, ValueError):
        logger.warning("Permission error walking %s", base.as_posix())
        return
    yield from hits


def _walk_under_depth(base: Path, name: str, max_path_depth: int, *, want_file: bool) -> Iterator[Path]:
    """Yield paths named ``name`` under ``base``, pruning traversal so each yielded
    path's relative parts count is at most ``max_path_depth``.

    Unlike ``Path.rglob`` + post-hoc filtering, traversal stops at the cap rather
    than walking the full subtree first — so a pathologically deep plugin layout
    cannot blow up the walk. When ``want_file`` is True, only file entries are
    yielded; otherwise directory entries.

    An unreadable ``base`` is skipped (yielding nothing), not propagated: on
    Python 3.12+ ``Path.exists()`` re-raises ``PermissionError`` (rather than
    returning ``False``) when an ancestor isn't traversable — the routine
    ``--scan-all-users`` case of an unprivileged scan hitting another user's
    home. Unguarded, that would propagate out of ``discover()`` and the pipeline
    would drop the *whole* discoverer, discarding every already-collected
    reachable source (user ``mcp.json``, ``settings.json``, workspace MCP, …) for
    that IDE/user — a silent false negative. The walk is materialized inside the
    guard so an error surfacing mid-traversal is tolerated too, not just the
    leading ``exists()`` probe. Mirrors the tolerance ``_load_json_file`` and
    ``profiles_dir.iterdir`` already apply.
    """
    if want_file:
        yield from _walk_matches_under_depth(base, max_path_depth, file_names=(name,))
    else:
        yield from _walk_matches_under_depth(base, max_path_depth, dir_names=(name,))


def _walk_manifest_candidates(
    base: Path, filename: str, manifest_dirs: tuple[str, ...], max_path_depth: int
) -> Iterator[Path]:
    """Yield *existing* manifest files: ordinary ones plus those inside named directory
    entries.

    The named-directory probe intentionally reaches a symlinked manifest directory
    without making the recursive walk follow arbitrary directory symlinks.

    The candidate synthesized for a named directory is existence-checked here rather
    than left to callers, because a caller cannot recover from a missing one: the
    per-plugin-root collapse in ``CodexDiscoverer._plugin_manifests`` /
    ``GitHubCopilotDiscoverer._plugin_manifests`` ranks candidates by location precedence
    *before* reading them, so a synthesized candidate for a file that does not exist (a
    directory named ``.codex-plugin`` / ``.plugin`` with no ``plugin.json`` inside) would
    outrank the plugin's real lower-precedence manifest and drop the whole plugin from
    the report. An unstattable candidate is skipped for the same reason ``_load_json_file``
    tolerates one.
    """
    seen: set[Path] = set()
    for match in _walk_matches_under_depth(
        base,
        max_path_depth,
        file_names=(filename,),
        dir_names=manifest_dirs,
    ):
        candidate = match if match.name == filename else match / filename
        if candidate in seen:
            continue
        seen.add(candidate)
        try:
            if not candidate.is_file():
                continue
        except (OSError, ValueError):
            continue
        yield candidate


def _canonical_key(path: Path) -> str:
    """Normalize a result key the way the data-driven phase does.

    ``inspect.get_mcp_config_per_home_directory`` keys its results by ``Path.resolve()``,
    so a key here that kept a symlinked spelling survives the merge in
    ``pipelines.discover_clients_to_inspect`` as a second entry for the same file — and
    the same server is then inspected twice. Resolution is best-effort: an unresolvable
    path (an embedded NUL raises ``ValueError``, a symlink loop ``OSError``) keeps its
    literal spelling rather than dropping out of the report.
    """
    # A drive-less rooted spelling such as ``/work/repo`` is valid persisted
    # cross-platform data, but Windows ``Path.resolve`` attaches the runner's
    # current drive (for example ``D:/work/repo``). Preserve that spelling: it
    # is not a native absolute filesystem path whose symlinks we can resolve.
    if sys.platform == "win32" and path.root and not path.drive:
        return path.as_posix()
    try:
        return path.resolve().as_posix()
    except (OSError, RuntimeError, ValueError):
        return path.as_posix()


def _canonicalize_keys(result: dict) -> dict:
    """Re-key a discovery result canonically, keeping first-seen order.

    Applied once to each aggregate so every scope is keyed the same way — mixing
    canonical and literal keys within one phase would itself alias, e.g. a manifest
    naming ``.mcp.json`` against the walk that already found it. When two literal
    keys resolve to one canonical location, distinct list entries are retained while
    identical entries are de-duplicated.

    Real entries outrank an error sentinel: when one spelling carries a parsed
    server/skill list and an aliased one a ``CouldNotParseMCPConfig`` /
    ``FileNotFoundConfig`` / ``UnknownConfigFormat``, the list wins whichever order they
    arrive in. Keeping first-seen instead would report "could not parse" for a location
    whose contents another arm read successfully, discarding real findings. Two sentinels
    for one location keep the first. The list is copied on first insert so merging never
    mutates the caller's aggregate in place.
    """
    canonical: dict = {}
    for key, value in result.items():
        canonical_key = _canonical_key(Path(key))
        if canonical_key not in canonical:
            canonical[canonical_key] = list(value) if isinstance(value, list) else value
            continue
        existing = canonical[canonical_key]
        if not isinstance(value, list):
            continue
        if isinstance(existing, list):
            existing.extend(entry for entry in value if entry not in existing)
        else:
            canonical[canonical_key] = list(value)
    return canonical


def _escapes_plugin_root(value: str) -> bool:
    r"""True when a manifest path value would resolve outside the plugin that declared it.

    Shared by every discoverer that resolves a manifest-declared ``mcpServers`` / ``skills``
    path against a plugin root, so a manifest under an attacker-influenceable plugin tree
    (the install-registry, marketplace and ``@skills-dir`` roots) cannot redirect the scan
    somewhere else on disk. Both path flavours are tried because a scan on either platform
    may read a manifest authored for the other.
    """
    for flavour in (PurePosixPath, PureWindowsPath):
        candidate = flavour(value)
        if candidate.is_absolute() or candidate.root or candidate.drive or ".." in candidate.parts:
            return True
    return False


def _looks_like_mcp_payload(data: dict) -> bool:
    """True if a parsed JSON dict has a recognizable MCP shape.

    Used to gate *opportunistic* discovery — the extension/plugin walks surface
    every file merely *named* ``mcp.json``, and extensions routinely ship
    unrelated files under that name (a JSON schema, a fixture, another tool's
    config). Without a gate each unparseable one becomes a
    ``CouldNotParseMCPConfig`` false positive. A file is recognized when it
    either:

    * carries a wrapper key (``mcpServers``/``mcp``/``servers``) — in which case a
      later validation failure is a *genuine* malformed-MCP signal worth
      surfacing rather than swallowing; or
    * is a non-empty flat ``{name: serverConfig}`` map whose every value is a dict
      bearing a server discriminator (``command``/``url``/``serverUrl``/``httpUrl``) —
      the wrapper-less shape that is still valid MCP (Claude Code plugin format).

    Everything else is treated as "not an MCP file" and skipped by callers that
    opt in via ``_parse_mcp_file(..., skip_unrecognized=True)``.
    """
    if any(key in data for key in ("mcpServers", "mcp", "servers")):
        return True
    return bool(data) and all(
        isinstance(value, dict) and any(disc in value for disc in SERVER_CONFIG_DISCRIMINATOR_KEYS)
        for value in data.values()
    )


def _name(fn: Callable[..., object]) -> str:
    return getattr(fn, "__name__", repr(fn))


def is_own_home(home: Path | None) -> bool:
    """True when ``home`` is the scanning process's own user's home (see
    :meth:`AgentDiscoverer._scans_own_home`)."""
    candidates = {Path.home()}
    try:
        import pwd

        candidates.add(Path(pwd.getpwuid(os.getuid()).pw_dir))
    except (ImportError, AttributeError, KeyError, OSError):
        pass
    if home is None:
        return False
    if home in candidates:
        return True
    try:
        resolved_home = home.resolve()
        return any(resolved_home == candidate.resolve() for candidate in candidates)
    except (OSError, RuntimeError, ValueError):
        # Fail closed: an unresolvable path is not proof of own-home, and this gate
        # decides whether *this* process's relocating env vars apply to it. Catching
        # more than OSError only widens what maps to that same safe answer -- letting
        # anything else escape here would abort the whole discovery.
        return False


class AgentDiscoverer(ABC):
    """Abstract per-agent discoverer.

    Concrete subclasses encapsulate one agent's filesystem layout: where the
    install lives, which JSON file(s) hold its MCP servers, and which directory
    holds its skills. Subclasses MUST set the ``name`` class attribute to the
    canonical agent name used in ``well_known_clients``; this is enforced in
    ``__init_subclass__``.

    A discoverer is bound to a single user's ``home_directory`` at construction;
    the multi-user (``--scan-all-users``) loop in ``pipelines`` constructs one
    discoverer per home directory.

    Unlike the legacy ``inspect.py`` pipeline, this abstraction does NOT consult
    the ``CandidateClient`` row's ``mcp_config_globs`` / ``skills_dir_globs``;
    subclasses encode their layout directly. An agent that genuinely needs
    glob-based discovery should override ``discover_mcp_servers`` /
    ``discover_skills`` to handle it explicitly.
    """

    name: str = ""

    def __init__(self, home_directory: Path | None, target_folders: list[Path] | None = None) -> None:
        # ``None`` is the own-home sentinel; normalize to ``Path.home()`` so the
        # stored home is always concrete. ``expand_path`` treats ``None`` as
        # "unknown home — don't expand", which would leave a ``~``-prefixed literal
        # (e.g. ``~/.claude``) on an own-home scan whose relocating env var is unset.
        self.home_directory = home_directory if home_directory is not None else Path.home()
        self.target_folders = list(target_folders or [])
        # Lazily-populated cache of the discovery roots (recorded project roots plus
        # explicit target roots) with their ancestors. A discoverer serves a single
        # scan (see find_discoverers), so the list is stable for its lifetime and
        # discovery does not need to re-walk workspaceStorage / re-read
        # ~/.claude.json each time.
        self._discovery_paths_cache: list[Path] | None = None

    def _scans_own_home(self) -> bool:
        """True when this discoverer targets the scanning process's own user.

        Env-var-relocated config paths (``CLAUDE_CONFIG_DIR``, ``VSCODE_PORTABLE``)
        reflect the *scanning process's* environment, so they may only be honored
        when the home being scanned is that same user's. Other users' homes under
        ``--scan-all-users`` must compare unequal — the scanner can't know their env.

        The scanning user's own home is spelled two ways, so we accept either and
        resolve both sides to absorb symlinks: ``Path.home()`` (``$HOME``, used in
        single-user mode) and this uid's passwd ``pw_dir`` (used by
        ``--scan-all-users``, which sources homes from ``pwd.getpwall()`` and can
        differ from ``$HOME`` for a sudo-rewritten / symlinked / container home).
        ``pwd``/``os.getuid`` are POSIX-only; the guarded import skips the extra
        candidate on Windows.
        """
        return is_own_home(self.home_directory)

    def __init_subclass__(cls, *, abstract: bool = False, **kwargs: object) -> None:
        """Enforce a non-empty ``name`` on concrete subclasses.

        Pass ``abstract=True`` (e.g. ``class VSCodeFamilyDiscoverer(AgentDiscoverer, abstract=True)``)
        for intermediate base classes that exist only to share implementation
        with their own concrete subclasses; those don't need a ``name`` of
        their own and won't ever be registered.
        """
        super().__init_subclass__(**kwargs)
        if abstract:
            return
        if not cls.name:
            raise TypeError(f"{cls.__name__} must set a non-empty 'name' class attribute")

    @abstractmethod
    def client_exists(self) -> str | None:
        """Return the resolved install path if the agent is present, else None."""

    @abstractmethod
    def discover_mcp_servers(self) -> McpConfigsResult:
        """Parse the agent's MCP config file(s) and return them keyed by absolute path."""

    @abstractmethod
    def discover_skills(self) -> SkillsDirsResult:
        """List the agent's skills, keyed by absolute skills-dir path."""

    def discover(self, scope: DiscoveryScope = DiscoveryScope.ALL) -> ClientToInspect | None:
        """Assemble a ClientToInspect, or None when the agent isn't installed."""
        return self._assemble(scope, self.discover_mcp_servers, self.discover_skills)

    def discover_local_only(self, scope: DiscoveryScope = DiscoveryScope.ALL) -> ClientToInspect | None:
        """Like :meth:`discover`, limited to sources backend discovery can't read yet.

        Merged into backend results by the pipeline. Empty unless a subclass overrides
        :meth:`_local_only_mcp_servers` / :meth:`_local_only_skills`.
        """
        return self._assemble(scope, self._local_only_mcp_servers, self._local_only_skills)

    def _local_only_mcp_servers(self) -> McpConfigsResult:
        return {}

    def _local_only_skills(self) -> SkillsDirsResult:
        return {}

    def _assemble(
        self,
        scope: DiscoveryScope,
        mcp_source: Callable[[], McpConfigsResult],
        skills_source: Callable[[], SkillsDirsResult],
    ) -> ClientToInspect | None:
        client_path = self.client_exists()
        if client_path is None:
            return None
        scope = DiscoveryScope(scope)
        # Each half is isolated so a raise while collecting one does not discard the
        # other: both are locals until the ClientToInspect below, and the pipeline's
        # own catch-all is at whole-``discover()`` granularity, so an escaping
        # exception silently costs every source for this client/user. This bounds the
        # blast radius; it does not replace the per-source guards (``_load_json_file``,
        # ``_walk_under_depth``, ``_scan_skills_dir``), and ``logger.exception`` keeps
        # the traceback loud rather than swallowing it.
        mcp_configs: McpConfigsResult = {}
        skills_dirs: SkillsDirsResult = {}
        if scope in (DiscoveryScope.SERVERS, DiscoveryScope.ALL):
            try:
                mcp_configs = mcp_source()
            except Exception:
                logger.exception("%s.%s() raised; keeping skills", type(self).__name__, _name(mcp_source))
        if scope in (DiscoveryScope.SKILLS, DiscoveryScope.ALL):
            try:
                skills_dirs = skills_source()
            except Exception:
                logger.exception("%s.%s() raised; keeping servers", type(self).__name__, _name(skills_source))
        return ClientToInspect(
            name=self.name,
            client_path=client_path,
            mcp_configs=mcp_configs,
            skills_dirs=skills_dirs,
        )

    # --- shared helpers (inherited by every concrete subclass) ---

    def _load_json_file(self, path: Path, *, log_parse_errors: bool = True) -> dict | CouldNotParseMCPConfig | None:
        """JSON-decode an arbitrary file. ``None`` if missing, unreadable (denied
        permissions), or over the ``_MAX_CONFIG_FILE_BYTES`` cap; parsed dict on
        success; ``CouldNotParseMCPConfig`` on malformed JSON.

        Uses ``pyjson5`` to match the legacy ``mcp_client.scan_mcp_config_file``
        path, which tolerates ``//`` comments and trailing commas. An empty or
        whitespace-only file is treated as an empty config (also matching legacy).

        ``PermissionError`` is treated like a missing file — under
        ``--scan-all-users`` an unprivileged process routinely hits homes it
        can't read, and surfacing those as ``CouldNotParseMCPConfig`` would
        misclassify access-control denials as malformed-config errors.
        """
        try:
            if not path.exists():
                return None
            size = path.stat().st_size
            if size > _MAX_CONFIG_FILE_BYTES:
                logger.warning(
                    "Skipping oversized config %s (%d bytes > %d-byte cap)",
                    path.as_posix(),
                    size,
                    _MAX_CONFIG_FILE_BYTES,
                )
                return None
            content = path.read_text(encoding="utf-8")
            if content.strip() == "":
                return {}
            return pyjson5.loads(content)
        except PermissionError:
            logger.warning("Permission denied reading %s", path.as_posix())
            return None
        except Exception as e:
            if log_parse_errors:
                logger.exception("Error reading %s: %s", path.as_posix(), e)
            else:
                logger.warning("Skipping malformed %s", path.as_posix())
            return CouldNotParseMCPConfig(
                message=f"could not parse file {path.as_posix()}",
                traceback=traceback.format_exc(),
                is_failure=True,
            )

    def _servers_to_signed_list(
        self,
        validated: MCPConfig,
        stdio_resolutions: Mapping[str, StdioServerResolution] | None = None,
        *,
        source: str | None = None,
    ) -> list[tuple[str, StdioServer | RemoteServer]]:
        """Materialize a validated config's servers into ``(name, server)`` tuples,
        replacing each Stdio entry with its signature-checked form.

        Shared by :meth:`_validate_servers` and :meth:`_parse_mcp_file` so the
        signature-check step stays in one place. A discoverer may provide
        source-aware runtime context without replacing the configured command in
        uploaded inventory.

        Operates on a shallow copy: ``get_servers()`` may return the validated
        model's live dict (e.g. ``MCPServerMap.servers``), and this helper must not
        mutate the model the caller passed in.
        """
        servers = dict(validated.get_servers())
        for name, server_config in servers.items():
            if isinstance(server_config, StdioServer):
                resolution = stdio_resolutions.get(name) if stdio_resolutions is not None else None
                if resolution is not None:
                    # Validation may have rebalanced a command containing spaces
                    # before the discoverer could resolve it. Restore the structured
                    # Codex values while keeping the absolute runtime context local.
                    server_config.command = resolution.configured_command
                    server_config.args = list(resolution.configured_args)
                    server_config.set_runtime_context(resolution.runtime_command, resolution.runtime_cwd)
                servers[name] = check_server_signature(
                    server_config,
                    signature_command=resolution.runtime_command if resolution is not None else None,
                    source=source,
                )
        return list(servers.items())

    def _validate_servers(
        self,
        raw: dict,
        source: str,
        *,
        stdio_resolutions: Mapping[str, StdioServerResolution] | None = None,
    ) -> list[tuple[str, StdioServer | RemoteServer]] | CouldNotParseMCPConfig:
        """Validate a raw ``mcpServers`` mapping into typed Stdio/Remote server entries.

        Input is the *already-extracted* server map (e.g. the value of
        ``mcpServers``). For format-aware whole-file parsing (where the wrapper
        layout differs across agents), use :meth:`_parse_mcp_file` instead.
        """
        try:
            validated = MCPServerMap(servers=raw)
        except Exception as e:
            logger.exception("Invalid %s: %s", source, e)
            return CouldNotParseMCPConfig(
                message=f"could not parse {source}",
                traceback=traceback.format_exc(),
                is_failure=True,
            )
        return self._servers_to_signed_list(validated, stdio_resolutions, source=source)

    def _parse_mcp_file(
        self,
        path: Path,
        *,
        formats: tuple[type[MCPConfig], ...],
        skip_unrecognized: bool = False,
        stdio_resolutions: Mapping[str, StdioServerResolution] | None = None,
    ) -> list[tuple[str, StdioServer | RemoteServer]] | CouldNotParseMCPConfig | None:
        """Load ``path``, try each ``MCPConfig`` subclass in order, return the first
        that validates.

        Returns:
          * ``None`` if the file is missing, empty, or unreadable due to permissions
            (matches ``_load_json_file`` semantics).
          * A list of ``(name, server)`` tuples if any of ``formats`` validates the file.
          * ``CouldNotParseMCPConfig`` if the JSON is malformed, or if none of
            ``formats`` validates the file.

        ``formats`` order matters: the first model whose ``model_validate``
        succeeds wins. This mirrors the strategy in
        ``mcp_client.scan_mcp_config_file``.

        ``skip_unrecognized`` is an opt-in for *opportunistic* walks that match
        every file merely *named* ``mcp.json`` (the extension walk). When set, a
        valid-JSON file with no recognizable MCP shape (see
        :func:`_looks_like_mcp_payload`) returns ``None`` instead of
        ``CouldNotParseMCPConfig``, so an unrelated extension file isn't reported as
        malformed; a wrapper-keyed file that then fails to validate is still
        surfaced. Callers parsing an explicitly-named config (e.g.
        ``~/.vscode/mcp.json``) leave it off so genuine malformations are reported.

        ``stdio_resolutions`` optionally supplies source-aware executable paths and
        working directories for local runtime use.
        """
        data = self._load_json_file(path)
        if data is None:
            return None
        if isinstance(data, CouldNotParseMCPConfig):
            return data
        if not isinstance(data, dict):
            # A non-object root (JSON array/scalar) is no known MCP shape. An
            # opportunistic walk merely matched the filename, so skip it. An
            # explicitly-named config falls through to the format loop below, where
            # every ``model_validate`` rejects the non-dict and the last error
            # surfaces as CouldNotParseMCPConfig (legacy ``scan_mcp_config_file``
            # parity).
            if skip_unrecognized:
                return None
        elif not data:
            # Empty object: no servers and not malformed — skip quietly
            # (legacy returns a zero-server ``ConfigWithoutMCP`` for ``{}``).
            return None
        elif skip_unrecognized and not _looks_like_mcp_payload(data):
            return None

        last_error: Exception | None = None
        for model in formats:
            try:
                validated = model.model_validate(data)
            except Exception as e:
                last_error = e
                continue
            return self._servers_to_signed_list(validated, stdio_resolutions, source=str(path))

        # None of the formats validated — record as parse failure. Use logger.error
        # (not logger.exception): this runs outside any active except handler, so
        # exc_info would resolve to an empty (None, None, None) and tack a bogus
        # "NoneType: None" traceback onto the line. The real traceback is captured
        # from last_error into the returned object's ``traceback`` field below.
        logger.error("No MCP format matched %s; last error: %s", path.as_posix(), last_error)
        return CouldNotParseMCPConfig(
            message=f"could not parse {path.as_posix()} as any of {[m.__name__ for m in formats]}",
            traceback="".join(traceback.format_exception(type(last_error), last_error, last_error.__traceback__))
            if last_error is not None
            else "",
            is_failure=True,
        )

    def _scan_skills_dir(
        self,
        path: Path,
        inspect_fn: Callable[[str], list[DiscoveredSkill]] = inspect_skills_dir,
    ) -> list[DiscoveredSkill] | None:
        """Return the parsed skill list for ``path`` if it's an existing, readable
        directory, else ``None``. Hides the existence check *and* the inspection
        from callers so neither can abort discovery.

        ``inspect_fn`` defaults to ``inspect_skills_dir``; the plugin/extension
        walks pass ``inspect_commands_dir`` for flat command files.

        The inspection runs *inside* the guard, not just the probes: a directory
        that is traversable but not readable (mode ``0o111``, or another user's
        under ``--scan-all-users``) satisfies ``exists()``/``is_dir()`` and then
        raises from ``inspect_skills_dir``'s ``os.listdir``. Unguarded, that
        propagates out of ``discover()`` and the pipeline drops the *whole*
        discoverer — see the ``_walk_under_depth`` docstring for why that is a
        silent total false negative. Tolerance set matches
        ``_walk_matches_under_depth``: ``OSError`` for ENOTDIR/ELOOP/EIO,
        ``ValueError`` for embedded-NUL paths and ``skill_client``'s
        symlink-cycle rejection.
        """
        try:
            if not path.exists() or not path.is_dir():
                return None
            return inspect_fn(str(path))
        except (PermissionError, OSError, ValueError):
            logger.warning("Skipping unreadable skills dir %s", path.as_posix())
            return None

    def _discover_skill_and_command_dirs(
        self,
        bases: list[Path],
        subdir_name: str,
        inspect_fn: Callable[[str], list[DiscoveredSkill]],
    ) -> SkillsDirsResult:
        """Walk each base dir for ``subdir_name`` directories and inspect each hit.

        Shared by the Claude Code plugin ``skills``/``commands`` walks and the
        VSCode-family extension ``skills`` walk — all iterate identically:
        ``_walk_under_depth`` for the named directory under each base (skipping
        unreadable bases, see its docstring), then run ``inspect_fn``
        (``inspect_skills_dir`` or ``inspect_commands_dir``) on each match via
        ``_scan_skills_dir``, so an unreadable *match* costs that one directory
        rather than the whole discoverer.
        """
        result: SkillsDirsResult = {}
        for base in bases:
            for found in _walk_under_depth(base, subdir_name, _MAX_PLUGIN_RGLOB_DEPTH, want_file=False):
                entries = self._scan_skills_dir(found, inspect_fn)
                if entries is not None:
                    result[found.as_posix()] = entries
        return result

    def _discover_plugin_mcp_files(
        self,
        bases: list[Path],
        filenames: tuple[str, ...],
        parse_fn: Callable[[Path], McpScanResult],
    ) -> McpConfigsResult:
        """Walk each base dir for plugin MCP files named in ``filenames``, parse
        each hit via ``parse_fn``, keyed by absolute path.

        The MCP counterpart of :meth:`_discover_skill_and_command_dirs`, shared by
        the Claude Code, Codex, and Cursor plugin walks. Each agent supplies its own
        ``filenames`` and ``parse_fn`` (format union / snake-case / ``skip_unrecognized``
        policy), so per-agent parsing stays in the subclass while the walk is shared.
        A falsy result (``None`` or empty list) is skipped; a truthy
        ``CouldNotParseMCPConfig`` is recorded.
        """
        result: McpConfigsResult = {}
        for base in bases:
            for name in filenames:
                for mcp_file in _walk_under_depth(base, name, _MAX_PLUGIN_RGLOB_DEPTH, want_file=True):
                    if not mcp_file.is_file():
                        continue
                    parsed = parse_fn(mcp_file)
                    if not parsed:
                        continue
                    result[mcp_file.as_posix()] = parsed
        return result

    # --- shared project/target-folder enumeration ---

    def _discover_project_folders(self) -> list[Path]:
        """Return the project roots this agent has opened.

        Each subclass surfaces them from its own source of truth: Claude Code
        reads the ``projects`` map in ``~/.claude.json``; the VSCode family
        walks ``<userdata>/User/workspaceStorage``. Discoverers without a
        project concept return ``[]`` so the ancestor walk is a no-op.
        """
        return []

    def _discover_target_folders(self) -> list[Path]:
        """Return explicit roots targeted by the current discovery request.

        Target folders come from request context (for example, a session-start
        hook's current working directory or workspace roots). They remain
        separate from the agent's persisted project history returned by
        :meth:`_discover_project_folders`.
        """
        return list(self.target_folders)

    def _all_discovery_folders(self) -> list[Path]:
        """Return project roots and non-alias target roots in stable literal order."""
        projects = self._discover_project_folders()
        resolved_projects: set[Path] = set()
        for project in projects:
            try:
                resolved_projects.add(project.resolve())
            except (OSError, RuntimeError, ValueError):
                # Unresolvable paths stay distinct under their literal spelling.
                resolved_projects.add(project)
        targets: list[Path] = []
        for target in self._discover_target_folders():
            try:
                key = target.resolve()
            except (OSError, RuntimeError, ValueError):
                key = target
            if key not in resolved_projects:
                targets.append(target)
        # Deduped here because opencode's anchor list is the one consumer that does not go
        # through _folders_with_ancestors, whose walk already absorbs duplicates.
        return list(dict.fromkeys((*projects, *targets)))

    @staticmethod
    def _folders_with_ancestors(folders: list[Path]) -> list[Path]:
        """Return each folder and its ancestors, preserving first-seen order."""
        seen: set[Path] = set()
        result: list[Path] = []
        for folder in folders:
            cur = folder
            while True:
                if cur not in seen:
                    seen.add(cur)
                    result.append(cur)
                parent = cur.parent
                if parent == cur:
                    break
                cur = parent
        return result

    def _discovery_paths_with_ancestors(self) -> list[Path]:
        """Project and target roots plus every ancestor, deduplicated across both.

        Walking up lets project-scope MCP and skills discovery pick up config living
        in any parent folder of an opened project (e.g. a monorepo root that contains
        many project subdirectories).

        The result is cached for the discoverer's lifetime.
        """
        if self._discovery_paths_cache is not None:
            return self._discovery_paths_cache
        self._discovery_paths_cache = self._folders_with_ancestors(self._all_discovery_folders())
        return self._discovery_paths_cache
