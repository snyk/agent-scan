"""Tests for agent_scan.guard — install, uninstall, detect for Claude Code and Cursor."""

from __future__ import annotations

import argparse
import base64
import codecs
import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import ClassVar
from unittest.mock import ANY, AsyncMock, MagicMock, patch
from unittest.mock import call as mock_call

import pytest

import agent_scan.guard as guard_module
from agent_scan.agents import DiscoveryScope
from agent_scan.guard import (
    _CLIENT_INSTALL_DIRS,
    _PERMISSION_DENIED,
    ALL_CLIENTS,
    CLAUDE_HOOK_EVENTS,
    CLAUDE_MANAGED_SETTINGS_PATH,
    CLAUDE_SETTINGS_PATH,
    CODEX_HOOK_EVENTS,
    CODEX_HOOKS_PATH,
    CODEX_MANAGED_HOOKS_PATH,
    COPILOT_HOOK_EVENTS,
    COPILOT_HOOKS_PATH,
    COPILOT_MANAGED_HOOKS_PATH,
    CURSOR_HOOK_EVENTS,
    CURSOR_HOOKS_PATH,
    CURSOR_MANAGED_HOOKS_PATH,
    CodexRequirementsError,
    _build_hook_command,
    _build_hook_command_powershell,
    _compact_events,
    _compute_hooks_diff,
    _config_path,
    _detect_claude_install,
    _detect_codex_install,
    _detect_copilot_install,
    _detect_cursor_install,
    _ensure_guard_enabled_for_tenant,
    _extract_env_from_cmd,
    _extract_guard_hooks,
    _filter_claude_hooks,
    _filter_cursor_hooks,
    _install_hooks,
    _is_agent_scan_command,
    _is_client_installed,
    _is_copilot_policy_path,
    _mask_key,
    _parse_codex_requirements_toml,
    _parse_command_info,
    _preflight_writable,
    _prepare_claude_config,
    _prepare_codex_config,
    _prepare_codex_managed_config,
    _prepare_copilot_config,
    _prepare_cursor_config,
    _print_client_status,
    _ps_quote,
    _run_install,
    _run_uninstall,
    _send_test_event,
    _shell_quote,
    _strip_guard_from_codex_requirements,
    _uninstall_hooks,
    _write_client_config,
    _write_codex_managed_config,
    _write_config,
)
from agent_scan.models import ClientToInspect, InspectedPath, InspectedServer, RemoteServer, StdioServer
from agent_scan.models.errors import CouldNotParseMCPConfig, FileNotFoundConfig
from agent_scan.pushkeys import GuardEnabledAccessDeniedError
from agent_scan.utils import toml_escape
from tests.unit._hook_surface_cases import HOOK_SURFACE_CASES


@pytest.fixture(autouse=True)
def logged_connectors():
    # Guard tests must not read the developer's Desktop session history.
    with patch(
        "agent_scan.agents.claude_desktop.ClaudeDesktopDiscoverer.discover_logged_mcp_servers",
        return_value={},
    ) as collector:
        yield collector


# ---------------------------------------------------------------------------
# Helpers to build hook data
# ---------------------------------------------------------------------------


def _write_conf(config_path, push_key="pk-1234", url="https://api.snyk.io", tenant="tid-1"):
    """Write the guard configuration file an install leaves next to *config_path*'s hook scripts."""
    conf = guard_module._guard_config_path(config_path)
    conf.parent.mkdir(parents=True, exist_ok=True)
    conf.write_bytes(
        guard_module._render_guard_config(
            {"PUSH_KEY": push_key, "REMOTE_HOOKS_BASE_URL": url, "TENANT_ID": tenant, "MACHINE_ID": "m"}
        )
    )


AGENT_SCAN_CMD = (
    "PUSH_KEY='pk-1234' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' "
    "TENANT_ID='tid-1' bash '/home/u/.claude/hooks/snyk-agent-guard.sh' --client claude-code"
)

OTHER_CMD = "some-other-tool hook --client claude-code"

AGENTGUARD_CMD = (
    "PUSH_KEY='pk-old' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' "
    "'/usr/local/bin/agentguard' hook --client claude-code"
)


def _claude_group(command: str, matcher: str | None = None) -> dict:
    g: dict = {"hooks": [{"type": "command", "command": command}]}
    if matcher:
        g["matcher"] = matcher
    return g


def _cursor_entry(command: str) -> dict:
    return {"command": command}


def _write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


def _guard_backup(path: Path) -> Path:
    """Where install backs up ``path`` (Guard's own name, unlike a plain ``.backup``)."""
    return Path(f"{path}.snyk-agent-guard.backup")


def _setup_claude_hooks(cmd: str, path: Path) -> None:
    settings, _, preserved = _prepare_claude_config(cmd, path)
    _write_config(settings, path, preserved, client="claude")


def _setup_cursor_hooks(cmd: str, path: Path) -> None:
    data, _, preserved = _prepare_cursor_config(cmd, path)
    _write_config(data, path, preserved, client="cursor")


def _flat_hook_command_strings(path: Path) -> list[str]:
    """Every command string in a flat hooks file, whichever script key carries it.

    A Copilot entry keeps its script under ``bash`` or ``powershell`` (see
    ``_copilot_command_entry``), so a read of ``command`` alone returns ``None`` for
    every entry — an assertion built on it holds whether or not the hook is still there.
    """
    return [
        value
        for entries in json.loads(path.read_text()).get("hooks", {}).values()
        for entry in entries
        for key, value in entry.items()
        if key != "type" and isinstance(value, str)
    ]


def _setup_copilot_hooks(cmd: str, path: Path) -> None:
    data, _, preserved = _prepare_copilot_config(cmd, path)
    _write_config(data, path, preserved, client="github-copilot")


def _setup_codex_hooks(cmd: str, path: Path) -> None:
    data, _, preserved = _prepare_codex_config(cmd, path)
    _write_config(data, path, preserved, client="codex")


def _setup_codex_managed_hooks(cmd: str, path: Path) -> None:
    content, _ = _prepare_codex_managed_config(cmd, path)
    _write_codex_managed_config(content, path)


def _uninstall_test_client(client: str, path: Path) -> None:
    _uninstall_hooks(path, client=client)


def _detect_test_client(client: str, path: Path) -> dict | None:
    detect = {
        "claude": _detect_claude_install,
        "cursor": _detect_cursor_install,
        "codex": _detect_codex_install,
        "github-copilot": _detect_copilot_install,
    }[client]
    return detect(path)


# ===================================================================
# Unit tests for pure helpers
# ===================================================================


class TestIsAgentScanCommand:
    def test_matches_bash_format(self):
        assert _is_agent_scan_command("PUSH_KEY='x' bash snyk-agent-guard.sh --client c")

    def test_matches_bash_full_command(self):
        assert _is_agent_scan_command(
            "PUSH_KEY='pk-1234' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' "
            "bash '/home/u/.claude/hooks/snyk-agent-guard.sh' --client claude-code"
        )

    def test_matches_powershell_format(self):
        assert _is_agent_scan_command(
            "powershell -File 'snyk-agent-guard.ps1' -Client claude-code -PushKey 'pk' -RemoteUrl 'url'"
        )

    def test_matches_command_without_values(self):
        assert _is_agent_scan_command("bash '/home/u/.claude/hooks/snyk-agent-guard.sh' --client claude-code")
        assert _is_agent_scan_command("bash /home/u/.claude/hooks/snyk-agent-guard-discover.sh --client 'cursor'")
        assert _is_agent_scan_command("powershell -File 'C:\\h\\snyk-agent-guard.ps1' -Client codex")

    def test_no_match_similarly_named_script(self):
        assert not _is_agent_scan_command("bash /home/u/hooks/my-snyk-agent-guard.sh --client claude-code")
        assert not _is_agent_scan_command("bash /home/u/hooks/snyk-agent-guard.sh.bak --client claude-code")

    def test_no_match_push_key_without_snyk_agent_guard(self):
        assert not _is_agent_scan_command("PUSH_KEY='pk' bash /some/other-tool.sh --client claude")

    def test_no_match_other_tool(self):
        assert not _is_agent_scan_command("some-other-tool hook --client claude")

    def test_no_match_agentguard(self):
        assert not _is_agent_scan_command("PUSH_KEY='pk' /usr/local/bin/agentguard hook --client claude-code")

    def test_no_match_empty(self):
        assert not _is_agent_scan_command("")

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("cat /tmp/snyk-agent-guard.sh", id="cat"),
            pytest.param("vim snyk-agent-guard.sh", id="vim"),
            pytest.param("grep foo ~/.claude/hooks/snyk-agent-guard.sh", id="grep"),
            pytest.param("cp snyk-agent-guard.ps1 backup/", id="cp"),
            pytest.param("bash wrapper.sh /p/snyk-agent-guard.sh --client c", id="wrapper-argument"),
            pytest.param("bash /p/snyk-agent-guard.sh", id="no-client"),
            pytest.param("mybash /p/snyk-agent-guard.sh --client c", id="other-interpreter"),
            pytest.param("powershell -Command 'Get-Content C:\\h\\snyk-agent-guard.ps1' -Client c", id="ps-no-file"),
        ],
    )
    def test_no_match_command_that_only_mentions_the_script(self, command):
        """A customer hook that references the script is theirs: install must not replace it
        and uninstall must not delete it."""
        assert not _is_agent_scan_command(command)

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param(
                'PUSH_KEY="$SNYK_PK" REMOTE_HOOKS_BASE_URL="$API" bash \'/p/hooks/snyk-agent-guard.sh\' --client cursor',
                id="placeholders",
            ),
            # Earlier builds of this version also wrote --from-env; re-install must still replace those.
            pytest.param(
                "PUSH_KEY=\"$SNYK_PK\" bash '/p/hooks/snyk-agent-guard.sh' --client cursor --from-env",
                id="earlier-from-env",
            ),
            pytest.param(
                "powershell -File 'C:\\h\\snyk-agent-guard-discover.ps1' -Client codex -Scope servers -FromEnv",
                id="ps-discover-earlier-from-env",
            ),
            pytest.param(
                "PUSH_KEY='' PUSHKEY='' ADS_TOKEN_COMMAND='/x' TENANT_ID='t' bash '/p/snyk-agent-guard.sh' --client codex",
                id="legacy-machine-identity",
            ),
            pytest.param(
                "bash '/home/o'\"'\"'brien/.claude/hooks/snyk-agent-guard.sh' --client claude-code",
                id="bash-apostrophe",
            ),
            pytest.param(
                "powershell -File 'C:\\Users\\o''brien\\hooks\\snyk-agent-guard.ps1' -Client claude-code",
                id="ps-apostrophe",
            ),
            pytest.param("bash '/home/u/My Folder/hooks/snyk-agent-guard.sh' --client claude-code", id="spaces"),
            pytest.param(
                'PUSH_KEY="$PUSH_KEY" bash "${PLUGIN_ROOT}/scripts/snyk-agent-guard.sh" --client claude-code',
                id="double-quoted",
            ),
            pytest.param(
                "command = \"PUSH_KEY='pk' bash '/home/u/.codex/hooks/snyk-agent-guard.sh' --client codex\"",
                id="toml-line",
            ),
            pytest.param(
                "command = \"powershell -File 'C:\\\\h\\\\snyk-agent-guard.ps1' -Client codex\"", id="toml-line-windows"
            ),
        ],
    )
    def test_matches_every_shape_guard_writes(self, command):
        assert _is_agent_scan_command(command)

    @pytest.mark.parametrize("is_windows", [False, True], ids=["posix", "windows"])
    def test_matches_the_commands_install_builds(self, is_windows):
        script = Path(
            r"C:\Users\o'brien\hooks\snyk-agent-guard.ps1" if is_windows else "/home/o'brien/hooks/snyk-agent-guard.sh"
        )
        discover = script.with_name(script.name.replace("guard.", "guard-discover."))
        with patch(f"{_G}.IS_WINDOWS", is_windows):
            commands = [
                _build_hook_command(script, "cursor"),
                _build_hook_command(script, "cursor", prefix=('PUSH_KEY="$PK"',)),
                guard_module._build_discover_hook_command(discover, "cursor"),
            ]
        assert all(_is_agent_scan_command(c) for c in commands), commands


class TestShellQuote:
    def test_simple(self):
        assert _shell_quote("hello") == "'hello'"

    def test_with_single_quote(self):
        assert _shell_quote("it's") == "'it'\"'\"'s'"

    def test_empty(self):
        assert _shell_quote("") == "''"


class TestMaskKey:
    def test_short_key(self):
        assert _mask_key("abcd") == "abcd"

    def test_exactly_8(self):
        assert _mask_key("12345678") == "12345678"

    def test_long_key(self):
        assert _mask_key("abcdefghijklmnop") == "abcd...mnop"


class TestCompactEvents:
    def test_empty(self):
        assert _compact_events([]) == "(no hooks)"

    def test_one(self):
        assert _compact_events(["A"]) == "(A)"

    def test_two(self):
        assert _compact_events(["A", "B"]) == "(A, B)"

    def test_three(self):
        assert _compact_events(["A", "B", "C"]) == "(A, B + 1 more)"

    def test_nine(self):
        assert _compact_events(list("ABCDEFGHI")) == "(A, B + 7 more)"


class TestExtractEnvFromCmd:
    def test_single_quoted(self):
        assert _extract_env_from_cmd("PUSH_KEY='abc-123' bash x", "PUSH_KEY") == "abc-123"

    def test_unquoted(self):
        assert _extract_env_from_cmd("PUSH_KEY=abc123 bash x", "PUSH_KEY") == "abc123"

    def test_missing(self):
        assert _extract_env_from_cmd("bash x", "PUSH_KEY") == ""

    def test_multiple_keys(self):
        cmd = "PUSH_KEY='pk' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' bash x"
        assert _extract_env_from_cmd(cmd, "PUSH_KEY") == "pk"
        assert _extract_env_from_cmd(cmd, "REMOTE_HOOKS_BASE_URL") == "https://api.snyk.io"

    def test_tenant_id(self):
        cmd = "PUSH_KEY='pk' TENANT_ID='tid-1' bash x"
        assert _extract_env_from_cmd(cmd, "TENANT_ID") == "tid-1"


@pytest.mark.parametrize(
    "variant,is_windows,expected",
    [
        ("main", False, "bash '/x/snyk-agent-guard.sh' --client claude-code"),
        ("main", True, "powershell -File 'C:\\hooks\\snyk-agent-guard.ps1' -Client claude-code"),
        ("discover", False, "bash '/x/snyk-agent-guard-discover.sh' --client 'claude-code' --scope servers"),
        (
            "discover",
            True,
            "powershell -File 'C:\\hooks\\snyk-agent-guard-discover.ps1' -Client claude-code -Scope servers",
        ),
    ],
)
def test_build_hook_command_preserves_exact_output(variant, is_windows, expected):
    script_path = Path(
        r"C:\hooks\snyk-agent-guard.ps1"
        if is_windows and variant == "main"
        else r"C:\hooks\snyk-agent-guard-discover.ps1"
        if is_windows
        else f"/x/snyk-agent-guard{'-discover' if variant == 'discover' else ''}.sh"
    )

    with patch(f"{_G}.IS_WINDOWS", is_windows):
        if variant == "main":
            command = _build_hook_command(script_path, "claude-code")
        else:
            command = guard_module._build_discover_hook_command(script_path, "claude-code")

    assert command == expected
    assert _is_agent_scan_command(command)


class TestBuildHookCommand:
    """Hook commands carry no values: the scripts read them from the guard config file."""

    @pytest.mark.parametrize("is_windows", [False, True])
    def test_commands_carry_no_values(self, is_windows):
        script = Path(r"C:\x\snyk-agent-guard.ps1" if is_windows else "/x/snyk-agent-guard.sh")
        with patch(f"{_G}.IS_WINDOWS", is_windows):
            commands = [
                _build_hook_command(script, "claude-code"),
                guard_module._build_discover_hook_command(script, "claude-code"),
            ]
        for cmd in commands:
            for marker in ("PUSH_KEY", "REMOTE_HOOKS_BASE_URL", "TENANT_ID", "MACHINE_ID", "AGENT_SCAN_COMMAND"):
                assert marker not in cmd
            for param in ("-PushKey", "-RemoteUrl", "-TenantId", "-MachineId", "-AgentScanCommand"):
                assert param not in cmd

    def test_bash_quotes_the_script_path(self):
        with patch(f"{_G}.IS_WINDOWS", False):
            cmd = _build_hook_command(Path("/Users/O'Brien/hooks/snyk-agent-guard.sh"), "cursor")
        assert cmd == "bash '/Users/O'\"'\"'Brien/hooks/snyk-agent-guard.sh' --client cursor"

    def test_powershell_escapes_single_quotes_in_the_script_path(self):
        script_path = Path("C:/Users/O'Brien/hook.ps1")
        cmd = _build_hook_command_powershell(script_path, "codex")
        expected_path = str(script_path).replace("'", "''")
        assert cmd == f"powershell -File '{expected_path}' -Client codex"


class TestAgentScanCommand:
    def test_uses_environment_value(self, monkeypatch):
        monkeypatch.setenv("AGENT_SCAN_COMMAND", "cd /repo; uv run -m src.agent_scan.cli")
        monkeypatch.setattr(sys, "frozen", True, raising=False)

        assert guard_module._agent_scan_command() == "cd /repo; uv run -m src.agent_scan.cli"

    def test_frozen_runtime_uses_absolute_current_executable(self, tmp_path, monkeypatch):
        monkeypatch.delenv("AGENT_SCAN_COMMAND", raising=False)
        executable = tmp_path / "dist" / "snyk-agent-scan"
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "executable", str(executable))

        assert guard_module._agent_scan_command() == str(executable.absolute())

    @pytest.mark.parametrize("value", ["", "   "])
    def test_blank_environment_value_uses_runtime_fallback(self, tmp_path, monkeypatch, value):
        monkeypatch.setenv("AGENT_SCAN_COMMAND", value)
        executable = tmp_path / "dist" / "snyk-agent-scan"
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "executable", str(executable))

        assert guard_module._agent_scan_command() == str(executable.absolute())

    def test_uv_runtime_uses_sibling_console_script(self, tmp_path, monkeypatch):
        monkeypatch.delenv("AGENT_SCAN_COMMAND", raising=False)
        bin_dir = tmp_path / ".venv" / "bin"
        bin_dir.mkdir(parents=True)
        console_script = bin_dir / "snyk-agent-scan"
        console_script.write_text("#!/bin/sh\n")
        console_script.chmod(0o755)
        monkeypatch.setattr(sys, "frozen", False, raising=False)
        monkeypatch.setattr(sys, "executable", str(bin_dir / "python"))

        with patch(f"{_G}.IS_WINDOWS", False):
            command = guard_module._agent_scan_command()

        assert command == str(console_script.absolute())

    def test_windows_uv_runtime_uses_sibling_console_executable(self, tmp_path, monkeypatch):
        monkeypatch.delenv("AGENT_SCAN_COMMAND", raising=False)
        scripts_dir = tmp_path / ".venv" / "Scripts"
        scripts_dir.mkdir(parents=True)
        console_script = scripts_dir / "snyk-agent-scan.exe"
        console_script.write_text("binary")
        console_script.chmod(0o755)
        monkeypatch.setattr(sys, "frozen", False, raising=False)
        monkeypatch.setattr(sys, "executable", str(scripts_dir / "python.exe"))

        with patch(f"{_G}.IS_WINDOWS", True):
            command = guard_module._agent_scan_command()

        assert command == str(console_script.absolute())

    def test_returns_none_when_runtime_cannot_be_resolved(self, tmp_path, monkeypatch):
        monkeypatch.delenv("AGENT_SCAN_COMMAND", raising=False)
        monkeypatch.setattr(sys, "frozen", False, raising=False)
        monkeypatch.setattr(sys, "executable", str(tmp_path / "bin" / "python"))

        with patch(f"{_G}.IS_WINDOWS", False):
            command = guard_module._agent_scan_command()

        assert command is None


class TestBuildDiscoverHookCommand:
    @pytest.mark.parametrize(
        "client, expected_field",
        [("claude-code", "cwd"), ("cursor", "workspace_roots"), ("codex", "cwd")],
    )
    def test_client_payload_fields_match_hook_schemas(self, client, expected_field):
        from agent_scan.hook_events import HOOK_CLIENTS

        assert HOOK_CLIENTS[client].target_folder_field == expected_field

    @pytest.mark.parametrize("client", ["claude-code", "cursor", "codex"])
    def test_builds_bash_command_for_each_client(self, client):
        with patch(f"{_G}.IS_WINDOWS", False):
            command = guard_module._build_discover_hook_command(Path("/x/snyk-agent-guard-discover.sh"), client)

        assert command == f"bash '/x/snyk-agent-guard-discover.sh' --client '{client}' --scope servers"
        assert _is_agent_scan_command(command)

    @pytest.mark.parametrize("client", ["claude-code", "cursor", "codex"])
    def test_builds_powershell_command_for_each_client(self, client):
        with patch(f"{_G}.IS_WINDOWS", True):
            command = guard_module._build_discover_hook_command(Path(r"C:\hooks\snyk-agent-guard-discover.ps1"), client)

        assert command == (
            rf"powershell -File 'C:\hooks\snyk-agent-guard-discover.ps1' -Client {client} -Scope servers"
        )

    def test_powershell_escapes_single_quotes_in_paths(self):
        with patch(f"{_G}.IS_WINDOWS", True):
            command = guard_module._build_discover_hook_command(Path(r"C:\Users\O'Brien\discover.ps1"), "claude-code")

        assert r"-File 'C:\Users\O''Brien\discover.ps1'" in command


class TestHookInvocationRenderers:
    """The test event runs the script with no values: it must read the guard config file."""

    def test_render_argv_posix(self):
        script_path = Path("/hooks/snyk-agent-guard.sh")
        invocation = guard_module._HookInvocation(script_path=script_path, hook_client="claude-code")
        with patch(f"{_G}.IS_WINDOWS", False):
            argv = guard_module._render_argv(invocation)
        # str(Path) follows the host flavour, so compare against it rather than a hardcoded separator
        assert argv == ["bash", str(script_path), "--client", "claude-code"]

    def test_render_argv_windows(self):
        script_path = Path(r"C:\hooks\snyk-agent-guard.ps1")
        invocation = guard_module._HookInvocation(script_path=script_path, hook_client="codex")
        with patch(f"{_G}.IS_WINDOWS", True):
            argv = guard_module._render_argv(invocation)
        assert argv == ["powershell", "-File", str(script_path), "-Client", "codex"]

    @pytest.mark.parametrize(
        "is_windows, expected_tail",
        [(False, ["--client", "cursor", "--scope", "servers"]), (True, ["-Client", "cursor", "-Scope", "servers"])],
    )
    def test_render_argv_carries_discovery_scope(self, is_windows, expected_tail):
        """The discovery trampoline forwards its arguments to ``guard discover``, so scope travels in argv."""
        invocation = guard_module._HookInvocation(
            script_path=Path("/hooks/snyk-agent-guard-discover.sh"), hook_client="cursor", scope="servers"
        )
        with patch(f"{_G}.IS_WINDOWS", is_windows):
            argv = guard_module._render_argv(invocation)
        assert argv[-4:] == expected_tail


class TestPrepareClaudeDiscoveryHook:
    discover_command = "PUSH_KEY='pk' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' bash '/x/snyk-agent-guard-discover.sh' --client 'claude-code' --scope servers"

    def test_adds_separate_async_matcherless_session_start_group(self, tmp_path):
        with patch(f"{_G}.IS_WINDOWS", False):
            settings, _, _ = _prepare_claude_config(
                AGENT_SCAN_CMD,
                tmp_path / "settings.json",
                discover_command=self.discover_command,
            )

        for event in CLAUDE_HOOK_EVENTS:
            expected_count = 2 if event == "SessionStart" else 1
            assert len(settings["hooks"][event]) == expected_count
        assert settings["hooks"]["SessionStart"][1] == {
            "hooks": [{"type": "command", "command": self.discover_command, "async": True}]
        }

    def test_none_preserves_current_hook_shape(self, tmp_path):
        settings, _, _ = _prepare_claude_config(
            AGENT_SCAN_CMD,
            tmp_path / "settings.json",
            discover_command=None,
        )

        assert all(len(settings["hooks"][event]) == 1 for event in CLAUDE_HOOK_EVENTS)

    def test_windows_discovery_entry_uses_powershell_shell(self, tmp_path):
        with patch(f"{_G}.IS_WINDOWS", True):
            settings, _, _ = _prepare_claude_config(
                AGENT_SCAN_CMD,
                tmp_path / "settings.json",
                discover_command=self.discover_command,
            )

        assert settings["hooks"]["SessionStart"][1] == {
            "hooks": [
                {
                    "type": "command",
                    "command": self.discover_command,
                    "async": True,
                    "shell": "powershell",
                }
            ]
        }

    def test_reprepare_is_idempotent(self, tmp_path):
        path = tmp_path / "settings.json"
        settings, _, preserved = _prepare_claude_config(
            AGENT_SCAN_CMD,
            path,
            discover_command=self.discover_command,
        )
        _write_config(settings, path, preserved, client="claude")

        _, diff, _ = _prepare_claude_config(
            AGENT_SCAN_CMD,
            path,
            discover_command=self.discover_command,
        )

        assert diff == {"added": {}, "modified": {}, "removed": {}}


class TestPrepareCursorDiscoveryHook:
    discover_command = "PUSH_KEY='pk' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' bash '/x/snyk-agent-guard-discover.sh' --client 'cursor' --scope servers"

    def test_adds_flat_session_start_entry(self, tmp_path):
        data, _, _ = _prepare_cursor_config(
            AGENT_SCAN_CMD,
            tmp_path / "hooks.json",
            discover_command=self.discover_command,
        )

        assert data["hooks"]["sessionStart"][1] == {"command": self.discover_command}

    def test_none_preserves_current_hook_shape(self, tmp_path):
        data, _, _ = _prepare_cursor_config(
            AGENT_SCAN_CMD,
            tmp_path / "hooks.json",
            discover_command=None,
        )

        assert all(len(data["hooks"][event]) == 1 for event in CURSOR_HOOK_EVENTS)

    def test_reprepare_is_idempotent(self, tmp_path):
        path = tmp_path / "hooks.json"
        data, _, preserved = _prepare_cursor_config(
            AGENT_SCAN_CMD,
            path,
            discover_command=self.discover_command,
        )
        _write_config(data, path, preserved, client="cursor")

        _, diff, _ = _prepare_cursor_config(
            AGENT_SCAN_CMD,
            path,
            discover_command=self.discover_command,
        )

        assert diff == {"added": {}, "modified": {}, "removed": {}}

    def test_uninstall_removes_discovery_entry(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"version": 1, "user": True})
        data, _, preserved = _prepare_cursor_config(
            AGENT_SCAN_CMD,
            path,
            discover_command=self.discover_command,
        )
        _write_config(data, path, preserved, client="cursor")

        _uninstall_test_client("cursor", path)

        assert not any(
            self.discover_command == entry.get("command")
            for entries in json.loads(path.read_text())["hooks"].values()
            for entry in entries
        )


COPILOT_AGENT_SCAN_CMD = (
    "PUSH_KEY='pk-1234' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' "
    "TENANT_ID='tid-1' bash '/home/u/.copilot/hooks/snyk-agent-guard.sh' --client github-copilot"
)

COPILOT_OTHER_CMD = "some-other-hook --flag"
COPILOT_SCRIPT_KEY = "powershell" if guard_module.IS_WINDOWS else "bash"

COPILOT_AGENTGUARD_CMD = "PUSH_KEY='pk-old' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' '/usr/local/bin/agentguard' hook --client github-copilot"


class TestPrepareGitHubCopilotDiscoveryHook:
    discover_command = "PUSH_KEY='pk' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' bash '/x/snyk-agent-guard-discover.sh' --client 'github-copilot' --scope servers"

    def test_adds_flat_session_start_entry(self, tmp_path):
        data, _, _ = _prepare_copilot_config(
            COPILOT_AGENT_SCAN_CMD,
            tmp_path / "snyk-agent-guard.json",
            discover_command=self.discover_command,
        )

        assert data["hooks"]["SessionStart"][1] == {"type": "command", COPILOT_SCRIPT_KEY: self.discover_command}

    def test_none_preserves_current_hook_shape(self, tmp_path):
        data, _, _ = _prepare_copilot_config(
            COPILOT_AGENT_SCAN_CMD,
            tmp_path / "snyk-agent-guard.json",
            discover_command=None,
        )

        assert all(len(data["hooks"][event]) == 1 for event in COPILOT_HOOK_EVENTS)
        assert all(
            data["hooks"][event][0] == {"type": "command", COPILOT_SCRIPT_KEY: COPILOT_AGENT_SCAN_CMD}
            for event in COPILOT_HOOK_EVENTS
        )

    def test_reprepare_is_idempotent(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        data, _, preserved = _prepare_copilot_config(
            COPILOT_AGENT_SCAN_CMD,
            path,
            discover_command=self.discover_command,
        )
        _write_config(data, path, preserved, client="github-copilot")

        _, diff, _ = _prepare_copilot_config(
            COPILOT_AGENT_SCAN_CMD,
            path,
            discover_command=self.discover_command,
        )

        assert diff == {"added": {}, "modified": {}, "removed": {}}

    def test_uninstall_removes_discovery_entry(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        _write(path, {"version": 1, "user": True})
        data, _, preserved = _prepare_copilot_config(
            COPILOT_AGENT_SCAN_CMD,
            path,
            discover_command=self.discover_command,
        )
        _write_config(data, path, preserved, client="github-copilot")
        # Asserted before as well as after: the entry is written under the platform's
        # script key, so a check that never sees that key would pass on an install that
        # was left in place.
        assert self.discover_command in _flat_hook_command_strings(path)

        _uninstall_test_client("github-copilot", path)

        assert self.discover_command not in _flat_hook_command_strings(path)


class TestPrepareCodexDiscoveryHook:
    discover_command = "PUSH_KEY='pk' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' bash '/x/snyk-agent-guard-discover.sh' --client 'codex' --scope servers"

    def test_adds_async_matcherless_session_start_group(self, tmp_path):
        data, _, _ = _prepare_codex_config(
            AGENT_SCAN_CMD,
            tmp_path / "hooks.json",
            discover_command=self.discover_command,
        )

        assert data["hooks"]["SessionStart"][1] == {
            "hooks": [{"type": "command", "command": self.discover_command, "async": True}]
        }

    def test_none_preserves_current_hook_shape(self, tmp_path):
        data, _, _ = _prepare_codex_config(
            AGENT_SCAN_CMD,
            tmp_path / "hooks.json",
            discover_command=None,
        )

        assert all(len(data["hooks"][event]) == 1 for event in CODEX_HOOK_EVENTS)

    def test_reprepare_is_idempotent(self, tmp_path):
        path = tmp_path / "hooks.json"
        data, _, preserved = _prepare_codex_config(
            AGENT_SCAN_CMD,
            path,
            discover_command=self.discover_command,
        )
        _write_config(data, path, preserved, client="codex")

        _, diff, _ = _prepare_codex_config(
            AGENT_SCAN_CMD,
            path,
            discover_command=self.discover_command,
        )

        assert diff == {"added": {}, "modified": {}, "removed": {}}

    def test_uninstall_removes_discovery_entry(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"user": True})
        data, _, preserved = _prepare_codex_config(
            AGENT_SCAN_CMD,
            path,
            discover_command=self.discover_command,
        )
        _write_config(data, path, preserved, client="codex")

        _uninstall_test_client("codex", path)

        assert json.loads(path.read_text()) == {"user": True}


class TestJsonConfigEncoding:
    @pytest.mark.parametrize("content", [b"", b" \t\r\n", codecs.BOM_UTF8, codecs.BOM_UTF8 + b" \r\n"])
    def test_install_treats_blank_config_as_empty(self, tmp_path, content):
        path = tmp_path / "settings.json"
        path.write_bytes(content)
        assert _detect_claude_install(path) is None

        _setup_claude_hooks(AGENT_SCAN_CMD, path)

        assert _detect_claude_install(path) is not None
        assert path.read_bytes().startswith(codecs.BOM_UTF8) == content.startswith(codecs.BOM_UTF8)
        assert _guard_backup(path).read_bytes() == content

    def test_bom_and_user_content_survive_install_and_uninstall(self, tmp_path):
        path = tmp_path / "settings.json"
        user_config = {"label": "café"}
        path.write_text(json.dumps(user_config, ensure_ascii=False), encoding="utf-8-sig")
        original = path.read_bytes()

        _setup_claude_hooks(AGENT_SCAN_CMD, path)

        installed = path.read_bytes()
        assert installed.startswith(codecs.BOM_UTF8)
        assert _detect_claude_install(path) is not None
        assert _guard_backup(path).read_bytes() == original

        config, _, preserved = _prepare_claude_config(AGENT_SCAN_CMD, path)
        assert _write_config(config, path, preserved, client="claude") is False
        assert path.read_bytes() == installed
        assert _guard_backup(path).read_bytes() == original

        _setup_claude_hooks(AGENT_SCAN_CMD.replace("pk-1234", "pk-new"), path)
        guard_free_backup = _guard_backup(path).read_bytes()
        assert guard_free_backup.startswith(codecs.BOM_UTF8)

        _uninstall_test_client("claude", path)

        assert path.read_bytes() == guard_free_backup
        assert json.loads(path.read_text(encoding="utf-8-sig")) == user_config


class TestWriteConfig:
    def test_unknown_client_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="Unknown client: unknown"):
            guard_module._write_client_config("unknown", tmp_path / "hooks.json", {}, None, 0)

    def test_returns_false_and_prints_nothing_when_content_unchanged(self, tmp_path, capsys):
        path = tmp_path / "hooks.json"
        config = {"hooks": {}}
        assert _write_config(config, path, 0, client="cursor") is True
        capsys.readouterr()

        assert _write_config(config, path, 0, client="cursor") is False

        assert capsys.readouterr().out == ""
        assert not _guard_backup(path).exists()

    def test_returns_true_and_backs_up_when_content_changed(self, tmp_path, capsys):
        path = tmp_path / "hooks.json"
        original = {"version": 1}
        updated = {"version": 1, "hooks": {}}
        assert _write_config(original, path, 0, client="cursor") is True
        capsys.readouterr()

        assert _write_config(updated, path, 0, client="cursor") is True

        backup = _guard_backup(path)
        assert json.loads(backup.read_text()) == original
        assert json.loads(path.read_text()) == updated
        output = capsys.readouterr().out
        assert "Backed up" in output
        assert "Written" in output

    def test_creates_parent_directory_when_missing(self, tmp_path):
        path = tmp_path / "missing" / "nested" / "hooks.json"

        assert _write_config({"hooks": {}}, path, 0, client="cursor") is True

        assert json.loads(path.read_text()) == {"hooks": {}}

    def test_preserved_note_omitted_when_zero(self, tmp_path, capsys):
        _write_config({"hooks": {}}, tmp_path / "hooks.json", 0, client="cursor")

        output = capsys.readouterr().out
        assert "Written" in output
        assert "other hook(s) preserved" not in output

    def test_preserved_note_included_when_nonzero(self, tmp_path, capsys):
        _write_config({"hooks": {}}, tmp_path / "hooks.json", 2, client="cursor")

        # rich soft-wraps the line at the terminal width, so collapse whitespace first
        assert "(2 other hook(s) preserved)" in " ".join(capsys.readouterr().out.split())

    def test_codex_managed_writer_is_not_routed_through_write_config(self, tmp_path):
        path = tmp_path / "requirements.toml"
        with (
            patch(f"{_G}._write_config") as write,
            patch(f"{_G}._write_codex_managed_config", return_value=True) as write_managed,
        ):
            result = guard_module._write_client_config("codex", path, None, "toml-content", 2)

        assert result is True
        write.assert_not_called()
        write_managed.assert_called_once_with("toml-content", path)


class TestAtomicConfigWrites:
    """Config writers replace files atomically instead of truncating them in place."""

    @pytest.mark.parametrize(
        "write",
        [
            lambda path: guard_module._write_json(path, {"hooks": {}}),
            lambda path: guard_module._write_json_if_changed(path, {"hooks": {}}, client="claude"),
            lambda path: _write_codex_managed_config("[hooks]\n", path),
        ],
        ids=["write_json", "write_json_if_changed", "codex_managed"],
    )
    def test_creates_new_file_and_parent_directory(self, tmp_path, write):
        path = tmp_path / "missing" / "nested" / "config"

        write(path)

        assert path.is_file()
        assert path.read_text(encoding="utf-8") in ('{\n  "hooks": {}\n}\n', "[hooks]\n")

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
    def test_new_file_gets_umask_based_permissions(self, tmp_path):
        path = tmp_path / "settings.json"
        old_umask = os.umask(0o027)
        try:
            guard_module._write_json(path, {"hooks": {}})
        finally:
            os.umask(old_umask)

        assert stat.S_IMODE(path.stat().st_mode) == 0o640

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
    @pytest.mark.parametrize(
        "write",
        [
            lambda path: guard_module._write_json(path, {"hooks": {}}),
            lambda path: guard_module._write_json_if_changed(path, {"hooks": {}}, client="claude"),
            lambda path: _write_codex_managed_config("[hooks]\n", path),
        ],
        ids=["write_json", "write_json_if_changed", "codex_managed"],
    )
    def test_overwrite_preserves_existing_mode(self, tmp_path, write):
        path = tmp_path / "settings.json"
        path.write_text('{"old": true}\n', encoding="utf-8")
        path.chmod(0o600)

        write(path)

        assert path.read_text(encoding="utf-8") != '{"old": true}\n'
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
    def test_symlinked_config_stays_symlink_and_target_is_updated(self, tmp_path):
        dotfiles = tmp_path / "dotfiles"
        dotfiles.mkdir()
        real = dotfiles / "settings.json"
        real.write_text('{"old": true}\n', encoding="utf-8")
        link_dir = tmp_path / ".claude"
        link_dir.mkdir()
        link = link_dir / "settings.json"
        link.symlink_to(real)

        assert guard_module._write_json_if_changed(link, {"hooks": {}}, client="claude") is True

        assert link.is_symlink()
        assert link.resolve() == real.resolve()
        assert json.loads(real.read_text(encoding="utf-8")) == {"hooks": {}}

    @pytest.mark.parametrize(
        "write",
        [
            lambda path: guard_module._write_json(path, {"hooks": {}}),
            lambda path: guard_module._write_json_if_changed(path, {"hooks": {}}, client="claude"),
            lambda path: _write_codex_managed_config("[hooks]\n", path),
        ],
        ids=["write_json", "write_json_if_changed", "codex_managed"],
    )
    def test_failed_replace_leaves_original_intact(self, tmp_path, write):
        path = tmp_path / "settings.json"
        original = b'{\n  "keep": "me"\n}\n'
        path.write_bytes(original)

        with (
            patch(f"{_G}.os.replace", side_effect=OSError("No space left on device")),
            pytest.raises(OSError, match="No space left"),
        ):
            write(path)

        assert path.read_bytes() == original

    def test_failure_while_writing_content_leaves_original_intact(self, tmp_path):
        path = tmp_path / "settings.json"
        original = b'{"keep": "me"}\n'
        path.write_bytes(original)

        with (
            patch(f"{_G}.os.fsync", side_effect=KeyboardInterrupt),
            pytest.raises(KeyboardInterrupt),
        ):
            guard_module._write_json(path, {"hooks": {}})

        assert path.read_bytes() == original

    def test_non_ascii_content_round_trips_as_utf8(self, tmp_path):
        path = tmp_path / "requirements.toml"
        content = "# caf\u00e9 \u2713\n[hooks]\n"

        assert _write_codex_managed_config(content, path) is True
        assert _write_codex_managed_config(content, path) is False

        assert path.read_bytes().decode("utf-8").replace("\r\n", "\n") == content


def _prepare_user_json_config(client: str, path: Path) -> tuple[dict, int]:
    """Prepare a user-level JSON install for *client*: (new_config, preserved)."""
    prepare, command = {
        "claude": (_prepare_claude_config, AGENT_SCAN_CMD),
        "cursor": (_prepare_cursor_config, CURSOR_AGENT_SCAN_CMD),
        "codex": (_prepare_codex_config, CODEX_AGENT_SCAN_CMD),
    }[client]
    config, _, preserved = prepare(command, path)
    return config, preserved


_NON_ASCII_USER_VALUES = {
    "theme": "caf\u00e9 \u2615",
    "\u540d\u524d": "\u30c6\u30b9\u30c8",
    "emoji": "\U0001f600",
}


class TestNonAsciiConfigRoundTrip:
    """Rewritten configs keep the user's non-ASCII text literal, not as \\u escapes."""

    @staticmethod
    def _read_text(path: Path) -> str:
        return path.read_bytes().decode("utf-8")

    def _assert_user_values_literal(self, path: Path) -> None:
        text = self._read_text(path)
        assert "\\u" not in text
        for key, value in _NON_ASCII_USER_VALUES.items():
            assert key in text
            assert value in text
        data = json.loads(text)
        for key, value in _NON_ASCII_USER_VALUES.items():
            assert data[key] == value

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_install_then_uninstall_keeps_non_ascii_literal(self, tmp_path, client):
        path = tmp_path / "config.json"
        path.write_bytes((json.dumps(_NON_ASCII_USER_VALUES, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))

        config, preserved = _prepare_user_json_config(client, path)
        assert _write_config(config, path, preserved, client=client) is True
        self._assert_user_values_literal(path)

        # Re-installing compares against the literal text on disk, so it is a no-op.
        config, preserved = _prepare_user_json_config(client, path)
        assert _write_config(config, path, preserved, client=client) is False

        _uninstall_test_client(client, path)
        self._assert_user_values_literal(path)
        assert not json.loads(self._read_text(path)).get("hooks")

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_lone_surrogate_stays_escaped_and_does_not_crash(self, tmp_path, client):
        # A lone surrogate cannot be encoded as UTF-8, so it must be written back
        # as an escape; the rest of the file still keeps its literal characters.
        path = tmp_path / "config.json"
        path.write_bytes('{\n  "note": "\\ud800 caf\u00e9"\n}\n'.encode())

        config, preserved = _prepare_user_json_config(client, path)
        _write_config(config, path, preserved, client=client)
        _uninstall_test_client(client, path)

        text = self._read_text(path)
        assert '"note": "\\ud800 caf\u00e9"' in text
        assert json.loads(text)["note"] == "\ud800 caf\u00e9"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX discovery script")
class TestDiscoveryHookScriptFiles:
    def test_copy_writes_executable_discovery_script_next_to_forwarder(self, tmp_path):
        config = tmp_path / "settings.json"

        discover_script = guard_module._discover_script_path(config)
        guard_module._copy_hook_script(discover_script)

        # Copied verbatim: the release-signed script must not be altered at install time.
        assert discover_script.read_bytes() == _get_script_path("snyk-agent-guard-discover.sh").read_bytes()
        assert os.access(discover_script, os.X_OK)

    def test_copy_reports_discovery_script_checksums(self, tmp_path):
        import hashlib

        config = tmp_path / "settings.json"
        discover_script = guard_module._discover_script_path(config)
        script = guard_module._copy_hook_script(discover_script)

        assert script.current_checksum is None
        assert script.new_checksum == hashlib.sha256(discover_script.read_bytes()).hexdigest()

        discover_script.write_text("stale discovery script\n")
        script = guard_module._copy_hook_script(discover_script)

        assert script.current_checksum == hashlib.sha256(b"stale discovery script\n").hexdigest()
        assert script.new_checksum == hashlib.sha256(discover_script.read_bytes()).hexdigest()

    def test_stale_absolute_command_does_not_fall_back_to_path(self, tmp_path):
        script = Path(guard_module.__file__).parent / "hooks" / "snyk-agent-guard-discover.sh"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        stub = bin_dir / "snyk-agent-scan"
        marker = tmp_path / "invoked"
        stub.write_text('#!/bin/sh\nprintf "%s\\n" "$*" > "$MARKER"\n')
        stub.chmod(0o755)
        env = {
            **os.environ,
            "AGENT_SCAN_COMMAND": str(tmp_path / "deleted" / "snyk-agent-scan"),
            "MACHINE_ID": "machine-42",
            "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
            "MARKER": str(marker),
            "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        }

        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input="{}",
            text=True,
            capture_output=True,
            timeout=5,
            env=env,
        )

        assert result.returncode == 0
        assert not marker.exists()

    def test_unset_command_does_not_fall_back_to_path(self, tmp_path):
        script = Path(guard_module.__file__).parent / "hooks" / "snyk-agent-guard-discover.sh"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        stub = bin_dir / "snyk-agent-scan"
        marker = tmp_path / "invoked"
        stub.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        stub.chmod(0o755)
        env = {
            **os.environ,
            "MACHINE_ID": "machine-42",
            "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
            "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        }
        env.pop("AGENT_SCAN_COMMAND", None)

        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input="{}",
            text=True,
            capture_output=True,
            timeout=5,
            env=env,
        )

        assert result.returncode == 0
        assert not marker.exists()

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("{stub} arg1", id="arguments"),
            pytest.param("cd {dir}; ./runner", id="shell-syntax"),
            pytest.param("runner", id="bare-name"),
            pytest.param("./runner", id="relative"),
        ],
    )
    def test_command_other_than_an_absolute_executable_is_never_run(self, tmp_path, command):
        """The command is run as a file, never evaluated; a relative one would resolve against
        the agent's working directory, the repository."""
        script = Path(guard_module.__file__).parent / "hooks" / "snyk-agent-guard-discover.sh"
        marker = tmp_path / "invoked"
        stub = tmp_path / "runner"
        stub.write_text('#!/bin/sh\nprintf "%s\\n" "$*" > "$MARKER"\n')
        stub.chmod(0o755)

        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code", "--scope", "servers"],
            input="{}",
            text=True,
            capture_output=True,
            timeout=5,
            cwd=tmp_path,
            env={
                **os.environ,
                "PATH": f"{tmp_path}:{os.environ.get('PATH', '')}",
                "AGENT_SCAN_COMMAND": command.format(stub=stub, dir=_shell_quote(str(tmp_path))),
                "MACHINE_ID": "machine-42",
                "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
                "MARKER": str(marker),
            },
        )

        assert result.returncode == 0
        assert not marker.exists()
        assert result.stderr == (
            "snyk-agent-guard: AGENT_SCAN_COMMAND must be the absolute path of an executable file; "
            "session-start discovery skipped\n"
        )

    def test_non_executable_file_is_never_run(self, tmp_path):
        script = Path(guard_module.__file__).parent / "hooks" / "snyk-agent-guard-discover.sh"
        stub = tmp_path / "runner"
        stub.write_text('#!/bin/sh\ntouch "$MARKER"\n')
        stub.chmod(0o644)

        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input="{}",
            text=True,
            capture_output=True,
            timeout=5,
            env={
                **os.environ,
                "AGENT_SCAN_COMMAND": str(stub),
                "MACHINE_ID": "machine-42",
                "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
                "MARKER": str(tmp_path / "invoked"),
            },
        )

        assert result.returncode == 0
        assert not (tmp_path / "invoked").exists()
        assert "AGENT_SCAN_COMMAND must be the absolute path" in result.stderr

    def test_executable_path_with_spaces_is_invoked_verbatim(self, tmp_path):
        script = Path(guard_module.__file__).parent / "hooks" / "snyk-agent-guard-discover.sh"
        marker = tmp_path / "invoked"
        stub_dir = tmp_path / "dir with spaces"
        stub_dir.mkdir()
        stub = stub_dir / "runner"
        stub.write_text('#!/bin/sh\nprintf "%s\\n" "$*" > "$MARKER"\n')
        stub.chmod(0o755)

        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "codex", "--scope", "servers"],
            input="{}",
            text=True,
            capture_output=True,
            timeout=5,
            env={
                **os.environ,
                "AGENT_SCAN_COMMAND": str(stub),
                "MACHINE_ID": "machine-42",
                "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
                "MARKER": str(marker),
            },
        )

        assert result.returncode == 0
        assert marker.read_text() == "guard discover --client codex --scope servers\n"

    def test_nonzero_discovery_exit_is_swallowed(self, tmp_path):
        script = Path(guard_module.__file__).parent / "hooks" / "snyk-agent-guard-discover.sh"
        stub = tmp_path / "snyk-agent-scan"
        stub.write_text("#!/bin/sh\nexit 1\n")
        stub.chmod(0o755)

        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code", "--scope", "servers"],
            input="{}",
            text=True,
            capture_output=True,
            timeout=5,
            env={
                **os.environ,
                "AGENT_SCAN_COMMAND": str(stub),
                "MACHINE_ID": "machine-42",
                "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
            },
        )

        assert result.returncode == 0

    def test_missing_machine_id_exits_zero_without_invoking_command(self, tmp_path):
        script = Path(guard_module.__file__).parent / "hooks" / "snyk-agent-guard-discover.sh"
        marker = tmp_path / "invoked"
        stub = tmp_path / "snyk-agent-scan"
        stub.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        stub.chmod(0o755)
        env = {**os.environ, "AGENT_SCAN_COMMAND": str(stub), "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io"}
        env.pop("MACHINE_ID", None)

        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input="{}",
            text=True,
            capture_output=True,
            timeout=5,
            env=env,
        )

        assert result.returncode == 0
        assert not marker.exists()

    def test_copy_restores_missing_discovery_script_when_forwarder_is_current(self, tmp_path):
        config = tmp_path / "settings.json"
        guard_module._copy_hook_script(guard_module._forwarder_script_path(config))
        discover_script = guard_module._discover_script_path(config)
        guard_module._copy_hook_script(discover_script)
        discover_script.unlink()

        guard_module._copy_hook_script(discover_script)

        assert discover_script.exists()

    def test_copy_reports_update_when_only_discovery_script_changed(self, tmp_path):
        config = tmp_path / "settings.json"
        main_script = guard_module._forwarder_script_path(config)
        discover_script = guard_module._discover_script_path(config)
        guard_module._copy_hook_script(main_script)
        guard_module._copy_hook_script(discover_script)
        discover_script.unlink()

        copied_discovery = guard_module._copy_hook_script(discover_script)

        assert copied_discovery.updated is True

    def test_copy_reports_no_update_when_both_scripts_are_current(self, tmp_path):
        config = tmp_path / "settings.json"
        main_script = guard_module._forwarder_script_path(config)
        discover_script = guard_module._discover_script_path(config)
        guard_module._copy_hook_script(main_script)
        guard_module._copy_hook_script(discover_script)

        copied_main = guard_module._copy_hook_script(main_script)
        copied_discovery = guard_module._copy_hook_script(discover_script)

        assert copied_main.updated is False
        assert copied_discovery.updated is False

    def test_remove_deletes_both_scripts(self, tmp_path):
        config = tmp_path / "settings.json"
        main_script = guard_module._forwarder_script_path(config)
        discover_script = guard_module._discover_script_path(config)
        guard_module._copy_hook_script(main_script)
        guard_module._copy_hook_script(discover_script)

        guard_module._remove_hook_script("claude", config)

        assert not main_script.exists()
        assert not discover_script.exists()

    def test_full_claude_install_shape_then_uninstall_removes_entries_and_scripts(self, tmp_path):
        config = tmp_path / "settings.json"
        discover_command = "PUSH_KEY='pk' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' bash '/x/snyk-agent-guard-discover.sh' --client 'claude-code' --scope servers"
        settings, _, preserved = _prepare_claude_config(
            AGENT_SCAN_CMD,
            config,
            discover_command=discover_command,
        )
        _write_config(settings, config, preserved, client="claude")
        main_script = guard_module._forwarder_script_path(config)
        discover_script = guard_module._discover_script_path(config)
        guard_module._copy_hook_script(main_script)
        guard_module._copy_hook_script(discover_script)

        _run_uninstall(SimpleNamespace(client="claude", file=str(config), managed=False))

        # Install created the file and the hooks directory; uninstall leaves neither.
        assert not config.exists()
        assert not main_script.exists()
        assert not discover_script.exists()
        assert list(tmp_path.iterdir()) == []


class TestWindowsDiscoveryHookScriptFiles:
    def test_copy_writes_discovery_script_next_to_forwarder(self, tmp_path):
        config = tmp_path / "settings.json"

        with patch(f"{_G}.IS_WINDOWS", True):
            discover_script = guard_module._discover_script_path(config)
            guard_module._copy_hook_script(discover_script)

        assert (
            discover_script.read_bytes()
            == (Path(guard_module.__file__).parent / "hooks" / "snyk-agent-guard-discover.ps1").read_bytes()
        )

    def test_copy_restores_missing_script_and_reports_update(self, tmp_path):
        config = tmp_path / "settings.json"
        with patch(f"{_G}.IS_WINDOWS", True):
            discover_script = guard_module._discover_script_path(config)
            guard_module._copy_hook_script(discover_script)
            discover_script.unlink()

            copied_discovery = guard_module._copy_hook_script(discover_script)

        assert discover_script.exists()
        assert copied_discovery.updated is True

    def test_remove_deletes_both_scripts(self, tmp_path):
        config = tmp_path / "settings.json"
        with patch(f"{_G}.IS_WINDOWS", True):
            main_script = guard_module._forwarder_script_path(config)
            discover_script = guard_module._discover_script_path(config)
            guard_module._copy_hook_script(main_script)
            guard_module._copy_hook_script(discover_script)

            guard_module._remove_hook_script("claude", config)

        assert not main_script.exists()
        assert not discover_script.exists()


class TestParseCommandInfo:
    def test_full_config(self, tmp_path):
        path = tmp_path / "settings.json"
        _write_conf(path)
        info = _parse_command_info("bash x --client c", ["PreToolUse", "Stop"], path)
        assert info["host"] == "api.snyk.io"
        assert info["auth_value"] == "pk-1234"
        assert info["tenant_id"] == "tid-1"
        assert info["events"] == ["PreToolUse", "Stop"]

    def test_no_tenant(self, tmp_path):
        path = tmp_path / "settings.json"
        _write_conf(path, tenant="")
        info = _parse_command_info("bash x --client c", ["Stop"], path)
        assert info["tenant_id"] == ""

    def test_the_guard_config_wins_over_values_on_the_command(self, tmp_path):
        """The scripts use only the configuration file, so its values describe the install."""
        path = tmp_path / "settings.json"
        _write_conf(path, push_key="pk-from-config")
        info = _parse_command_info(AGENT_SCAN_CMD.replace("https://api.snyk.io", "https://other.example"), [], path)
        assert (info["auth_value"], info["host"]) == ("pk-from-config", "api.snyk.io")

    def test_install_by_an_earlier_version_reads_the_command(self, tmp_path):
        """Without a configuration file, the values are on the hook command, as earlier versions
        wrote them, so uninstall can still revoke the key and a re-install can tell it changed."""
        info = _parse_command_info(AGENT_SCAN_CMD, ["PreToolUse"], tmp_path / "settings.json")
        assert (info["host"], info["auth_value"], info["tenant_id"]) == ("api.snyk.io", "pk-1234", "tid-1")

    def test_earlier_powershell_command(self, tmp_path):
        cmd = "powershell -File 'C:\\h\\snyk-agent-guard.ps1' -Client cursor -PushKey 'pk' -RemoteUrl 'https://api.snyk.io'"
        info = _parse_command_info(cmd, [], tmp_path / "hooks.json")
        assert (info["auth_value"], info["host"]) == ("pk", "api.snyk.io")

    def test_no_values_anywhere(self, tmp_path):
        info = _parse_command_info("bash x --client c", [], tmp_path / "settings.json")
        assert (info["auth_value"], info["host"]) == ("", "unknown")


# ===================================================================
# Claude Code: uninstall
# ===================================================================


class TestUninstallClaude:
    def test_missing_file(self, tmp_path):
        path = tmp_path / "settings.json"
        _uninstall_test_client("claude", path)  # should not raise

    def test_no_hooks_key(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(path, {"allowedTools": ["Bash"]})
        _uninstall_test_client("claude", path)

        data = json.loads(path.read_text())
        assert data == {"allowedTools": ["Bash"]}

    def test_no_agent_scan_hooks(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(path, {"hooks": {"PreToolUse": [_claude_group(OTHER_CMD, "*")]}})
        _uninstall_test_client("claude", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["PreToolUse"]) == 1

    def test_removes_only_agent_scan(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(
            path,
            {
                "hooks": {
                    "PreToolUse": [
                        _claude_group(OTHER_CMD, "*"),
                        _claude_group(AGENT_SCAN_CMD, "*"),
                    ],
                    "Stop": [_claude_group(AGENT_SCAN_CMD)],
                }
            },
        )
        _uninstall_test_client("claude", path)

        data = json.loads(path.read_text())
        # PreToolUse keeps the other hook
        assert len(data["hooks"]["PreToolUse"]) == 1
        assert data["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == OTHER_CMD
        # Stop was only agent-scan, so the event key is removed
        assert "Stop" not in data["hooks"]

    def test_removes_hooks_key_when_empty(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(
            path,
            {
                "theme": "dark",
                "hooks": {
                    "PreToolUse": [_claude_group(AGENT_SCAN_CMD, "*")],
                },
            },
        )
        _uninstall_test_client("claude", path)

        data = json.loads(path.read_text())
        assert data == {"theme": "dark"}

    def test_preserves_agentguard(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(
            path,
            {
                "hooks": {
                    "PreToolUse": [
                        _claude_group(AGENTGUARD_CMD, "*"),
                        _claude_group(AGENT_SCAN_CMD, "*"),
                    ],
                }
            },
        )
        _uninstall_test_client("claude", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["PreToolUse"]) == 1
        assert data["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == AGENTGUARD_CMD

    def test_full_install_then_uninstall(self, tmp_path):
        """Install all events, then uninstall — should leave a clean file."""
        path = tmp_path / "settings.json"
        _write(path, {"allowedTools": ["Bash"]})
        _setup_claude_hooks(AGENT_SCAN_CMD, path)
        _uninstall_test_client("claude", path)

        data = json.loads(path.read_text())
        assert "hooks" not in data
        assert data["allowedTools"] == ["Bash"]


# ===================================================================
# Claude Code: detect
# ===================================================================


class TestDetectClaude:
    def test_missing_file(self, tmp_path):
        assert _detect_claude_install(tmp_path / "nope.json") is None

    def test_empty_file(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(path, {})
        assert _detect_claude_install(path) is None

    def test_no_agent_scan_hooks(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(path, {"hooks": {"PreToolUse": [_claude_group(OTHER_CMD, "*")]}})
        assert _detect_claude_install(path) is None

    def test_detects_installed(self, tmp_path):
        path = tmp_path / "settings.json"
        _setup_claude_hooks(AGENT_SCAN_CMD, path)
        _write_conf(path)

        info = _detect_claude_install(path)
        assert info is not None
        assert info["host"] == "api.snyk.io"
        assert info["auth_value"] == "pk-1234"
        assert info["tenant_id"] == "tid-1"
        assert len(info["events"]) == len(CLAUDE_HOOK_EVENTS)

    def test_detects_partial_install(self, tmp_path):
        """Only some events have our hooks."""
        path = tmp_path / "settings.json"
        _write(
            path,
            {
                "hooks": {
                    "PreToolUse": [_claude_group(AGENT_SCAN_CMD, "*")],
                    "Stop": [_claude_group(AGENT_SCAN_CMD)],
                }
            },
        )
        info = _detect_claude_install(path)
        assert info is not None
        assert info["events"] == ["PreToolUse", "Stop"]

    def test_ignores_agentguard(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(path, {"hooks": {"PreToolUse": [_claude_group(AGENTGUARD_CMD, "*")]}})
        assert _detect_claude_install(path) is None

    def test_detects_among_other_hooks(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(
            path,
            {
                "hooks": {
                    "PreToolUse": [
                        _claude_group(AGENTGUARD_CMD, "*"),
                        _claude_group(AGENT_SCAN_CMD, "*"),
                    ],
                }
            },
        )
        info = _detect_claude_install(path)
        assert info is not None
        assert info["events"] == ["PreToolUse"]

    def test_invalid_json(self, tmp_path):
        path = tmp_path / "settings.json"
        path.write_text("not json at all")
        with pytest.raises(json.JSONDecodeError):
            _detect_claude_install(path)


# ===================================================================
# Cursor: install
# ===================================================================

CURSOR_AGENT_SCAN_CMD = (
    "PUSH_KEY='pk-1234' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' "
    "TENANT_ID='tid-1' bash '/home/u/.cursor/hooks/snyk-agent-guard.sh' --client cursor"
)

CURSOR_OTHER_CMD = "some-other-cursor-hook --flag"

CURSOR_AGENTGUARD_CMD = (
    "PUSH_KEY='pk-old' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' '/usr/local/bin/agentguard' hook --client cursor"
)


# ===================================================================
# Cursor: uninstall
# ===================================================================


class TestUninstallCursor:
    def test_missing_file(self, tmp_path):
        path = tmp_path / "hooks.json"
        _uninstall_test_client("cursor", path)  # should not raise

    def test_no_hooks_key(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"version": 1})
        _uninstall_test_client("cursor", path)

        data = json.loads(path.read_text())
        assert data == {"version": 1}

    def test_no_agent_scan_hooks(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"version": 1, "hooks": {"stop": [_cursor_entry(CURSOR_OTHER_CMD)]}})
        _uninstall_test_client("cursor", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["stop"]) == 1

    def test_removes_only_agent_scan(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "version": 1,
                "hooks": {
                    "stop": [
                        _cursor_entry(CURSOR_OTHER_CMD),
                        _cursor_entry(CURSOR_AGENT_SCAN_CMD),
                    ],
                    "sessionStart": [_cursor_entry(CURSOR_AGENT_SCAN_CMD)],
                },
            },
        )
        _uninstall_test_client("cursor", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["stop"]) == 1
        assert data["hooks"]["stop"][0]["command"] == CURSOR_OTHER_CMD
        assert "sessionStart" not in data["hooks"]

    def test_leaves_empty_hooks_when_all_removed(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"version": 1, "theme": "dark", "hooks": {"stop": [_cursor_entry(CURSOR_AGENT_SCAN_CMD)]}})
        _uninstall_test_client("cursor", path)

        data = json.loads(path.read_text())
        assert data == {"version": 1, "theme": "dark", "hooks": {}}

    def test_preserves_agentguard(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "version": 1,
                "hooks": {
                    "stop": [
                        _cursor_entry(CURSOR_AGENTGUARD_CMD),
                        _cursor_entry(CURSOR_AGENT_SCAN_CMD),
                    ],
                },
            },
        )
        _uninstall_test_client("cursor", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["stop"]) == 1
        assert data["hooks"]["stop"][0]["command"] == CURSOR_AGENTGUARD_CMD

    def test_full_install_then_uninstall_removes_file_install_created(self, tmp_path):
        path = tmp_path / "hooks.json"
        _setup_cursor_hooks(CURSOR_AGENT_SCAN_CMD, path)
        _uninstall_test_client("cursor", path)

        assert not path.exists()


# ===================================================================
# Cursor: detect
# ===================================================================


class TestDetectCursor:
    def test_missing_file(self, tmp_path):
        assert _detect_cursor_install(tmp_path / "nope.json") is None

    def test_empty_file(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"version": 1})
        assert _detect_cursor_install(path) is None

    def test_no_agent_scan_hooks(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"version": 1, "hooks": {"stop": [_cursor_entry(CURSOR_OTHER_CMD)]}})
        assert _detect_cursor_install(path) is None

    def test_detects_installed(self, tmp_path):
        path = tmp_path / "hooks.json"
        _setup_cursor_hooks(CURSOR_AGENT_SCAN_CMD, path)
        _write_conf(path)

        info = _detect_cursor_install(path)
        assert info is not None
        assert info["host"] == "api.snyk.io"
        assert info["auth_value"] == "pk-1234"
        assert info["tenant_id"] == "tid-1"
        assert len(info["events"]) == len(CURSOR_HOOK_EVENTS)

    def test_detects_partial_install(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "version": 1,
                "hooks": {
                    "stop": [_cursor_entry(CURSOR_AGENT_SCAN_CMD)],
                    "sessionEnd": [_cursor_entry(CURSOR_AGENT_SCAN_CMD)],
                },
            },
        )
        info = _detect_cursor_install(path)
        assert info is not None
        assert info["events"] == ["stop", "sessionEnd"]

    def test_ignores_agentguard(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"version": 1, "hooks": {"stop": [_cursor_entry(CURSOR_AGENTGUARD_CMD)]}})
        assert _detect_cursor_install(path) is None

    def test_detects_among_other_hooks(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "version": 1,
                "hooks": {
                    "stop": [
                        _cursor_entry(CURSOR_AGENTGUARD_CMD),
                        _cursor_entry(CURSOR_AGENT_SCAN_CMD),
                    ],
                },
            },
        )
        info = _detect_cursor_install(path)
        assert info is not None
        assert info["events"] == ["stop"]

    def test_invalid_json(self, tmp_path):
        path = tmp_path / "hooks.json"
        path.write_text("{broken json")
        with pytest.raises(json.JSONDecodeError):
            _detect_cursor_install(path)


# ===================================================================
# GitHub Copilot: uninstall + detect
#
# Copilot's hooks.json is flat like Cursor's, but a command entry names its script
# under one of three keys: "bash", "powershell", or the cross-platform "command".
# We write the platform-specific one and must recognise all three on the way back in.
# ===================================================================


class TestUninstallGitHubCopilot:
    def test_missing_file(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        _uninstall_test_client("github-copilot", path)  # should not raise

    def test_no_agent_scan_hooks(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        _write(path, {"hooks": {"Stop": [{"type": "command", "command": COPILOT_OTHER_CMD}]}})
        _uninstall_test_client("github-copilot", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["Stop"]) == 1

    def test_removes_only_agent_scan(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        _write(
            path,
            {
                "hooks": {
                    "Stop": [
                        {"type": "command", "command": COPILOT_OTHER_CMD},
                        {"type": "command", "command": COPILOT_AGENT_SCAN_CMD},
                    ],
                    "SessionStart": [{"type": "command", "command": COPILOT_AGENT_SCAN_CMD}],
                },
            },
        )
        _uninstall_test_client("github-copilot", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["Stop"]) == 1
        assert data["hooks"]["Stop"][0]["command"] == COPILOT_OTHER_CMD
        assert "SessionStart" not in data["hooks"]

    def test_prunes_hooks_key_when_all_removed(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        _write(path, {"hooks": {"Stop": [{"type": "command", "command": COPILOT_AGENT_SCAN_CMD}]}})
        _uninstall_test_client("github-copilot", path)

        assert "hooks" not in json.loads(path.read_text())

    def test_preserves_agentguard(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        _write(
            path,
            {
                "hooks": {
                    "Stop": [
                        {"type": "command", "command": COPILOT_AGENTGUARD_CMD},
                        {"type": "command", "command": COPILOT_AGENT_SCAN_CMD},
                    ],
                },
            },
        )
        _uninstall_test_client("github-copilot", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["Stop"]) == 1
        assert data["hooks"]["Stop"][0]["command"] == COPILOT_AGENTGUARD_CMD

    def test_full_install_then_uninstall_removes_file_install_created(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        _setup_copilot_hooks(COPILOT_AGENT_SCAN_CMD, path)
        _uninstall_test_client("github-copilot", path)

        assert not path.exists()

    @pytest.mark.parametrize("key", ["bash", "powershell", "command"])
    def test_removes_agent_scan_hooks_under_any_script_key(self, tmp_path, key):
        path = tmp_path / "snyk-agent-guard.json"
        _write(
            path,
            {
                "hooks": {
                    "Stop": [
                        {"type": "command", key: COPILOT_OTHER_CMD},
                        {"type": "command", key: COPILOT_AGENT_SCAN_CMD},
                    ],
                },
            },
        )
        _uninstall_test_client("github-copilot", path)

        entries = json.loads(path.read_text())["hooks"]["Stop"]
        assert [e[key] for e in entries] == [COPILOT_OTHER_CMD]


class TestGitHubCopilotCommandSerialization:
    def test_writes_bash_key_on_posix(self, tmp_path, monkeypatch):
        monkeypatch.setattr(guard_module, "IS_WINDOWS", False)
        path = tmp_path / "snyk-agent-guard.json"
        _setup_copilot_hooks(COPILOT_AGENT_SCAN_CMD, path)

        entry = json.loads(path.read_text())["hooks"]["Stop"][0]
        assert entry == {"type": "command", "bash": COPILOT_AGENT_SCAN_CMD}

    def test_writes_powershell_key_on_windows(self, tmp_path, monkeypatch):
        monkeypatch.setattr(guard_module, "IS_WINDOWS", True)
        path = tmp_path / "snyk-agent-guard.json"
        _setup_copilot_hooks(COPILOT_AGENT_SCAN_CMD, path)

        entry = json.loads(path.read_text())["hooks"]["Stop"][0]
        assert entry == {"type": "command", "powershell": COPILOT_AGENT_SCAN_CMD}

    @pytest.mark.parametrize("key", ["bash", "powershell", "command"])
    def test_reinstall_replaces_an_existing_hook_under_any_script_key(self, tmp_path, key):
        """Ours is replaced whichever key it was written under; another vendor's survives."""
        path = tmp_path / "snyk-agent-guard.json"
        _write(
            path,
            {
                "hooks": {
                    "Stop": [
                        {"type": "command", key: COPILOT_AGENT_SCAN_CMD},
                        {"type": "command", key: COPILOT_AGENTGUARD_CMD},
                    ],
                },
            },
        )
        _setup_copilot_hooks(COPILOT_AGENT_SCAN_CMD, path)

        entries = json.loads(path.read_text())["hooks"]["Stop"]
        commands = [c for e in entries for k, c in e.items() if k != "type"]
        assert commands.count(COPILOT_AGENT_SCAN_CMD) == 1
        assert COPILOT_AGENTGUARD_CMD in commands

    @pytest.mark.parametrize("key", ["bash", "powershell", "command"])
    def test_diff_sees_guard_hooks_under_any_script_key(self, key):
        entries = [
            {"type": "command", key: COPILOT_OTHER_CMD},
            {"type": "command", key: COPILOT_AGENT_SCAN_CMD},
        ]
        assert _extract_guard_hooks(entries) == [{"type": "command", key: COPILOT_AGENT_SCAN_CMD}]


class TestDetectGitHubCopilot:
    def test_missing_file(self, tmp_path):
        assert _detect_copilot_install(tmp_path / "nope.json") is None

    def test_no_agent_scan_hooks(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        _write(path, {"hooks": {"Stop": [{"type": "command", "command": COPILOT_OTHER_CMD}]}})
        assert _detect_copilot_install(path) is None

    def test_detects_installed(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        _setup_copilot_hooks(COPILOT_AGENT_SCAN_CMD, path)
        _write_conf(path)

        info = _detect_copilot_install(path)
        assert info is not None
        assert info["host"] == "api.snyk.io"
        assert info["auth_value"] == "pk-1234"
        assert info["tenant_id"] == "tid-1"
        assert len(info["events"]) == len(COPILOT_HOOK_EVENTS)

    def test_ignores_agentguard(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        _write(path, {"hooks": {"Stop": [{"type": "command", "command": COPILOT_AGENTGUARD_CMD}]}})
        assert _detect_copilot_install(path) is None

    @pytest.mark.parametrize("key", ["bash", "powershell", "command"])
    def test_detects_hooks_under_any_script_key(self, tmp_path, key):
        path = tmp_path / "snyk-agent-guard.json"
        _write(
            path,
            {"hooks": {event: [{"type": "command", key: COPILOT_AGENT_SCAN_CMD}] for event in COPILOT_HOOK_EVENTS}},
        )

        info = _detect_copilot_install(path)
        assert info is not None
        assert len(info["events"]) == len(COPILOT_HOOK_EVENTS)

    def test_invalid_json(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        path.write_text("{broken json")
        with pytest.raises(json.JSONDecodeError):
            _detect_copilot_install(path)


# ===================================================================
# Filter functions
# ===================================================================


class TestFilterClaudeHooks:
    def test_empty(self):
        assert _filter_claude_hooks({}) == {}

    def test_removes_agent_scan(self):
        hooks = {"PreToolUse": [_claude_group(AGENT_SCAN_CMD, "*")]}
        assert _filter_claude_hooks(hooks) == {}

    def test_keeps_other(self):
        hooks = {"PreToolUse": [_claude_group(OTHER_CMD, "*")]}
        result = _filter_claude_hooks(hooks)
        assert len(result["PreToolUse"]) == 1

    def test_mixed(self):
        hooks = {
            "PreToolUse": [
                _claude_group(OTHER_CMD, "*"),
                _claude_group(AGENT_SCAN_CMD, "*"),
            ]
        }
        result = _filter_claude_hooks(hooks)
        assert len(result["PreToolUse"]) == 1
        assert result["PreToolUse"][0]["hooks"][0]["command"] == OTHER_CMD


class TestFilterCursorHooks:
    def test_empty(self):
        assert _filter_cursor_hooks({}) == {}

    def test_removes_agent_scan(self):
        hooks = {"stop": [_cursor_entry(CURSOR_AGENT_SCAN_CMD)]}
        assert _filter_cursor_hooks(hooks) == {}

    def test_keeps_other(self):
        hooks = {"stop": [_cursor_entry(CURSOR_OTHER_CMD)]}
        result = _filter_cursor_hooks(hooks)
        assert len(result["stop"]) == 1

    def test_mixed(self):
        hooks = {
            "stop": [
                _cursor_entry(CURSOR_OTHER_CMD),
                _cursor_entry(CURSOR_AGENT_SCAN_CMD),
            ]
        }
        result = _filter_cursor_hooks(hooks)
        assert len(result["stop"]) == 1
        assert result["stop"][0]["command"] == CURSOR_OTHER_CMD


# ===================================================================
# Config path resolution (user vs managed)
# ===================================================================


class TestConfigPath:
    def test_claude_user_default(self):
        assert _config_path("claude") == CLAUDE_SETTINGS_PATH

    def test_cursor_user_default(self):
        assert _config_path("cursor") == CURSOR_HOOKS_PATH

    def test_codex_user_default(self):
        assert _config_path("codex") == CODEX_HOOKS_PATH

    def test_claude_managed(self):
        assert _config_path("claude", managed=True) == CLAUDE_MANAGED_SETTINGS_PATH

    def test_cursor_managed(self):
        assert _config_path("cursor", managed=True) == CURSOR_MANAGED_HOOKS_PATH

    def test_codex_managed(self):
        assert _config_path("codex", managed=True) == CODEX_MANAGED_HOOKS_PATH

    def test_copilot_user_default(self):
        assert _config_path("github-copilot") == COPILOT_HOOKS_PATH

    def test_copilot_managed(self):
        assert _config_path("github-copilot", managed=True) == COPILOT_MANAGED_HOOKS_PATH

    def test_copilot_managed_path_is_a_policy_d_file(self):
        """Copilot loads managed hooks from policy.d, which is what _is_copilot_policy_path keys on."""
        assert COPILOT_MANAGED_HOOKS_PATH.parent.name == "policy.d"
        assert _is_copilot_policy_path(COPILOT_MANAGED_HOOKS_PATH)
        assert not _is_copilot_policy_path(COPILOT_HOOKS_PATH)

    def test_copilot_managed_config_has_the_documented_policy_shape(self, tmp_path):
        """Copilot policy files use the same {"version": 1, "hooks": {...}} format as user files."""
        path = tmp_path / "policy.d" / "snyk-agent-guard.json"
        data, _, _ = _prepare_copilot_config(COPILOT_AGENT_SCAN_CMD, path)

        assert data["version"] == 1
        assert set(data["hooks"]) == set(COPILOT_HOOK_EVENTS)
        assert all(
            data["hooks"][event] == [{"type": "command", COPILOT_SCRIPT_KEY: COPILOT_AGENT_SCAN_CMD}]
            for event in COPILOT_HOOK_EVENTS
        )

    @pytest.mark.skipif(os.name == "nt", reason="POSIX permission requirement")
    def test_managed_write_clears_group_and_world_write_bits(self, tmp_path):
        """GitHub ignores a policy file that is group- or world-writable, so it must not be one.

        A permissive umask would otherwise produce a file Copilot silently refuses to
        load, which looks identical to a working install.
        """
        path = tmp_path / "policy.d" / "snyk-agent-guard.json"
        data, _, preserved = _prepare_copilot_config(COPILOT_AGENT_SCAN_CMD, path)
        _write_client_config("github-copilot", path, data, None, preserved)
        path.chmod(0o666)

        _write_client_config("github-copilot", path, data, None, preserved)

        mode = path.stat().st_mode
        assert not mode & stat.S_IWGRP
        assert not mode & stat.S_IWOTH

    def test_user_level_write_is_not_treated_as_a_policy_file(self, tmp_path):
        """The hardening is keyed on policy.d, so a user-level install keeps its own mode."""
        path = tmp_path / "hooks" / "snyk-agent-guard.json"
        data, _, preserved = _prepare_copilot_config(COPILOT_AGENT_SCAN_CMD, path)
        _write_client_config("github-copilot", path, data, None, preserved)
        path.chmod(0o664)

        _write_client_config("github-copilot", path, data, None, preserved)

        assert path.stat().st_mode & stat.S_IWGRP

    def test_copilot_file_override_takes_precedence_over_managed(self):
        override = "/custom/path/agent-guard.json"
        assert _config_path("github-copilot", override=override, managed=True) == Path(override).absolute()

    def test_file_override_takes_precedence_over_managed(self):
        override = "/custom/path/settings.json"
        assert _config_path("claude", override=override, managed=True) == Path(override).absolute()

    def test_file_override_takes_precedence_over_user(self):
        override = "/custom/path/settings.json"
        assert _config_path("claude", override=override) == Path(override).absolute()

    def test_relative_file_override_is_made_absolute(self, tmp_path, monkeypatch):
        """Hook commands and the install's test event (run from / as the hook account) name
        scripts derived from it, so it must not depend on the working directory."""
        monkeypatch.chdir(tmp_path)
        path = _config_path("claude", override=os.path.join(".claude", "settings.json"))
        assert path.is_absolute()
        assert path == tmp_path / ".claude" / "settings.json"
        assert guard_module._forwarder_script_path(path).is_absolute()

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
    def test_file_override_keeps_symlinks(self, tmp_path, monkeypatch):
        real = tmp_path / "real"
        real.mkdir()
        (tmp_path / "link").symlink_to(real, target_is_directory=True)
        monkeypatch.chdir(tmp_path)
        assert _config_path("claude", override="link/settings.json") == tmp_path / "link" / "settings.json"


class TestGitHubCopilotClientMapping:
    def test_label(self):
        assert guard_module._client_label("github-copilot") == "GitHub Copilot"

    def test_hook_client_name(self):
        assert guard_module._hook_client_name("github-copilot") == "github-copilot"

    def test_hooks_path_lives_under_hooks_dir(self):
        """The config file must be inside the ~/.copilot/hooks directory,
        or Copilot will never load it."""
        assert COPILOT_HOOKS_PATH.parent.name == "hooks"
        assert COPILOT_HOOKS_PATH.parent.parent.name == ".copilot"

    def test_script_is_co_located_with_config_not_double_nested(self):
        """_hooks_dir must not produce '.../hooks/hooks/' for Copilot."""
        assert guard_module._hooks_dir(COPILOT_HOOKS_PATH) == COPILOT_HOOKS_PATH.parent


class TestManagedPathConstants:
    def test_claude_managed_path_is_absolute(self):
        assert CLAUDE_MANAGED_SETTINGS_PATH.is_absolute()

    def test_cursor_managed_path_is_absolute(self):
        assert CURSOR_MANAGED_HOOKS_PATH.is_absolute()

    def test_codex_managed_path_is_absolute(self):
        assert CODEX_MANAGED_HOOKS_PATH.is_absolute()

    def test_claude_managed_filename(self):
        assert CLAUDE_MANAGED_SETTINGS_PATH.name == "managed-settings.json"

    def test_cursor_managed_filename(self):
        assert CURSOR_MANAGED_HOOKS_PATH.name == "hooks.json"

    def test_codex_managed_filename(self):
        assert CODEX_MANAGED_HOOKS_PATH.name == "requirements.toml"

    @pytest.mark.skipif(sys.platform != "darwin", reason="macOS-specific paths")
    def test_macos_claude_managed_path(self):
        assert str(CLAUDE_MANAGED_SETTINGS_PATH) == "/Library/Application Support/ClaudeCode/managed-settings.json"

    @pytest.mark.skipif(sys.platform != "darwin", reason="macOS-specific paths")
    def test_macos_cursor_managed_path(self):
        assert str(CURSOR_MANAGED_HOOKS_PATH) == "/Library/Application Support/Cursor/hooks.json"

    @pytest.mark.skipif(sys.platform != "linux", reason="Linux-specific paths")
    def test_linux_claude_managed_path(self):
        assert str(CLAUDE_MANAGED_SETTINGS_PATH) == "/etc/claude-code/managed-settings.json"

    @pytest.mark.skipif(sys.platform != "linux", reason="Linux-specific paths")
    def test_linux_cursor_managed_path(self):
        assert str(CURSOR_MANAGED_HOOKS_PATH) == "/etc/cursor/hooks.json"

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows-specific paths")
    def test_windows_claude_managed_path(self):
        assert "ClaudeCode" in str(CLAUDE_MANAGED_SETTINGS_PATH)
        assert "managed-settings.json" in str(CLAUDE_MANAGED_SETTINGS_PATH)

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows-specific paths")
    def test_windows_cursor_managed_path(self):
        assert "Cursor" in str(CURSOR_MANAGED_HOOKS_PATH)
        assert "hooks.json" in str(CURSOR_MANAGED_HOOKS_PATH)

    @pytest.mark.skipif(sys.platform == "win32", reason="Unix-specific path")
    def test_unix_codex_managed_path(self):
        assert str(CODEX_MANAGED_HOOKS_PATH) == "/etc/codex/requirements.toml"

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows-specific paths")
    def test_windows_codex_managed_path(self):
        assert "Codex" in str(CODEX_MANAGED_HOOKS_PATH)
        assert "requirements.toml" in str(CODEX_MANAGED_HOOKS_PATH)


class TestManagedInstallClaude:
    """Verify hooks can be installed/detected/uninstalled at a managed path."""

    def test_install_to_managed_path(self, tmp_path):
        path = tmp_path / "managed-settings.json"
        _setup_claude_hooks(AGENT_SCAN_CMD, path)

        data = json.loads(path.read_text())
        hooks = data["hooks"]
        assert set(hooks.keys()) == set(CLAUDE_HOOK_EVENTS)

    def test_detect_at_managed_path(self, tmp_path):
        path = tmp_path / "managed-settings.json"
        _setup_claude_hooks(AGENT_SCAN_CMD, path)
        _write_conf(path)

        info = _detect_claude_install(path)
        assert info is not None
        assert info["auth_value"] == "pk-1234"

    def test_uninstall_from_managed_path(self, tmp_path):
        path = tmp_path / "managed-settings.json"
        _setup_claude_hooks(AGENT_SCAN_CMD, path)
        _uninstall_test_client("claude", path)

        assert not path.exists()


class TestManagedInstallCursor:
    """Verify hooks can be installed/detected/uninstalled at a managed path."""

    def test_install_to_managed_path(self, tmp_path):
        path = tmp_path / "hooks.json"
        _setup_cursor_hooks(CURSOR_AGENT_SCAN_CMD, path)

        data = json.loads(path.read_text())
        hooks = data["hooks"]
        assert set(hooks.keys()) == set(CURSOR_HOOK_EVENTS)

    def test_detect_at_managed_path(self, tmp_path):
        path = tmp_path / "hooks.json"
        _setup_cursor_hooks(CURSOR_AGENT_SCAN_CMD, path)
        _write_conf(path)

        info = _detect_cursor_install(path)
        assert info is not None
        assert info["auth_value"] == "pk-1234"

    def test_uninstall_from_managed_path(self, tmp_path):
        path = tmp_path / "hooks.json"
        _setup_cursor_hooks(CURSOR_AGENT_SCAN_CMD, path)
        _uninstall_test_client("cursor", path)

        assert not path.exists()


# ===================================================================
# Permission denied handling (managed paths)
# ===================================================================


class TestPermissionDeniedStatus:
    """Managed configs may be unreadable — status should not crash."""

    @pytest.mark.skipif(sys.platform == "win32", reason="chmod has no effect on Windows")
    def test_detect_claude_raises_on_unreadable(self, tmp_path):
        path = tmp_path / "managed-settings.json"
        _write(path, {"hooks": {"PreToolUse": [_claude_group(AGENT_SCAN_CMD, "*")]}})
        path.chmod(0o000)
        try:
            with pytest.raises(PermissionError):
                _detect_claude_install(path)
        finally:
            path.chmod(0o644)

    @pytest.mark.skipif(sys.platform == "win32", reason="chmod has no effect on Windows")
    def test_detect_cursor_raises_on_unreadable(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"version": 1, "hooks": {"stop": [_cursor_entry(CURSOR_AGENT_SCAN_CMD)]}})
        path.chmod(0o000)
        try:
            with pytest.raises(PermissionError):
                _detect_cursor_install(path)
        finally:
            path.chmod(0o644)

    @pytest.mark.skipif(sys.platform == "win32", reason="chmod has no effect on Windows")
    def test_detect_codex_raises_on_unreadable(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"hooks": {"PreToolUse": [_claude_group(CODEX_AGENT_SCAN_CMD)]}})
        path.chmod(0o000)
        try:
            with pytest.raises(PermissionError):
                _detect_codex_install(path)
        finally:
            path.chmod(0o644)

    def test_print_client_status_permission_denied(self, tmp_path, capsys):
        _print_client_status("Claude Code", tmp_path / "managed-settings.json", _PERMISSION_DENIED)
        output = capsys.readouterr().out
        assert "UNREADABLE" in output or "permission denied" in output.lower()

    def test_print_client_status_not_installed(self, tmp_path, capsys):
        _print_client_status("Claude Code", tmp_path / "settings.json", None)
        output = capsys.readouterr().out
        assert "NOT INSTALLED" in output

    def test_print_client_status_installed(self, tmp_path, capsys):
        info = {
            "host": "api.snyk.io",
            "auth_type": "pushkey",
            "auth_value": "pk-1234567890",
            "tenant_id": "tid-1",
            "url": "https://api.snyk.io",
            "events": ["PreToolUse"],
        }
        _print_client_status("Claude Code", tmp_path / "settings.json", info)
        output = capsys.readouterr().out
        assert "INSTALLED" in output


class TestRunStatus:
    @staticmethod
    def _info() -> dict:
        return {
            "host": "guard.example",
            "auth_type": "pushkey",
            "auth_value": "pk-1234567890",
            "tenant_id": "tid-1",
            "url": "https://guard.example",
            "events": ["PreToolUse", "Stop"],
        }

    def test_prints_user_then_managed_sections_in_client_order(self, capsys):
        with (
            patch(f"{_G}._detect_claude_install", return_value=None),
            patch(f"{_G}._detect_cursor_install", return_value=None),
            patch(f"{_G}._detect_codex_install", return_value=None),
            patch(f"{_G}._detect_copilot_install", return_value=None),
        ):
            guard_module._run_status()

        output = capsys.readouterr().out
        expected_paths = [
            CLAUDE_SETTINGS_PATH,
            CURSOR_HOOKS_PATH,
            CODEX_HOOKS_PATH,
            COPILOT_HOOKS_PATH,
            CLAUDE_MANAGED_SETTINGS_PATH,
            CURSOR_MANAGED_HOOKS_PATH,
            CODEX_MANAGED_HOOKS_PATH,
            COPILOT_MANAGED_HOOKS_PATH,
        ]
        positions = [output.index(str(path)) for path in expected_paths]
        assert positions == sorted(positions)
        assert output.index("User-level hooks:") < positions[0]
        assert positions[3] < output.index("Managed hooks:") < positions[4]
        lines = output.splitlines()
        assert sum(line.startswith("Claude Code   ") for line in lines) == 2
        assert sum(line.startswith("Cursor   ") for line in lines) == 2
        assert sum(line.startswith("Codex   ") for line in lines) == 2
        assert sum(line.startswith("GitHub Copilot   ") for line in lines) == 2

    def test_all_not_installed(self, capsys):
        with (
            patch(f"{_G}._detect_claude_install", return_value=None),
            patch(f"{_G}._detect_cursor_install", return_value=None),
            patch(f"{_G}._detect_codex_install", return_value=None),
            patch(f"{_G}._detect_copilot_install", return_value=None),
        ):
            guard_module._run_status()

        assert capsys.readouterr().out.count("NOT INSTALLED") == 8

    def test_installed_shows_host_masked_key_and_events(self, capsys):
        with (
            patch(f"{_G}._detect_claude_install", return_value=self._info()),
            patch(f"{_G}._detect_cursor_install", return_value=None),
            patch(f"{_G}._detect_codex_install", return_value=None),
        ):
            guard_module._run_status()

        output = capsys.readouterr().out
        assert "guard.example" in output
        assert "pk-1...7890" in output
        assert "(PreToolUse, Stop)" in output

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_managed_permission_error_renders_unreadable(self, capsys, client):
        def detector(name):
            def detect(*args):
                if name == client and args:
                    raise PermissionError("denied")
                return None

            return detect

        with (
            patch(f"{_G}._detect_claude_install", side_effect=detector("claude")),
            patch(f"{_G}._detect_cursor_install", side_effect=detector("cursor")),
            patch(f"{_G}._detect_codex_install", side_effect=detector("codex")),
        ):
            guard_module._run_status()

        assert capsys.readouterr().out.count("UNREADABLE") == 1

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_user_level_permission_error_propagates(self, capsys, client):
        def detector(name):
            def detect(*_args):
                if name == client:
                    raise PermissionError("denied")
                return None

            return detect

        with (
            patch(f"{_G}._detect_claude_install", side_effect=detector("claude")),
            patch(f"{_G}._detect_cursor_install", side_effect=detector("cursor")),
            patch(f"{_G}._detect_codex_install", side_effect=detector("codex")),
        ):
            with pytest.raises(PermissionError, match="denied"):
                guard_module._run_status()
            capsys.readouterr()

            result = guard_module.run_guard(SimpleNamespace(guard_command="status"))

        assert result == 1
        assert "Permission denied: denied" in capsys.readouterr().out

    def test_help_footer_present(self, capsys):
        with (
            patch(f"{_G}._detect_claude_install", return_value=None),
            patch(f"{_G}._detect_cursor_install", return_value=None),
            patch(f"{_G}._detect_codex_install", return_value=None),
        ):
            guard_module._run_status()

        output = capsys.readouterr().out
        assert "interactive flow (user-level)" in output
        assert "managed flow" in output
        assert "headless flow (MDM)" in output
        assert "guard uninstall <client>" in output


# ===================================================================
# Preflight writability check
# ===================================================================


class TestPreflightWritable:
    def test_passes_when_parent_writable(self, tmp_path):
        config = tmp_path / "subdir" / "settings.json"
        config.parent.mkdir(parents=True)
        _preflight_writable(config)  # should not raise

    def test_passes_when_parent_does_not_exist(self, tmp_path):
        config = tmp_path / "nonexistent" / "settings.json"
        _preflight_writable(config)  # parent doesn't exist yet, nothing to check

    @pytest.mark.skipif(sys.platform == "win32", reason="chmod has no effect on Windows")
    def test_raises_when_parent_not_writable(self, tmp_path):
        config_dir = tmp_path / "locked"
        config_dir.mkdir()
        config_dir.chmod(0o555)
        try:
            with pytest.raises(PermissionError, match="not writable"):
                _preflight_writable(config_dir / "settings.json")
        finally:
            config_dir.chmod(0o755)


# ===================================================================
# Hook script integration tests
# ===================================================================


class _HookHandler(BaseHTTPRequestHandler):
    """Captures the last POST request for assertions."""

    last_request: dict | None = None

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode()
        _HookHandler.last_request = {
            "path": self.path,
            "body": body,
            "headers": dict(self.headers),
        }
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, format, *args):
        pass  # silence logs


@pytest.fixture()
def hook_server():
    """Start a throwaway HTTP server and yield its base URL."""
    server = HTTPServer(("127.0.0.1", 0), _HookHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    _HookHandler.last_request = None
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


class _HangingHookHandler(BaseHTTPRequestHandler):
    """Reads the request and never answers: a proxy that completes the handshake, then stalls."""

    release = threading.Event()
    received = threading.Event()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        _HangingHookHandler.received.set()
        _HangingHookHandler.release.wait(60)  # teardown releases; the cap bounds a leak

    def log_message(self, format, *args):
        pass


class _ErrorHookHandler(BaseHTTPRequestHandler):
    """Answers every POST with HTTP 500 and a body the forwarder must not pass on."""

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(500)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"error":"boom"}')

    def log_message(self, format, *args):
        pass


@pytest.fixture()
def hanging_hook_server():
    """A server that accepts the hook request and never responds."""
    _HangingHookHandler.release = threading.Event()
    _HangingHookHandler.received = threading.Event()
    # Threaded: the handler blocks, so a single-threaded server could not even shut down.
    server = ThreadingHTTPServer(("127.0.0.1", 0), _HangingHookHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    _HangingHookHandler.release.set()
    server.shutdown()
    server.server_close()


@pytest.fixture()
def error_hook_server():
    """A server that answers every hook request with HTTP 500."""
    server = HTTPServer(("127.0.0.1", 0), _ErrorHookHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _closed_port_url() -> str:
    """A loopback URL nothing listens on."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{sock.getsockname()[1]}"


def _get_script_path(name: str) -> Path:
    from importlib import resources as importlib_resources

    return Path(str(importlib_resources.files("agent_scan.hooks").joinpath(name)))


IS_WINDOWS = sys.platform == "win32"


# ===================================================================
# Codex: install / uninstall / detect
# ===================================================================


CODEX_AGENT_SCAN_CMD = (
    "PUSH_KEY='pk-codex' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' "
    "TENANT_ID='tid-1' bash '/home/u/.codex/hooks/snyk-agent-guard.sh' --client codex"
)
CODEX_DISCOVER_CMD = (
    "PUSH_KEY='pk-discover' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' "
    "AGENT_SCAN_COMMAND='/usr/local/bin/snyk-agent-scan' "
    "bash '/home/u/.codex/hooks/snyk-agent-guard-discover.sh' --client codex --scope servers"
)


class TestUninstallCodex:
    def test_missing_file(self, tmp_path):
        _uninstall_test_client("codex", tmp_path / "hooks.json")  # should not raise

    def test_no_hooks_key(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"allowedTools": ["Bash"]})
        _uninstall_test_client("codex", path)

        data = json.loads(path.read_text())
        assert data == {"allowedTools": ["Bash"]}

    def test_no_agent_scan_hooks(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"hooks": {"PreToolUse": [_claude_group(OTHER_CMD)]}})
        _uninstall_test_client("codex", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["PreToolUse"]) == 1

    def test_removes_only_agent_scan(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "hooks": {
                    "PreToolUse": [_claude_group(OTHER_CMD), _claude_group(CODEX_AGENT_SCAN_CMD)],
                    "Stop": [_claude_group(CODEX_AGENT_SCAN_CMD)],
                }
            },
        )
        _uninstall_test_client("codex", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["PreToolUse"]) == 1
        assert data["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == OTHER_CMD
        assert "Stop" not in data["hooks"]

    def test_removes_hooks_key_when_empty(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"theme": "dark", "hooks": {"PreToolUse": [_claude_group(CODEX_AGENT_SCAN_CMD)]}})
        _uninstall_test_client("codex", path)

        data = json.loads(path.read_text())
        assert data == {"theme": "dark"}

    def test_preserves_agentguard(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "hooks": {
                    "PreToolUse": [
                        _claude_group(AGENTGUARD_CMD),
                        _claude_group(CODEX_AGENT_SCAN_CMD),
                    ],
                }
            },
        )
        _uninstall_test_client("codex", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["PreToolUse"]) == 1
        assert data["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == AGENTGUARD_CMD

    def test_full_install_then_uninstall(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"unrelated": True})
        _setup_codex_hooks(CODEX_AGENT_SCAN_CMD, path)
        _uninstall_test_client("codex", path)

        data = json.loads(path.read_text())
        assert "hooks" not in data
        assert data["unrelated"] is True


class TestDetectCodex:
    def test_missing_file(self, tmp_path):
        assert _detect_codex_install(tmp_path / "nope.json") is None

    def test_empty_file(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {})
        assert _detect_codex_install(path) is None

    def test_no_hooks_key(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"other": 1})
        assert _detect_codex_install(path) is None

    def test_no_agent_scan_hooks(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"hooks": {"PreToolUse": [_claude_group(OTHER_CMD)]}})
        assert _detect_codex_install(path) is None

    def test_detects_after_install(self, tmp_path):
        path = tmp_path / "hooks.json"
        _setup_codex_hooks(CODEX_AGENT_SCAN_CMD, path)
        _write_conf(path, "pk-codex")

        info = _detect_codex_install(path)
        assert info is not None
        assert info["auth_type"] == "pushkey"
        assert info["auth_value"] == "pk-codex"
        assert info["tenant_id"] == "tid-1"
        assert info["host"] == "api.snyk.io"
        assert set(info["events"]) == set(CODEX_HOOK_EVENTS)

    def test_detects_partial_install(self, tmp_path):
        """Only some events have our hooks."""
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "hooks": {
                    "PreToolUse": [_claude_group(CODEX_AGENT_SCAN_CMD)],
                    "Stop": [_claude_group(CODEX_AGENT_SCAN_CMD)],
                }
            },
        )
        info = _detect_codex_install(path)
        assert info is not None
        assert info["events"] == ["PreToolUse", "Stop"]

    def test_ignores_agentguard(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"hooks": {"PreToolUse": [_claude_group(AGENTGUARD_CMD)]}})
        assert _detect_codex_install(path) is None

    def test_detects_among_other_hooks(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "hooks": {
                    "PreToolUse": [
                        _claude_group(AGENTGUARD_CMD),
                        _claude_group(CODEX_AGENT_SCAN_CMD),
                    ],
                }
            },
        )
        info = _detect_codex_install(path)
        assert info is not None
        assert info["events"] == ["PreToolUse"]

    def test_invalid_json(self, tmp_path):
        path = tmp_path / "hooks.json"
        path.write_text("not json at all")
        with pytest.raises(json.JSONDecodeError):
            _detect_codex_install(path)


class TestDetectInstall:
    @staticmethod
    def _events(client: str) -> list[str]:
        return {
            "claude": CLAUDE_HOOK_EVENTS,
            "cursor": CURSOR_HOOK_EVENTS,
            "codex": CODEX_HOOK_EVENTS,
        }[client]

    @staticmethod
    def _entries(client: str, *commands: str) -> list[dict]:
        if client == "cursor":
            return [_cursor_entry(command) for command in commands]
        return [_claude_group(command) for command in commands]

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_events_follow_constant_order_not_file_order(self, tmp_path, client):
        first, last = self._events(client)[0], self._events(client)[-1]
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "hooks": {
                    last: self._entries(client, CODEX_AGENT_SCAN_CMD),
                    first: self._entries(client, CODEX_AGENT_SCAN_CMD),
                }
            },
        )

        info = _detect_test_client(client, path)

        assert info is not None
        assert info["events"] == [first, last]

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_event_listed_once_when_multiple_commands_match(self, tmp_path, client):
        event = self._events(client)[0]
        path = tmp_path / "hooks.json"
        _write(path, {"hooks": {event: self._entries(client, CODEX_AGENT_SCAN_CMD, CODEX_DISCOVER_CMD)}})

        info = _detect_test_client(client, path)

        assert info is not None
        assert info["events"] == [event]

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_first_match_in_constant_order_supplies_parsed_command(self, tmp_path, client):
        first, last = self._events(client)[0], self._events(client)[-1]
        first_command = (
            "PUSH_KEY='pk-first' REMOTE_HOOKS_BASE_URL='https://first.example' "
            "bash '/x/snyk-agent-guard.sh' --client test"
        )
        later_discovery_command = (
            "PUSH_KEY='pk-later' REMOTE_HOOKS_BASE_URL='https://later.example' "
            "bash '/x/snyk-agent-guard-discover.sh' --client test --scope servers"
        )
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "hooks": {
                    last: self._entries(client, later_discovery_command),
                    first: self._entries(client, first_command),
                }
            },
        )

        _write_conf(path, "pk-first", "https://first.example")

        info = _detect_test_client(client, path)

        assert info is not None
        assert info["auth_value"] == "pk-first"
        assert info["host"] == "first.example"

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_group_without_hooks_key(self, tmp_path, client):
        event = self._events(client)[0]
        path = tmp_path / "hooks.json"
        _write(path, {"hooks": {event: [{"type": "command"}]}})

        assert _detect_test_client(client, path) is None

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_entry_without_command_key(self, tmp_path, client):
        event = self._events(client)[0]
        entries = [{"hooks": [{"type": "command"}]}] if client != "cursor" else [{"other": True}]
        path = tmp_path / "hooks.json"
        _write(path, {"hooks": {event: entries}})

        assert _detect_test_client(client, path) is None

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    @pytest.mark.parametrize("entry", ["string", None])
    def test_non_dict_entry_in_event_list(self, tmp_path, client, entry):
        event = self._events(client)[0]
        path = tmp_path / "hooks.json"
        _write(path, {"hooks": {event: [entry]}})

        with pytest.raises(AttributeError):
            _detect_test_client(client, path)

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_unknown_events_ignored(self, tmp_path, client):
        path = tmp_path / "hooks.json"
        _write(path, {"hooks": {"CustomEvent": self._entries(client, CODEX_AGENT_SCAN_CMD)}})

        assert _detect_test_client(client, path) is None

    def test_claude_shaped_file_read_by_cursor_detector_returns_none(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"hooks": {"stop": [_claude_group(CODEX_AGENT_SCAN_CMD)]}})

        assert _detect_cursor_install(path) is None

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_permission_error_propagates(self, tmp_path, client):
        path = tmp_path / "hooks.json"
        _write(path, {})
        with patch(f"{_G}._read_json_or_empty", side_effect=PermissionError("denied")):
            with pytest.raises(PermissionError, match="denied"):
                _detect_test_client(client, path)


class TestUninstallHooks:
    @staticmethod
    def _event_and_entry(client: str, command: str) -> tuple[str, dict]:
        if client == "cursor":
            return "stop", _cursor_entry(command)
        return "Stop", _claude_group(command)

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_removes_both_forwarder_and_discover_commands(self, tmp_path, capsys, client):
        path = tmp_path / ("settings.json" if client == "claude" else "hooks.json")
        prepare = {
            "claude": _prepare_claude_config,
            "cursor": _prepare_cursor_config,
            "codex": _prepare_codex_config,
        }[client]
        config, _, preserved = prepare(CODEX_AGENT_SCAN_CMD, path, discover_command=CODEX_DISCOVER_CMD)
        _write_config(config, path, preserved, client=client)
        capsys.readouterr()

        _uninstall_test_client(client, path)

        expected_removed = len(self._events_for(client)) + 1
        assert f"Removed {expected_removed} Agent Guard hook(s)" in capsys.readouterr().out

    @staticmethod
    def _events_for(client: str) -> list[str]:
        return {
            "claude": CLAUDE_HOOK_EVENTS,
            "cursor": CURSOR_HOOK_EVENTS,
            "codex": CODEX_HOOK_EVENTS,
        }[client]

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    @pytest.mark.parametrize("filename", ["settings.json", "managed-settings.json", "custom.json"])
    def test_missing_file_message_names_the_actual_file(self, tmp_path, capsys, client, filename):
        _uninstall_test_client(client, tmp_path / filename)

        assert f"No {filename} found. Nothing to uninstall." in capsys.readouterr().out

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_no_backup_when_nothing_matched(self, tmp_path, client):
        event, entry = self._event_and_entry(client, OTHER_CMD)
        path = tmp_path / ("settings.json" if client == "claude" else "hooks.json")
        _write(path, {"hooks": {event: [entry]}})

        _uninstall_test_client(client, path)

        assert not Path(f"{path}.backup").exists()

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    @pytest.mark.parametrize("entry", ["string", None])
    def test_survives_non_dict_entries_in_hook_list(self, tmp_path, client, entry):
        event, _ = self._event_and_entry(client, OTHER_CMD)
        path = tmp_path / ("settings.json" if client == "claude" else "hooks.json")
        original = {"hooks": {event: [entry]}}
        _write(path, original)

        with pytest.raises(AttributeError):
            _uninstall_test_client(client, path)

        assert json.loads(path.read_text()) == original
        assert not Path(f"{path}.backup").exists()

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    @pytest.mark.parametrize("hooks", [[], "x"])
    def test_hooks_value_not_a_dict(self, tmp_path, client, hooks):
        path = tmp_path / ("settings.json" if client == "claude" else "hooks.json")
        _write(path, {"hooks": hooks})

        with pytest.raises(AttributeError):
            _uninstall_test_client(client, path)

    def test_codex_toml_path_routes_to_managed_uninstall(self, tmp_path):
        path = tmp_path / "requirements.toml"
        args = SimpleNamespace(file=str(path))
        with (
            patch(f"{_G}._detect_existing_install", return_value=None),
            patch(f"{_G}._uninstall_hooks") as uninstall,
            patch(f"{_G}._uninstall_codex_managed") as uninstall_managed,
            patch(f"{_G}._remove_hook_script"),
            patch(f"{_G}.rich"),
        ):
            guard_module._uninstall_single_client("codex", args, managed=True)

        uninstall.assert_not_called()
        uninstall_managed.assert_called_once_with(path)

    @pytest.mark.parametrize("client", ["claude", "cursor", "codex"])
    def test_preserves_unknown_events(self, tmp_path, client):
        known_event, guard_entry = self._event_and_entry(client, CODEX_AGENT_SCAN_CMD)
        _, foreign_entry = self._event_and_entry(client, OTHER_CMD)
        path = tmp_path / ("settings.json" if client == "claude" else "hooks.json")
        _write(
            path,
            {
                "hooks": {
                    known_event: [guard_entry],
                    "CustomEvent": [foreign_entry],
                }
            },
        )

        _uninstall_test_client(client, path)

        data = json.loads(path.read_text())
        assert known_event not in data["hooks"]
        assert data["hooks"]["CustomEvent"] == [foreign_entry]


# ===================================================================
# Codex managed: requirements.toml install / uninstall / detect
# ===================================================================


class TestCodexManagedRequirementsToml:
    def _import_managed_helpers(self):
        from agent_scan.guard import (
            _detect_codex_managed_install,
            _render_codex_requirements_toml,
            _uninstall_codex_managed,
        )

        def _install(command, path, _script=None, *, discover_command=None):
            content, _ = _prepare_codex_managed_config(
                command,
                path,
                discover_command=discover_command,
            )
            return _write_codex_managed_config(content, path)

        return (
            _install,
            _uninstall_codex_managed,
            _detect_codex_managed_install,
            _render_codex_requirements_toml,
        )

    def test_render_contains_features_and_all_events(self, tmp_path):
        _, _, _, render = self._import_managed_helpers()
        path = tmp_path / "requirements.toml"
        content = render(CODEX_AGENT_SCAN_CMD, path)
        assert "[features]" in content
        assert "hooks = true" in content
        assert "[hooks]" in content
        assert "managed_dir" in content
        assert "windows_managed_dir" in content
        for event in CODEX_HOOK_EVENTS:
            assert f"[[hooks.{event}]]" in content
            assert f"[[hooks.{event}.hooks]]" in content

    def test_render_adds_async_discovery_group_only_to_session_start(self, tmp_path):
        _, _, _, render = self._import_managed_helpers()

        content = render(
            CODEX_AGENT_SCAN_CMD,
            tmp_path / "requirements.toml",
            discover_command=CODEX_DISCOVER_CMD,
        )

        assert content.count("[[hooks.SessionStart]]") == 2
        assert CODEX_DISCOVER_CMD in content
        assert f'command = "{CODEX_DISCOVER_CMD}"\nasync = true' in content
        for event in set(CODEX_HOOK_EVENTS) - {"SessionStart"}:
            assert content.count(f"[[hooks.{event}]]") == 1

    def test_render_none_preserves_existing_output(self, tmp_path):
        _, _, _, render = self._import_managed_helpers()
        path = tmp_path / "requirements.toml"
        if IS_WINDOWS:
            managed_dir = "/etc/codex/hooks"
            windows_managed_dir = str(tmp_path / "hooks")
        else:
            managed_dir = (tmp_path / "hooks").as_posix()
            windows_managed_dir = r"C:\ProgramData\OpenAI\Codex\hooks"
        expected_lines = [
            "[features]",
            "hooks = true",
            "",
            "[hooks]",
            f"managed_dir = {json.dumps(managed_dir)}",
            f"windows_managed_dir = {json.dumps(windows_managed_dir)}",
            "",
        ]
        for event in CODEX_HOOK_EVENTS:
            expected_lines.extend(
                [
                    f"[[hooks.{event}]]",
                    f"[[hooks.{event}.hooks]]",
                    'type = "command"',
                    f'command = "{CODEX_AGENT_SCAN_CMD}"',
                    "",
                ]
            )

        assert render(CODEX_AGENT_SCAN_CMD, path, discover_command=None) == "\n".join(expected_lines).rstrip() + "\n"

    def test_rendered_discovery_toml_is_valid(self, tmp_path):
        tomllib = pytest.importorskip("tomllib")
        _, _, _, render = self._import_managed_helpers()

        parsed = tomllib.loads(
            render(
                CODEX_AGENT_SCAN_CMD,
                tmp_path / "requirements.toml",
                discover_command=CODEX_DISCOVER_CMD,
            )
        )

        assert len(parsed["hooks"]["SessionStart"]) == 2
        assert parsed["hooks"]["SessionStart"][1]["hooks"] == [
            {"type": "command", "command": CODEX_DISCOVER_CMD, "async": True}
        ]

    def test_rendered_guard_command_with_controls_round_trips_through_tomllib(self, tmp_path):
        tomllib = pytest.importorskip("tomllib")
        _, _, _, render = self._import_managed_helpers()
        guard_command = CODEX_AGENT_SCAN_CMD.replace(
            "TENANT_ID='tid-1'",
            "TENANT_ID='tid-1\n\t\"quoted\" C:\\hooks'",
        )

        parsed = tomllib.loads(render(guard_command, tmp_path / "requirements.toml"))

        assert parsed["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == guard_command

    def test_rendered_discovery_command_with_controls_round_trips_through_tomllib(self, tmp_path):
        tomllib = pytest.importorskip("tomllib")
        _, _, _, render = self._import_managed_helpers()
        discover_command = CODEX_DISCOVER_CMD.replace(
            "AGENT_SCAN_COMMAND='/usr/local/bin/snyk-agent-scan'",
            "AGENT_SCAN_COMMAND='snyk-agent-scan\n\t\"quoted\" C:\\hooks'",
        )

        parsed = tomllib.loads(
            render(
                CODEX_AGENT_SCAN_CMD,
                tmp_path / "requirements.toml",
                discover_command=discover_command,
            )
        )

        assert parsed["hooks"]["SessionStart"][1]["hooks"][0]["command"] == discover_command

    def test_rendered_managed_directories_round_trip_quotes_and_backslashes(self, tmp_path):
        tomllib = pytest.importorskip("tomllib")
        _, _, _, render = self._import_managed_helpers()
        path = tmp_path / 'O\'Brien "QA"' / "requirements.toml"
        expected_managed_dir, expected_windows_managed_dir = guard_module._codex_managed_dirs(path)

        parsed = tomllib.loads(render(CODEX_AGENT_SCAN_CMD, path))

        assert parsed["hooks"]["managed_dir"] == expected_managed_dir
        assert parsed["hooks"]["windows_managed_dir"] == expected_windows_managed_dir

    def test_render_parse_round_trip_splits_guard_and_discovery_commands(self, tmp_path):
        _, _, _, render = self._import_managed_helpers()
        content = render(
            CODEX_AGENT_SCAN_CMD,
            tmp_path / "requirements.toml",
            discover_command=CODEX_DISCOVER_CMD,
        )

        events, guard_command, discover_command = _parse_codex_requirements_toml(content)

        assert events == CODEX_HOOK_EVENTS
        assert guard_command == CODEX_AGENT_SCAN_CMD
        assert discover_command == CODEX_DISCOVER_CMD

    def test_render_parse_round_trip_preserves_control_characters(self, tmp_path):
        _, _, _, render = self._import_managed_helpers()
        guard_command = CODEX_AGENT_SCAN_CMD.replace(
            "TENANT_ID='tid-1'",
            "TENANT_ID='tid-1\b\t\n\f\r\x00\x1f\x7f\"\\'",
        )
        discover_command = CODEX_DISCOVER_CMD.replace(
            "AGENT_SCAN_COMMAND='/usr/local/bin/snyk-agent-scan'",
            "AGENT_SCAN_COMMAND='snyk-agent-scan\b\t\n\f\r\x00\x1f\x7f\"\\'",
        )

        content = render(
            guard_command,
            tmp_path / "requirements.toml",
            discover_command=discover_command,
        )

        events, parsed_guard, parsed_discover = _parse_codex_requirements_toml(content)
        assert events == CODEX_HOOK_EVENTS
        assert parsed_guard == guard_command
        assert parsed_discover == discover_command

    def test_write_then_prepare_same_control_commands_has_no_modified_diff(self, tmp_path):
        path = tmp_path / "requirements.toml"
        guard_command = CODEX_AGENT_SCAN_CMD.replace(
            "TENANT_ID='tid-1'",
            "TENANT_ID='tid-1\b\t\n\f\r\x00\x1f\x7f\"\\'",
        )
        discover_command = CODEX_DISCOVER_CMD.replace(
            "AGENT_SCAN_COMMAND='/usr/local/bin/snyk-agent-scan'",
            "AGENT_SCAN_COMMAND='snyk-agent-scan\b\t\n\f\r\x00\x1f\x7f\"\\'",
        )
        content, _ = _prepare_codex_managed_config(
            guard_command,
            path,
            discover_command=discover_command,
        )
        _write_codex_managed_config(content, path)

        _, diff = _prepare_codex_managed_config(
            guard_command,
            path,
            discover_command=discover_command,
        )

        assert diff == {"added": {}, "modified": {}, "removed": {}}

    def test_install_writes_toml(self, tmp_path):
        install, _, _, _ = self._import_managed_helpers()
        path = tmp_path / "requirements.toml"
        script = tmp_path / "hooks" / "snyk-agent-guard.sh"
        changed = install(CODEX_AGENT_SCAN_CMD, path, script)
        assert changed
        text = path.read_text()
        assert "PUSH_KEY" in text
        assert CODEX_AGENT_SCAN_CMD in text

    def test_install_idempotent(self, tmp_path):
        install, _, _, _ = self._import_managed_helpers()
        path = tmp_path / "requirements.toml"
        script = tmp_path / "hooks" / "snyk-agent-guard.sh"
        install(CODEX_AGENT_SCAN_CMD, path, script)
        assert install(CODEX_AGENT_SCAN_CMD, path, script) is False

    def test_guard_install_writes_discovery_script_and_toml_entry(self, tmp_path):
        path = tmp_path / "requirements.toml"

        with (
            patch(f"{_G}.IS_WINDOWS", False),
            patch(f"{_G}._send_test_event", return_value=_TEST_EVENT_SENT),
            patch(f"{_G}.rich"),
            patch.dict(os.environ, {"AGENT_SCAN_COMMAND": "/usr/local/bin/snyk-agent-scan"}),
        ):
            _install_hooks(
                "codex",
                "codex",
                "pk-test",
                "https://api.snyk.io",
                path,
                "managed",
                "Codex",
                False,
                "tid-1",
                "snyk-token",
                "machine-42",
                machine_serial="",
            )

        assert (tmp_path / "hooks" / "snyk-agent-guard.sh").exists()
        assert (tmp_path / "hooks" / "snyk-agent-guard-discover.sh").exists()
        text = path.read_text()
        assert text.count("[[hooks.SessionStart]]") == 2
        assert "snyk-agent-guard-discover.sh" in text
        assert "AGENT_SCAN_COMMAND" not in text
        guard_config = tmp_path / "hooks" / guard_module.GUARD_CONFIG_NAME
        assert guard_module._read_guard_config(guard_config)["AGENT_SCAN_COMMAND"] == "/usr/local/bin/snyk-agent-scan"
        if not IS_WINDOWS:
            assert stat.S_IMODE(guard_config.stat().st_mode) == 0o644

    def test_guard_install_without_agent_scan_command_warns_and_removes_stale_discovery_script(self, tmp_path):
        path = tmp_path / "requirements.toml"
        discover_script = tmp_path / "hooks" / "snyk-agent-guard-discover.sh"
        discover_script.parent.mkdir(parents=True)
        discover_script.write_text("stale\n")

        with (
            patch(f"{_G}.IS_WINDOWS", False),
            patch(f"{_G}._agent_scan_command", return_value=None),
            patch(f"{_G}._send_test_event", return_value=_TEST_EVENT_SENT),
            patch(f"{_G}.rich") as rich,
        ):
            _install_hooks(
                "codex",
                "codex",
                "pk-test",
                "https://api.snyk.io",
                path,
                "managed",
                "Codex",
                False,
                "tid-1",
                "snyk-token",
                "machine-42",
                machine_serial="",
            )

        assert not discover_script.exists()
        assert "snyk-agent-guard-discover" not in path.read_text()
        assert any("AGENT_SCAN_COMMAND is not set" in call.args[0] for call in rich.print.call_args_list if call.args)

    def test_detect_after_install(self, tmp_path):
        install, _, detect, _ = self._import_managed_helpers()
        path = tmp_path / "requirements.toml"
        script = tmp_path / "hooks" / "snyk-agent-guard.sh"
        install(CODEX_AGENT_SCAN_CMD, path, script)
        _write_conf(path, "pk-codex")

        info = detect(path)
        assert info is not None
        assert info["auth_value"] == "pk-codex"
        assert info["tenant_id"] == "tid-1"
        assert set(info["events"]) == set(CODEX_HOOK_EVENTS)

    def test_detect_uses_guard_command_when_discovery_block_is_first(self, tmp_path):
        _, _, detect, _ = self._import_managed_helpers()
        path = tmp_path / "requirements.toml"
        path.write_text(
            "[[hooks.SessionStart]]\n"
            "[[hooks.SessionStart.hooks]]\n"
            'type = "command"\n'
            f'command = "{CODEX_DISCOVER_CMD}"\n'
            "async = true\n\n"
            "[[hooks.PreToolUse]]\n"
            "[[hooks.PreToolUse.hooks]]\n"
            'type = "command"\n'
            f'command = "{CODEX_AGENT_SCAN_CMD}"\n'
        )

        _write_conf(path, "pk-codex")
        info = detect(path)

        assert info is not None
        assert info["auth_value"] == "pk-codex"
        assert info["tenant_id"] == "tid-1"

    def test_prepare_with_same_commands_is_idempotent(self, tmp_path):
        path = tmp_path / "requirements.toml"
        content, _ = _prepare_codex_managed_config(
            CODEX_AGENT_SCAN_CMD,
            path,
            discover_command=CODEX_DISCOVER_CMD,
        )
        path.write_text(content)

        _, diff = _prepare_codex_managed_config(
            CODEX_AGENT_SCAN_CMD,
            path,
            discover_command=CODEX_DISCOVER_CMD,
        )

        assert diff == {"added": {}, "modified": {}, "removed": {}}

    def test_prepare_marks_discover_only_change_as_session_start_modified(self, tmp_path):
        path = tmp_path / "requirements.toml"
        content, _ = _prepare_codex_managed_config(
            CODEX_AGENT_SCAN_CMD,
            path,
            discover_command=CODEX_DISCOVER_CMD,
        )
        path.write_text(content)
        new_discover_command = CODEX_DISCOVER_CMD.replace("/home/u/.codex/hooks", "/opt/codex/hooks")

        _, diff = _prepare_codex_managed_config(
            CODEX_AGENT_SCAN_CMD,
            path,
            discover_command=new_discover_command,
        )

        assert set(diff["modified"]) == {"SessionStart"}
        assert diff["modified"]["SessionStart"]["expected_value"][1]["command"] == new_discover_command
        assert diff["modified"]["SessionStart"]["actual_value"][1]["command"] == CODEX_DISCOVER_CMD

    def test_detect_dispatches_via_extension(self, tmp_path):
        install, _, _, _ = self._import_managed_helpers()
        path = tmp_path / "requirements.toml"
        script = tmp_path / "hooks" / "snyk-agent-guard.sh"
        install(CODEX_AGENT_SCAN_CMD, path, script)
        _write_conf(path, "pk-codex")

        info = _detect_codex_install(path)
        assert info is not None
        assert info["auth_value"] == "pk-codex"

    def test_uninstall_missing_file_is_noop(self, tmp_path):
        _, uninstall, _, _ = self._import_managed_helpers()
        uninstall(tmp_path / "requirements.toml")  # should not raise

    def test_parse_backslash_path_no_unicode_escape(self):
        toml = (
            "[[hooks.PreToolUse.hooks]]\n"
            'type = "command"\n'
            "command = \"PUSH_KEY='pk' bash 'C:\\\\Users\\\\me\\\\hooks\\\\snyk-agent-guard.sh' --client codex\"\n"
        )
        events, cmd, discover_cmd = _parse_codex_requirements_toml(toml)
        assert "PreToolUse" in events
        assert "C:\\Users\\me\\hooks\\snyk-agent-guard.sh" in cmd
        assert discover_cmd is None

    def test_discovery_backslash_path_round_trips(self, tmp_path):
        _, _, _, render = self._import_managed_helpers()
        discover_command = CODEX_DISCOVER_CMD.replace(
            "bash '/home/u/.codex/hooks/snyk-agent-guard-discover.sh'",
            r"bash 'C:\ProgramData\OpenAI\Codex\hooks\snyk-agent-guard-discover.sh'",
        )

        content = render(
            CODEX_AGENT_SCAN_CMD,
            tmp_path / "requirements.toml",
            discover_command=discover_command,
        )
        _, _, parsed_discover = _parse_codex_requirements_toml(content)

        assert parsed_discover == discover_command

    def test_prepare_refuses_unparseable_existing_toml(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text('command = "C:\\Users\\bad"\n')
        before = path.read_bytes()
        with pytest.raises(CodexRequirementsError, match="not valid TOML"):
            _prepare_codex_managed_config(CODEX_AGENT_SCAN_CMD, path)
        assert path.read_bytes() == before


# ===================================================================
# Codex managed: requirements.toml is edited in place
# ===================================================================

_CODEX_ADMIN_POLICY = """\
# Managed by IT. Do not edit by hand.
allowed_approval_policies = ["never", "on-request"]  # keep in sync with MDM

[features]
hooks = true

[sandbox]
mode = 'read-only'

[[hooks.PreToolUse]]
matcher = "^Bash$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "python3 /etc/codex/hooks/policy.py"
"""


def _codex_managed_install(path: Path, command: str = CODEX_AGENT_SCAN_CMD, *, discover_command=None) -> bool:
    content, _ = _prepare_codex_managed_config(command, path, discover_command=discover_command)
    return _write_codex_managed_config(content, path)


def _codex_dirs_toml(path: Path) -> str:
    managed_dir, windows_managed_dir = guard_module._codex_managed_dirs(path)
    return f"managed_dir = {toml_escape(managed_dir)}\nwindows_managed_dir = {toml_escape(windows_managed_dir)}\n"


def _codex_guard_free(text: str) -> str:
    """``text`` without the lines Guard writes for its hooks."""
    data = guard_module.tomllib.loads(text)
    for groups in data.get("hooks", {}).values():
        if isinstance(groups, list):
            for group in groups:
                for entry in group.get("hooks", []):
                    assert not _is_agent_scan_command(entry.get("command", "")), text
    return text


class TestCodexRequirementsInPlace:
    @pytest.fixture(autouse=True)
    def _posix_paths(self):
        with patch(f"{_G}.IS_WINDOWS", False), patch(f"{_G}.rich"):
            yield

    def test_install_keeps_admin_content_byte_for_byte(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text(_CODEX_ADMIN_POLICY, encoding="utf-8")

        assert _codex_managed_install(path, discover_command=CODEX_DISCOVER_CMD)

        text = path.read_text(encoding="utf-8")
        assert text.startswith(_CODEX_ADMIN_POLICY)
        appended = text[len(_CODEX_ADMIN_POLICY) :]
        assert appended.startswith("\n[hooks]\n" + _codex_dirs_toml(path) + "\n")
        for event in CODEX_HOOK_EVENTS:
            assert f"[[hooks.{event}]]\n[[hooks.{event}.hooks]]\n" in appended
        assert appended.endswith(f"command = {toml_escape(CODEX_DISCOVER_CMD)}\nasync = true\n")
        _write_conf(path, "pk-codex")
        info = _detect_codex_install(path)
        assert info is not None and info["auth_value"] == "pk-codex"

    def test_install_into_missing_file_matches_render(self, tmp_path):
        path = tmp_path / "requirements.toml"
        _codex_managed_install(path, discover_command=CODEX_DISCOVER_CMD)
        expected = guard_module._render_codex_requirements_toml(
            CODEX_AGENT_SCAN_CMD, path, discover_command=CODEX_DISCOVER_CMD
        )
        assert path.read_text(encoding="utf-8") == expected

    def test_install_into_empty_file_matches_render(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text("", encoding="utf-8")
        _codex_managed_install(path)
        assert path.read_text(encoding="utf-8") == guard_module._render_codex_requirements_toml(
            CODEX_AGENT_SCAN_CMD, path
        )

    @pytest.mark.parametrize("policy", ["", "[features]\r\nhooks = true\r\n# déjà vu\r\n"])
    def test_managed_install_preserves_bom_prefixed_requirements(self, tmp_path, monkeypatch, policy):
        path = tmp_path / "requirements.toml"
        original = codecs.BOM_UTF8 + policy.encode()
        path.write_bytes(original)
        monkeypatch.setenv("PUSH_KEY", "pk-codex")
        monkeypatch.delenv("ADS_TOKEN_COMMAND", raising=False)
        monkeypatch.delenv("TENANT_ID", raising=False)
        args = SimpleNamespace(
            guard_command="install",
            client="codex",
            managed=True,
            file=str(path),
            url="https://api.snyk.io",
            machine_id="machine-42",
        )

        with (
            patch(f"{_G}._send_test_event", return_value=_TEST_EVENT_SENT),
            patch(f"{_G}._send_servers_discovered_event"),
        ):
            assert guard_module.run_guard(args) == 0

        installed = path.read_bytes()
        assert installed.startswith(original)
        assert b"[[hooks.SessionStart]]" in installed
        assert _guard_backup(path).read_bytes() == original

    def test_managed_uninstall_preserves_policy_after_bom_prefixed_hook(self, tmp_path, monkeypatch):
        path = tmp_path / "requirements.toml"
        policy = b"[features]\r\nhooks = true\r\n"
        hook = (
            "[[hooks.Stop]]\r\n"
            "[[hooks.Stop.hooks]]\r\n"
            'type = "command"\r\n'
            f"command = {toml_escape(CODEX_AGENT_SCAN_CMD)}\r\n\r\n"
        ).encode()
        path.write_bytes(codecs.BOM_UTF8 + hook + policy)
        monkeypatch.delenv("SNYK_TOKEN", raising=False)

        args = SimpleNamespace(guard_command="uninstall", client="codex", managed=True, file=str(path))
        assert guard_module.run_guard(args) == 0
        assert path.read_bytes() == codecs.BOM_UTF8 + policy

    def test_install_twice_does_not_rewrite(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text(_CODEX_ADMIN_POLICY, encoding="utf-8")
        _codex_managed_install(path, discover_command=CODEX_DISCOVER_CMD)
        _guard_backup(path).unlink()
        installed = path.read_bytes()

        content, diff = _prepare_codex_managed_config(CODEX_AGENT_SCAN_CMD, path, discover_command=CODEX_DISCOVER_CMD)
        with patch(f"{_G}._atomic_write_text") as write:
            assert _write_codex_managed_config(content, path) is False

        write.assert_not_called()
        assert diff == {"added": {}, "modified": {}, "removed": {}}
        assert path.read_bytes() == installed
        assert not _guard_backup(path).exists()

    def test_reinstall_with_new_push_key_changes_only_guard_command_lines(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text(_CODEX_ADMIN_POLICY, encoding="utf-8")
        _codex_managed_install(path, discover_command=CODEX_DISCOVER_CMD)
        before = path.read_text(encoding="utf-8").split("\n")

        new_cmd = CODEX_AGENT_SCAN_CMD.replace("pk-codex", "pk-rotated")
        new_discover = CODEX_DISCOVER_CMD.replace("pk-discover", "pk-rotated")
        assert _codex_managed_install(path, new_cmd, discover_command=new_discover)
        after = path.read_text(encoding="utf-8").split("\n")

        assert len(after) == len(before)
        changed = [(old, new) for old, new in zip(before, after, strict=True) if old != new]
        assert changed
        for old, new in changed:
            assert old.startswith("command = ") and "PUSH_KEY=" in old
            assert new in (f"command = {toml_escape(new_cmd)}", f"command = {toml_escape(new_discover)}")

    def test_install_then_uninstall_restores_original_bytes(self, tmp_path):
        path = tmp_path / "requirements.toml"
        original = '# policy\nallowed_approval_policies = ["never"]\n\n[features]\nhooks = true  # pinned\n\n[sandbox]\nmode = "x"\n'
        path.write_text(original, encoding="utf-8")
        before = path.read_bytes()

        _codex_managed_install(path, discover_command=CODEX_DISCOVER_CMD)
        guard_module._uninstall_codex_managed(path)

        assert path.read_bytes() == before

    def test_uninstall_keeps_non_guard_content(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text(_CODEX_ADMIN_POLICY, encoding="utf-8")
        _codex_managed_install(path, discover_command=CODEX_DISCOVER_CMD)

        guard_module._uninstall_codex_managed(path)

        assert path.exists()
        text = _codex_guard_free(path.read_text(encoding="utf-8"))
        # A non-Guard hook remains and may live in the managed dir, so the dirs stay.
        assert text == _CODEX_ADMIN_POLICY + "\n[hooks]\n" + _codex_dirs_toml(path)
        assert _detect_codex_install(path) is None

    def test_install_adds_hooks_flag_to_existing_features_table(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text("[features]\nother = 1\n\n# trailing comment\n", encoding="utf-8")
        _codex_managed_install(path)
        text = path.read_text(encoding="utf-8")
        assert text.startswith("[features]\nother = 1\nhooks = true\n\n# trailing comment\n\n[hooks]\n")

    def test_install_turns_disabled_hooks_flag_on_and_warns(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text("[features]\n  hooks = false # off\n", encoding="utf-8")
        with patch(f"{_G}.rich") as rich:
            _codex_managed_install(path)
        assert path.read_text(encoding="utf-8").startswith("[features]\n  hooks = true\n\n[hooks]\n")
        assert any("hooks was False" in str(c.args[0]) for c in rich.print.call_args_list if c.args)

    def test_install_appends_features_table_when_missing(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text('allowed_approval_policies = ["never"]', encoding="utf-8")  # no final newline
        _codex_managed_install(path)
        text = path.read_text(encoding="utf-8")
        assert text.startswith(
            'allowed_approval_policies = ["never"]\n\n[features]\nhooks = true\n\n[hooks]\n' + _codex_dirs_toml(path)
        )

    def test_install_adds_dirs_to_existing_hooks_table(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text("[features]\nhooks = true\n\n[hooks]\n# managed below\n\n[other]\nx = 1\n", encoding="utf-8")
        _codex_managed_install(path)
        text = path.read_text(encoding="utf-8")
        assert text.startswith("[features]\nhooks = true\n\n[hooks]\n" + _codex_dirs_toml(path) + "# managed below\n")
        assert "[other]\nx = 1\n\n[[hooks.PreToolUse]]\n" in text

    def test_install_keeps_existing_identical_managed_dir_written_as_literal(self, tmp_path):
        path = tmp_path / "requirements.toml"
        managed_dir, _ = guard_module._codex_managed_dirs(path)
        path.write_text(f"[hooks]\nmanaged_dir = '{managed_dir}'\n", encoding="utf-8")
        _codex_managed_install(path)
        text = path.read_text(encoding="utf-8")
        assert text.count("managed_dir =") == 1  # only the admin's literal line
        assert f"[hooks]\nmanaged_dir = '{managed_dir}'\n\n" in text

    def test_install_keeps_admins_managed_dir(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text('[hooks]\nmanaged_dir = "/opt/enterprise/hooks"\n', encoding="utf-8")
        _codex_managed_install(path)
        text = path.read_text(encoding="utf-8")
        assert text.startswith('[hooks]\nmanaged_dir = "/opt/enterprise/hooks"\n\n')
        assert guard_module.tomllib.loads(text)["hooks"]["managed_dir"] == "/opt/enterprise/hooks"
        assert guard_module._parse_codex_requirements_toml(text)[0]  # Guard hooks installed

    def test_install_then_uninstall_with_admins_managed_dir_restores_original_bytes(self, tmp_path):
        path = tmp_path / "requirements.toml"
        original = (
            '[features]\nhooks = true\n\n[hooks]\nmanaged_dir = "/opt/enterprise/hooks"\n\n'
            '[[hooks.SessionStart]]\n[[hooks.SessionStart.hooks]]\ntype = "command"\ncommand = "/opt/enterprise/hooks/audit.sh"\n'
        )
        path.write_text(original, encoding="utf-8")
        _codex_managed_install(path, discover_command=CODEX_DISCOVER_CMD)
        guard_module._uninstall_codex_managed(path)
        assert path.read_text(encoding="utf-8") == original

    def test_install_keeps_other_platform_dir_without_adding_its_own(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text("[hooks]\nwindows_managed_dir = 'D:\\hooks'\n", encoding="utf-8")
        _codex_managed_install(path)
        text = path.read_text(encoding="utf-8")
        assert text.startswith("[hooks]\nwindows_managed_dir = 'D:\\hooks'\n\n[features]\nhooks = true\n\n[[hooks.")
        assert text.count("managed_dir =") == 1

    def test_windows_install_keeps_admins_windows_managed_dir(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text("[hooks]\nwindows_managed_dir = 'D:\\hooks'\n", encoding="utf-8")
        with patch(f"{_G}.IS_WINDOWS", True):
            _codex_managed_install(path)
        text = path.read_text(encoding="utf-8")
        assert text.startswith("[hooks]\nwindows_managed_dir = 'D:\\hooks'\n")
        assert guard_module.tomllib.loads(text)["hooks"]["windows_managed_dir"] == "D:\\hooks"

    def test_install_invalid_toml_fails_and_leaves_file(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text("[features\nhooks = true\n", encoding="utf-8")
        before = path.read_bytes()
        with pytest.raises(CodexRequirementsError, match="not valid TOML"):
            _prepare_codex_managed_config(CODEX_AGENT_SCAN_CMD, path)
        assert path.read_bytes() == before

    def test_install_refuses_layout_it_cannot_append_to(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text('[hooks]\nPreToolUse = [{ hooks = [{ type = "command", command = "x" }] }]\n', encoding="utf-8")
        before = path.read_bytes()
        with pytest.raises(CodexRequirementsError, match="layout not supported"):
            _prepare_codex_managed_config(CODEX_AGENT_SCAN_CMD, path)
        assert path.read_bytes() == before

    @pytest.mark.parametrize(
        "layout",
        [
            '[[hooks.Stop]]\nhooks = [{{ type = "command", command = {command} }}]\n',
            '[[hooks.Stop]]\n[hooks.Stop.extra]\nnote = "x"\n[[hooks.Stop.hooks]]\ntype = "command"\ncommand = {command}\n',
        ],
        ids=["inline-entries", "extra-nested-table"],
    )
    def test_guard_hook_in_layout_it_cannot_edit_is_refused(self, tmp_path, layout):
        path = tmp_path / "requirements.toml"
        path.write_text(
            _CODEX_ADMIN_POLICY + "\n" + layout.format(command=json.dumps(CODEX_AGENT_SCAN_CMD)), encoding="utf-8"
        )
        before = path.read_bytes()
        for edit in (
            lambda: _prepare_codex_managed_config(CODEX_AGENT_SCAN_CMD, path),
            lambda: _strip_guard_from_codex_requirements(path.read_text(encoding="utf-8"), path),
        ):
            with pytest.raises(CodexRequirementsError, match="layout Agent Guard cannot edit"):
                edit()
        assert path.read_bytes() == before

    def test_uninstall_invalid_toml_fails_and_leaves_file(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text(
            guard_module._render_codex_requirements_toml(CODEX_AGENT_SCAN_CMD, path) + "[broken\n", encoding="utf-8"
        )
        before = path.read_bytes()
        with pytest.raises(CodexRequirementsError, match="not valid TOML"):
            guard_module._uninstall_codex_managed(path)
        assert path.read_bytes() == before

    def test_run_guard_reports_requirements_error(self):
        with (
            patch(f"{_G}._run_uninstall", side_effect=CodexRequirementsError("/etc/codex/requirements.toml: boom")),
            patch(f"{_G}.rich") as rich,
        ):
            assert guard_module.run_guard(SimpleNamespace(guard_command="uninstall")) == 1
        assert "boom" in rich.print.call_args.args[0]

    def test_uninstall_removes_only_guard_entry_from_mixed_group(self, tmp_path):
        path = tmp_path / "requirements.toml"
        mixed = (
            "[[hooks.PreToolUse]]\n"
            'matcher = "^Bash$"\n'
            "\n"
            "[[hooks.PreToolUse.hooks]]\n"
            'type = "command"\n'
            'command = "python3 /etc/codex/hooks/policy.py"\n'
            "\n"
            "[[hooks.PreToolUse.hooks]]\n"
            'type = "command"\n'
            f"command = {toml_escape(CODEX_AGENT_SCAN_CMD)}\n"
            "\n"
            "[sandbox]\n"
            'mode = "x"\n'
        )
        path.write_text(mixed, encoding="utf-8")

        guard_module._uninstall_codex_managed(path)

        assert path.read_text(encoding="utf-8") == (
            "[[hooks.PreToolUse]]\n"
            'matcher = "^Bash$"\n'
            "\n"
            "[[hooks.PreToolUse.hooks]]\n"
            'type = "command"\n'
            'command = "python3 /etc/codex/hooks/policy.py"\n'
            "\n"
            "[sandbox]\n"
            'mode = "x"\n'
        )

    @pytest.mark.parametrize(
        "original",
        [
            b"# policy\r\n[features]\r\nhooks = true\r\n\r\n[sandbox]\r\nmode = 'x'\r\n",
            b"# policy\n[features]\nhooks = true\n\n[sandbox]\nmode = 'x'\n",
            b"# policy\r\n[features]\nhooks = true\r\n\n[sandbox]\nmode = 'x'\r\n",
        ],
        ids=["crlf", "lf", "mixed"],
    )
    def test_line_endings_survive_install_and_uninstall(self, tmp_path, original):
        # On every platform, including LF-only and mixed files on Windows.
        path = tmp_path / "requirements.toml"
        path.write_bytes(original)

        _codex_managed_install(path)
        assert path.read_bytes().startswith(original)

        guard_module._uninstall_codex_managed(path)
        assert path.read_bytes() == original

    def test_crlf_file_gets_crlf_guard_blocks(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_bytes(b"# policy\r\n[features]\r\nhooks = true\r\n")

        _codex_managed_install(path)

        installed = path.read_bytes()
        assert installed.count(b"\n") == installed.count(b"\r\n")

    def test_uninstall_removes_guard_hook_written_as_literal_string(self, tmp_path):
        path = tmp_path / "requirements.toml"
        command = CODEX_AGENT_SCAN_CMD.replace("'", "")
        path.write_text(
            _CODEX_ADMIN_POLICY + f"\n[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = 'command'\ncommand = '{command}'\n",
            encoding="utf-8",
        )

        guard_module._uninstall_codex_managed(path)

        assert path.read_text(encoding="utf-8") == _CODEX_ADMIN_POLICY


class TestStripGuardFromCodexRequirements:
    PATH = Path("/etc/codex/requirements.toml")

    @pytest.fixture(autouse=True)
    def _posix(self):
        with patch(f"{_G}.IS_WINDOWS", False):
            yield

    def _render(self, **kwargs) -> str:
        return guard_module._render_codex_requirements_toml(CODEX_AGENT_SCAN_CMD, self.PATH, **kwargs)

    def test_rendered_guard_file_keeps_only_features_flag(self):
        text = self._render(discover_command=CODEX_DISCOVER_CMD)
        assert _strip_guard_from_codex_requirements(text, self.PATH) == "[features]\nhooks = true\n"

    def test_default_path_is_codex_managed_path(self):
        text = guard_module._render_codex_requirements_toml(CODEX_AGENT_SCAN_CMD, CODEX_MANAGED_HOOKS_PATH)
        assert _strip_guard_from_codex_requirements(text) == "[features]\nhooks = true\n"

    def test_dirs_kept_when_other_hooks_remain(self):
        text = self._render() + '\n[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "command"\ncommand = "/bin/true"\n'
        stripped = _strip_guard_from_codex_requirements(text, self.PATH)
        assert stripped == (
            "[features]\nhooks = true\n\n[hooks]\n"
            + _codex_dirs_toml(self.PATH)
            + '\n[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "command"\ncommand = "/bin/true"\n'
        )

    def _guard_group(self) -> str:
        return (
            f'\n[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "command"\ncommand = {toml_escape(CODEX_AGENT_SCAN_CMD)}\n'
        )

    def test_dirs_kept_when_value_differs(self):
        text = '[hooks]\nmanaged_dir = "/opt/other"\nwindows_managed_dir = "C:\\\\ProgramData\\\\OpenAI\\\\Codex\\\\hooks"\n'
        text += self._guard_group()
        assert _strip_guard_from_codex_requirements(text, self.PATH) == '[hooks]\nmanaged_dir = "/opt/other"\n'

    def test_windows_dir_compared_unescaped_in_any_quoting(self):
        literal = (
            "[hooks]\nmanaged_dir = '/etc/codex/hooks'\nwindows_managed_dir = 'C:\\ProgramData\\OpenAI\\Codex\\hooks'\n"
        ) + self._guard_group()
        assert _strip_guard_from_codex_requirements(literal, self.PATH) == ""

    def test_admins_dirs_equal_to_guards_kept_without_guard_hooks(self):
        text = "[hooks]\n" + _codex_dirs_toml(self.PATH)
        assert _strip_guard_from_codex_requirements(text, self.PATH) == text

    def test_hooks_header_with_comment_is_kept(self):
        text = "[hooks]\n# keep me\n" + _codex_dirs_toml(self.PATH) + self._guard_group()
        assert _strip_guard_from_codex_requirements(text, self.PATH) == "[hooks]\n# keep me\n"

    def test_guard_group_between_admin_tables(self):
        guard = (
            f'[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "command"\ncommand = {toml_escape(CODEX_AGENT_SCAN_CMD)}\n'
        )
        text = f"[a]\nx = 1\n\n{guard}\n# about b\n[b]\ny = 2\n"
        assert _strip_guard_from_codex_requirements(text, self.PATH) == "[a]\nx = 1\n\n# about b\n[b]\ny = 2\n"

    def test_guard_group_with_literal_command_string(self):
        guard_literal = f"[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = 'command'\ncommand = '{CODEX_AGENT_SCAN_CMD.replace(chr(39), '')}'\n"
        assert _is_agent_scan_command(CODEX_AGENT_SCAN_CMD.replace("'", ""))
        assert _strip_guard_from_codex_requirements("x = 1\n\n" + guard_literal, self.PATH) == "x = 1\n"

    def test_invalid_toml_raises(self):
        with pytest.raises(CodexRequirementsError, match="not valid TOML"):
            _strip_guard_from_codex_requirements("[hooks\n", self.PATH)

    def test_header_lookalike_inside_multiline_string_is_refused_not_corrupted(self):
        tricky = (
            'note = """\n[[hooks.Stop]]\n"""\n\n'
            f'[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "command"\ncommand = {toml_escape(CODEX_AGENT_SCAN_CMD)}\n'
        )
        # The line model miscounts the groups here; the edit is refused.
        with pytest.raises(CodexRequirementsError, match="layout"):
            _strip_guard_from_codex_requirements(tricky, self.PATH)


# ===================================================================
# Version placeholder of the forwarder scripts
# ===================================================================


_FORWARDER_SCRIPTS = ("snyk-agent-guard.sh", "snyk-agent-guard.ps1")
_TRAMPOLINE_SCRIPTS = ("snyk-agent-guard-discover.sh", "snyk-agent-guard-discover.ps1")

_VERSION_PLACEHOLDER = b"__AGENT_SCAN_VERSION__"
# The line the release pipeline stamps: `AGENT_SCAN_VERSION="..."` (sh) or
# `$AGENT_SCAN_VERSION = "..."` (ps1). The fallback comparison further down is not matched.
_VERSION_ASSIGNMENT_RE = re.compile(rb'^(\$?AGENT_SCAN_VERSION\s*=\s*")' + _VERSION_PLACEHOLDER + rb'(")', re.MULTILINE)

# Anything no fallback could have produced.
_SENTINEL_VERSION = "9.9.9-test"


def _stamped_script(tmp_path: Path, name: str) -> Path:
    """A copy of forwarder *name* stamped the way the release pipeline does it."""
    shipped = _get_script_path(name).read_bytes()
    stamped, count = _VERSION_ASSIGNMENT_RE.subn(rb"\g<1>" + _SENTINEL_VERSION.encode() + rb"\g<2>", shipped)
    assert count == 1, f"{name}: expected exactly one version assignment to stamp"
    dest = tmp_path / "hooks" / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(stamped)
    return dest


# Matched on bytes, and Windows checks the scripts out with CRLF, so the line end may carry \r.
_SH_BUDGET_RE = re.compile(rb"^TIMEOUT_SECONDS=(\d+)(?=\r?$)", re.MULTILINE)
_PS_BUDGET_RE = re.compile(rb"^\$TIMEOUT_SECONDS = (\d+)(?=\r?$)", re.MULTILINE)


def _forwarder_with_budget(tmp_path: Path, name: str, seconds: int) -> Path:
    """A copy of forwarder *name* whose timeout constant is *seconds*.

    Lets a test watch a timeout fire without waiting the shipped budget. Bytes in and out
    keep the line endings as shipped.
    """
    regex = _PS_BUDGET_RE if name.endswith(".ps1") else _SH_BUDGET_RE
    shipped = _get_script_path(name).read_bytes()
    patched, count = regex.subn(lambda m: m.group(0)[: m.start(1) - m.start(0)] + str(seconds).encode(), shipped)
    assert count == 1, f"{name}: expected exactly one TIMEOUT_SECONDS to rewrite"
    dest = tmp_path / name
    dest.write_bytes(patched)
    return dest


# A timeout flag followed directly by a number would bypass the one constant.
_TIMEOUT_LITERAL_RE = re.compile(r"(?:--max-time|-TimeoutSec)\s+\d")
# How long agent-monitor may legitimately take to answer: it holds a PreToolUse for up to
# 25 s until the session's discovery arrives, then evaluates within its 25 s session
# autorelease budget.
_SERVER_BUDGET_SECONDS = 50

# The sentence both forwarders show the user when they fail open. Claude Code and Codex
# render it from a `systemMessage` JSON field on stdout; every client gets it on stderr.
FAIL_OPEN_MESSAGE = (
    "Unable to reach Snyk Evo to validate agent behavior. Please check your network and configuration and try again."
)
# Clients whose hook output schema defines `systemMessage` (Claude Code and Codex docs);
# Cursor's permission hooks block on stdout that does not match their schema and Copilot
# documents no such field, so those two must see nothing on stdout.
SYSTEM_MESSAGE_CLIENTS = ("claude-code", "codex")
NO_STDOUT_CLIENTS = ("cursor", "github-copilot")
_SH_MESSAGE_RE = re.compile(rb'^FAIL_OPEN_MESSAGE="(.*)"(?=\r?$)', re.MULTILINE)
_PS_MESSAGE_RE = re.compile(rb'^\$FAIL_OPEN_MESSAGE = "(.*)"(?=\r?$)', re.MULTILINE)


def _fail_open_message(name: str) -> str:
    """The fail-open sentence as shipped in forwarder *name*."""
    regex = _PS_MESSAGE_RE if name.endswith(".ps1") else _SH_MESSAGE_RE
    matches = regex.findall(_get_script_path(name).read_bytes())
    assert len(matches) == 1, f"{name}: expected exactly one FAIL_OPEN_MESSAGE, found {matches}"
    return matches[0].decode()


class TestHookScriptFailOpenMessage:
    """The sentence is embedded in JSON verbatim, so it has to be identical in both scripts
    and free of anything that would need escaping."""

    @pytest.mark.parametrize("name", _FORWARDER_SCRIPTS)
    def test_shipped_sentence_matches_the_pinned_one(self, name):
        assert _fail_open_message(name) == FAIL_OPEN_MESSAGE

    def test_sentence_needs_no_json_escaping(self):
        assert not re.search(r'["\\\x00-\x1f\x7f]', FAIL_OPEN_MESSAGE)
        assert json.loads('{"systemMessage":"' + FAIL_OPEN_MESSAGE + '"}') == {"systemMessage": FAIL_OPEN_MESSAGE}

    def test_sentence_is_well_under_claude_codes_cap(self):
        # Claude Code caps systemMessage at 10,000 characters and drops longer values.
        assert len(FAIL_OPEN_MESSAGE) < 1000


class TestHookScriptRequestBudget:
    """Both forwarders bound the request with one constant that outlasts the server's
    budget."""

    @staticmethod
    def _budget(name: str) -> int:
        text = _get_script_path(name).read_bytes()
        regex = _PS_BUDGET_RE if name.endswith(".ps1") else _SH_BUDGET_RE
        matches = regex.findall(text)
        assert len(matches) == 1, f"{name}: expected exactly one TIMEOUT_SECONDS, found {matches}"
        return int(matches[0])

    @pytest.mark.parametrize("name", _FORWARDER_SCRIPTS)
    def test_budget_outlasts_the_server_budget(self, name):
        assert self._budget(name) > _SERVER_BUDGET_SECONDS

    def test_both_forwarders_share_one_budget(self):
        assert self._budget("snyk-agent-guard.sh") == self._budget("snyk-agent-guard.ps1")

    @pytest.mark.parametrize("name", _FORWARDER_SCRIPTS)
    def test_no_timeout_literal_bypasses_the_resolved_value(self, name):
        assert _TIMEOUT_LITERAL_RE.search(_get_script_path(name).read_text()) is None


class TestHookScriptVersionPlaceholder:
    """The release pipeline stamps the forwarders' version; install copies them verbatim."""

    @pytest.mark.parametrize("name", _FORWARDER_SCRIPTS)
    def test_bundled_script_has_one_assignment_to_stamp(self, name):
        assert len(_VERSION_ASSIGNMENT_RE.findall(_get_script_path(name).read_bytes())) == 1

    @pytest.mark.parametrize("name", _FORWARDER_SCRIPTS)
    def test_bundled_script_keeps_the_fallback_literal(self, name):
        """Stamping must only touch the assignment: the comparison against the literal
        placeholder is what scrubs a script that was never stamped."""
        assert _get_script_path(name).read_bytes().count(_VERSION_PLACEHOLDER) == 2

    @pytest.mark.parametrize("name", _FORWARDER_SCRIPTS + _TRAMPOLINE_SCRIPTS)
    def test_copy_is_verbatim(self, tmp_path, name):
        dest = tmp_path / "hooks" / name
        guard_module._copy_hook_script(dest)

        assert dest.read_bytes() == _get_script_path(name).read_bytes()

    @pytest.mark.parametrize("name", _TRAMPOLINE_SCRIPTS)
    def test_trampolines_carry_no_placeholder(self, name):
        """The trampolines exec the CLI, which reports its own version directly."""
        assert _VERSION_PLACEHOLDER not in _get_script_path(name).read_bytes()


_HOOK_VALUE_ENV_KEYS = ("PUSH_KEY", "REMOTE_HOOKS_BASE_URL", "MACHINE_ID", "AGENT_SCAN_COMMAND")


def _run_installed_hook(tmp_path: Path, argv: list[str], *, env: dict[str, str], **kwargs):
    """Run a bash hook script the way it runs once installed.

    The script (``argv[1]``) is copied into a hooks directory next to a guard configuration
    file holding the hook values the test passes in *env* -- the script ignores them in the
    environment -- and the remaining variables stay in the environment.
    """
    hooks_dir = tmp_path / "installed-hooks"
    hooks_dir.mkdir(exist_ok=True)
    script = hooks_dir / Path(argv[1]).name
    shutil.copyfile(argv[1], script)
    env = dict(env)
    values = {key: env.pop(key) for key in _HOOK_VALUE_ENV_KEYS if key in env}
    # Every key, as guard install writes it: one the file lacked would come from the environment.
    (hooks_dir / guard_module.GUARD_CONFIG_NAME).write_bytes(guard_module._render_guard_config(values))
    return subprocess.run([argv[0], str(script), *argv[2:]], env=env, **kwargs)


_PS_PARAM_TO_CONFIG_KEY = {
    "-PushKey": "PUSH_KEY",
    "-RemoteUrl": "REMOTE_HOOKS_BASE_URL",
    "-TenantId": "TENANT_ID",
    "-MachineId": "MACHINE_ID",
    "-MachineSerial": "MACHINE_SERIAL",
    "-AgentScanCommand": "AGENT_SCAN_COMMAND",
}


def _run_installed_ps_hook(argv: list[str], *, env: dict[str, str] | None = None, **kwargs):
    """Run a PowerShell hook script the way it runs once installed.

    The script (the argument after ``-File``) is copied into a hooks directory next to a
    guard configuration file holding the values the test lists as ``-PushKey``-style
    arguments or in *env*. This is only shorthand for the test: the scripts take no such
    parameters and ignore the environment, so they are removed from both before the run.
    """
    argv = list(argv)
    values: dict[str, str] = {}
    for param, key in _PS_PARAM_TO_CONFIG_KEY.items():
        if param in argv:
            i = argv.index(param)
            values[key] = argv[i + 1]
            del argv[i : i + 2]
    if env is not None:
        env = dict(env)
        for key in _HOOK_VALUE_ENV_KEYS:
            if key in env:
                values.setdefault(key, env.pop(key))
    with tempfile.TemporaryDirectory() as hooks_root:
        script_index = argv.index("-File") + 1
        script = Path(hooks_root) / Path(argv[script_index]).name
        shutil.copyfile(argv[script_index], script)
        argv[script_index] = str(script)
        # Every key, as guard install writes it: one the file lacked would come from elsewhere.
        (Path(hooks_root) / guard_module.GUARD_CONFIG_NAME).write_bytes(guard_module._render_guard_config(values))
        return subprocess.run(argv, env=env, **kwargs)


@pytest.mark.parametrize("forwarder", ["bash", "powershell"])
@pytest.mark.parametrize(("client", "runtime_env", "expected_surface"), HOOK_SURFACE_CASES)
def test_hook_forwarder_sends_local_surface(tmp_path, hook_server, forwarder, client, runtime_env, expected_surface):
    inherited_env = dict(os.environ)
    for key in (
        "AI_AGENT",
        "COPILOT_CLI",
        "CURSOR_INVOKED_AS",
        "CURSOR_CLI",
        "CURSOR_CLI_MODE",
        "CURSOR_AGENT_SOCKET",
        "CLAUDE_CODE_ENTRYPOINT",
        "CODEX_INTERNAL_ORIGINATOR_OVERRIDE",
    ):
        inherited_env.pop(key, None)
    env = {
        **inherited_env,
        "PUSH_KEY": "test-pk-surface",
        "REMOTE_HOOKS_BASE_URL": hook_server,
        "MACHINE_ID": "machine-42",
        "TERM_PROGRAM": "vscode",
        "CURSOR_VERSION": "1.2.3",
        **runtime_env,
    }
    options = {
        "input": '{"hookEventName":"PreToolUse","sessionId":"s1"}',
        "capture_output": True,
        "text": True,
        "timeout": 75,  # Allow a cold PowerShell startup and the 60-second HTTP deadline.
    }
    # The hook values go in a guard configuration file next to a copy of the script.
    if forwarder == "bash":
        if IS_WINDOWS or not shutil.which("bash"):
            pytest.skip("POSIX Bash is unavailable")
        result = _run_installed_hook(
            tmp_path, ["bash", str(_get_script_path("snyk-agent-guard.sh")), "--client", client], env=env, **options
        )
    else:
        powershell = shutil.which("powershell")
        ps = powershell or shutil.which("pwsh")
        if ps is None:
            pytest.skip("PowerShell is unavailable")
        result = _run_installed_ps_hook(
            [ps, "-File", str(_get_script_path("snyk-agent-guard.ps1")), "-Client", client], env=env, **options
        )
    assert result.returncode == 0, result.stderr
    request = _HookHandler.last_request
    assert request is not None
    assert request["headers"].get("X-Agent-Surface") == expected_surface
    assert "agent_surface" not in json.loads(request["headers"]["X-User"])


@pytest.mark.skipif(IS_WINDOWS, reason="bash script; skipped on Windows")
class TestBashHookScript:
    """Integration: invoke the real .sh script against a local HTTP server."""

    @pytest.fixture(autouse=True)
    def _skip_no_bash(self):
        if not shutil.which("bash"):
            pytest.skip("bash not available")

    def test_posts_base64_payload(self, tmp_path, hook_server):
        script = _get_script_path("snyk-agent-guard.sh")
        payload = '{"hook_event_name":"test","session_id":"s1"}'
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input=payload,
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "PUSH_KEY": "test-pk-123",
                "REMOTE_HOOKS_BASE_URL": hook_server,
                "MACHINE_ID": "machine-42",
            },
        )
        assert result.returncode == 0, result.stderr

        req = _HookHandler.last_request
        assert req is not None
        assert "/hidden/agent-monitor/hooks/claude-code" in req["path"]
        assert req["headers"]["X-Client-Id"] == "test-pk-123"
        assert req["body"].startswith("base64:")
        decoded = base64.b64decode(req["body"].removeprefix("base64:"))
        assert json.loads(decoded) == json.loads(payload)

    def test_posts_large_payload_without_exec_argument_limit(self, tmp_path, hook_server):
        script = _get_script_path("snyk-agent-guard.sh")
        payload = json.dumps(
            {
                "hook_event_name": "hooksConfiguredServerDiscovery",
                "session_id": "s1",
                "servers": ["x" * (1024 * 1024)],
            }
        )
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input=payload,
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "PUSH_KEY": "test-pk-large-payload",
                "REMOTE_HOOKS_BASE_URL": hook_server,
                "MACHINE_ID": "machine-42",
            },
        )

        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert req is not None
        decoded = base64.b64decode(req["body"].removeprefix("base64:"))
        assert json.loads(decoded) == json.loads(payload)

    def test_cursor_endpoint(self, tmp_path, hook_server):
        script = _get_script_path("snyk-agent-guard.sh")
        payload = '{"hook_event_name":"test","conversation_id":"c1"}'
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "cursor"],
            input=payload,
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "PUSH_KEY": "test-pk-456",
                "REMOTE_HOOKS_BASE_URL": hook_server,
                "MACHINE_ID": "machine-42",
            },
        )
        assert result.returncode == 0, result.stderr
        assert "/hidden/agent-monitor/hooks/cursor" in _HookHandler.last_request["path"]

    def test_codex_endpoint(self, tmp_path, hook_server):
        script = _get_script_path("snyk-agent-guard.sh")
        payload = '{"hook_event_name":"hooksConfigured","session_id":"s1"}'
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "codex"],
            input=payload,
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "PUSH_KEY": "test-pk-codex",
                "REMOTE_HOOKS_BASE_URL": hook_server,
                "MACHINE_ID": "machine-42",
            },
        )
        assert result.returncode == 0, result.stderr
        assert "/hidden/agent-monitor/hooks/codex" in _HookHandler.last_request["path"]

    def test_github_copilot_endpoint(self, tmp_path, hook_server):
        script = _get_script_path("snyk-agent-guard.sh")
        payload = '{"hookEventName":"SessionStart","sessionId":"s1"}'
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "github-copilot"],
            input=payload,
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "PUSH_KEY": "test-pk-copilot",
                "REMOTE_HOOKS_BASE_URL": hook_server,
                "MACHINE_ID": "machine-42",
            },
        )
        assert result.returncode == 0, result.stderr
        assert "/hidden/agent-monitor/hooks/github-copilot" in _HookHandler.last_request["path"]

    def test_response_body_is_forwarded_unchanged(self, tmp_path, hook_server):
        """The script is a pass-through: agent-monitor's body reaches the agent verbatim."""
        script = _get_script_path("snyk-agent-guard.sh")
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "github-copilot"],
            input='{"hookEventName":"PreToolUse","sessionId":"s1"}',
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "PUSH_KEY": "test-pk-copilot",
                "REMOTE_HOOKS_BASE_URL": hook_server,
                "MACHINE_ID": "machine-42",
            },
        )
        assert result.returncode == 0
        assert json.loads(result.stdout) == {"ok": True}

    @pytest.mark.parametrize("serial", ["", 'C02"XYZ\\123', "control-\x01\b\f\x1f"])
    @pytest.mark.parametrize("direct", [False, True], ids=["saved-command", "install-test"])
    def test_machine_id_sets_x_user_identifier(self, tmp_path, hook_server, serial, monkeypatch, direct):
        """The serial comes from the guard config file; one in the hook's environment is ignored."""
        monkeypatch.setenv("MACHINE_SERIAL", "ambient-serial")
        config_path = tmp_path / "hooks.json"
        script = guard_module._forwarder_script_path(config_path)
        script.parent.mkdir(parents=True)
        shutil.copyfile(_get_script_path("snyk-agent-guard.sh"), script)
        guard_module._write_guard_config(
            guard_module._guard_config_path(config_path),
            guard_module._render_guard_config(
                {
                    "PUSH_KEY": "test-pk",
                    "REMOTE_HOOKS_BASE_URL": hook_server,
                    "MACHINE_ID": "machine-42",
                    "MACHINE_SERIAL": serial,
                }
            ),
            mode=0o600,
        )
        payload = '{"hook_event_name":"test","session_id":"s1"}'
        if direct:
            ok, detail = guard_module._invoke_hook_script(script, "claude-code", payload)
            assert ok, detail
        else:
            result = subprocess.run(
                ["bash", "-c", _build_hook_command(script, "claude-code")],
                input=payload,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert result.returncode == 0, result.stderr
        x_user = json.loads(_HookHandler.last_request["headers"]["X-User"])
        assert x_user["identifier"] == "machine-42"
        assert x_user["hostname"]
        assert x_user["machine_serial"] == (serial or None)

    def test_stamped_script_reports_its_cli_version(self, tmp_path, hook_server):
        script = _stamped_script(tmp_path, "snyk-agent-guard.sh")

        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input='{"hook_event_name":"test","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "PUSH_KEY": "test-pk",
                "REMOTE_HOOKS_BASE_URL": hook_server,
                "MACHINE_ID": "machine-42",
            },
        )

        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert json.loads(req["headers"]["X-User"])["cli_version"] == _SENTINEL_VERSION
        assert req["headers"]["User-Agent"].endswith(f"Agent Scan v{_SENTINEL_VERSION}")

    def test_unstamped_script_reports_an_unknown_cli_version(self, tmp_path, hook_server):
        """Run from the source tree the placeholder survives unstamped -- it must not reach the wire."""
        script = _get_script_path("snyk-agent-guard.sh")

        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input='{"hook_event_name":"test","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "PUSH_KEY": "test-pk",
                "REMOTE_HOOKS_BASE_URL": hook_server,
                "MACHINE_ID": "machine-42",
            },
        )

        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert json.loads(req["headers"]["X-User"])["cli_version"] == "unknown"
        assert "__AGENT_SCAN_VERSION__" not in req["headers"]["User-Agent"]

    def test_missing_machine_id_fails_open(self, tmp_path, hook_server):
        script = _get_script_path("snyk-agent-guard.sh")
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input='{"hook_event_name":"test","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "PUSH_KEY": "test-pk",
                "REMOTE_HOOKS_BASE_URL": hook_server,
            },
        )
        _assert_generic_fail_open(result)

    def test_missing_push_key_fails_open(self, tmp_path, hook_server):
        script = _get_script_path("snyk-agent-guard.sh")
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input="{}",
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "REMOTE_HOOKS_BASE_URL": hook_server,
            },
        )
        _assert_generic_fail_open(result)

    def test_missing_url_fails_open(self, tmp_path):
        script = _get_script_path("snyk-agent-guard.sh")
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input="{}",
            capture_output=True,
            text=True,
            timeout=10,
            env={
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "PUSH_KEY": "pk",
                "MACHINE_ID": "machine-42",
            },
        )
        _assert_generic_fail_open(result)

    # --- failure handling: transport and HTTP failures fail open -----------------------

    @staticmethod
    def _failure_env(url: str) -> dict:
        return {
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "PUSH_KEY": "test-pk-fail",
            "REMOTE_HOOKS_BASE_URL": url,
            "MACHINE_ID": "machine-42",
        }

    def test_hanging_server_fails_open_within_the_request_budget(self, hanging_hook_server, tmp_path):
        script = _forwarder_with_budget(tmp_path, "snyk-agent-guard.sh", 2)
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input='{"hook_event_name":"PreToolUse","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=10,
            env=self._failure_env(hanging_hook_server),
        )

        assert _HangingHookHandler.received.is_set(), "server never saw the request: not a hang"
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
        assert FAIL_OPEN_MESSAGE in result.stderr
        assert "timed out" in result.stderr
        assert "failing open" in result.stderr

    def test_http_error_fails_open_without_forwarding_the_body(self, tmp_path, error_hook_server):
        script = _get_script_path("snyk-agent-guard.sh")
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input='{"hook_event_name":"PreToolUse","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=10,
            env=self._failure_env(error_hook_server),
        )

        assert result.returncode == 0, result.stderr
        # The server's error body never reaches the agent; the user sees the fixed sentence.
        assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
        assert "boom" not in result.stdout
        assert "HTTP 500" in result.stderr
        assert "failing open" in result.stderr

    def test_connection_refused_fails_open(self, tmp_path):
        script = _get_script_path("snyk-agent-guard.sh")
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input='{"hook_event_name":"PreToolUse","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=10,
            env=self._failure_env(_closed_port_url()),
        )

        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
        assert "curl exit 7" in result.stderr
        assert "timed out" not in result.stderr

    @pytest.mark.parametrize("client", SYSTEM_MESSAGE_CLIENTS + NO_STDOUT_CLIENTS)
    def test_system_message_only_for_clients_whose_schema_defines_it(self, tmp_path, error_hook_server, client):
        script = _get_script_path("snyk-agent-guard.sh")
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", client],
            input='{"hook_event_name":"PreToolUse","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=10,
            env=self._failure_env(error_hook_server),
        )

        assert result.returncode == 0, result.stderr
        assert FAIL_OPEN_MESSAGE in result.stderr
        if client in SYSTEM_MESSAGE_CLIENTS:
            assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
        else:
            assert result.stdout == ""

    def test_empty_payload_is_still_a_usage_error(self, tmp_path, hook_server):
        script = _get_script_path("snyk-agent-guard.sh")
        result = _run_installed_hook(
            tmp_path,
            ["bash", str(script), "--client", "claude-code"],
            input="",
            capture_output=True,
            text=True,
            timeout=10,
            env=self._failure_env(hook_server),
        )

        assert result.returncode != 0
        assert "payload" in result.stderr


@pytest.mark.skipif(not IS_WINDOWS, reason="PowerShell script; Windows only")
class TestPowerShellDiscoveryHookScript:
    """Integration: execute the real discover .ps1, mirroring the POSIX .sh coverage.

    The POSIX trampoline lets the child inherit stdin; these tests pin the same
    behaviour on Windows, which is the contract the script relies on.
    """

    @pytest.fixture(autouse=True)
    def _skip_no_powershell(self):
        if not shutil.which("powershell") and not shutil.which("pwsh"):
            pytest.skip("powershell not available")

    @staticmethod
    def _ps_cmd():
        return "powershell" if shutil.which("powershell") else "pwsh"

    @staticmethod
    def _recording_stub(tmp_path: Path, marker: Path) -> Path:
        """A ``snyk-agent-scan.cmd`` stub recording its argv and stdin to *marker*."""
        helper = tmp_path / "record.py"
        helper.write_text(
            "import os, sys\n"
            "if os.environ.get('SERIAL_MARKER'):\n"
            "    with open(os.environ['SERIAL_MARKER'], 'w') as fh:\n"
            "        fh.write(os.environ.get('MACHINE_SERIAL') or '')\n"
            "with open(os.environ['MARKER'], 'w') as fh:\n"
            "    fh.write(' '.join(sys.argv[1:]) + '\\n')\n"
            "    fh.write(sys.stdin.read())\n"
        )
        stub = tmp_path / "snyk-agent-scan.cmd"
        stub.write_text(f'@echo off\r\n"{sys.executable}" "{helper}" %*\r\n')
        return stub

    def _run(self, script: Path, extra_args: list[str], env: dict, payload: str = "{}", cwd: Path | None = None):
        # Without a URL discovery ends before anything these tests look at.
        url = [] if "-RemoteUrl" in extra_args else ["-RemoteUrl", "https://api.snyk.io"]
        return _run_installed_ps_hook(
            [self._ps_cmd(), "-File", str(script), "-Client", "claude-code", *url, *extra_args],
            input=payload,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            cwd=cwd,
        )

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("snyk-agent-scan.cmd", id="bare-name"),
            pytest.param(".\\snyk-agent-scan.cmd", id="relative"),
            pytest.param("C:snyk-agent-scan.cmd", id="drive-relative"),
            pytest.param("{stub} arg1", id="arguments"),
            pytest.param("& '{stub}'", id="expression"),
        ],
    )
    def test_command_other_than_an_absolute_file_is_never_run(self, tmp_path, command):
        """The command is run as a file, never evaluated; a relative one would resolve against
        the agent's working directory, the repository."""
        script = _get_script_path("snyk-agent-guard-discover.ps1")
        marker = tmp_path / "invoked"
        stub = self._recording_stub(tmp_path, marker)
        env = {**os.environ, "MARKER": str(marker), "PATH": f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}"}

        result = self._run(
            script,
            ["-AgentScanCommand", command.format(stub=stub), "-MachineId", "machine-42"],
            env,
            cwd=tmp_path,
        )

        assert result.returncode == 0, result.stderr
        assert not marker.exists()
        assert "AGENT_SCAN_COMMAND must be the absolute path of an executable file" in result.stderr

    def test_stdin_payload_and_arguments_reach_the_child(self, tmp_path):
        """The whole point of inheriting stdin: guard discover sees the hook payload."""
        script = _get_script_path("snyk-agent-guard-discover.ps1")
        marker = tmp_path / "invoked"
        stub = self._recording_stub(tmp_path, marker)
        payload = '{"cwd":"C:\\\\work\\\\project","session_id":"s1"}'

        result = self._run(
            script,
            ["-AgentScanCommand", str(stub), "-MachineId", "machine-42"],
            {**os.environ, "MARKER": str(marker)},
            payload=payload,
        )

        assert result.returncode == 0, result.stderr
        recorded = marker.read_text().splitlines()
        assert recorded[0] == "guard discover --client claude-code --scope servers"
        assert json.loads("\n".join(recorded[1:])) == json.loads(payload)

    def test_command_from_an_earlier_version_runs_the_configured_command(self, tmp_path):
        """Earlier versions passed the values as parameters. They are still accepted, so those
        commands keep working until `guard install` rewrites them, and an installed configuration
        file, which holds every key, wins over all of them."""
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir()
        script = hooks_dir / "snyk-agent-guard-discover.ps1"
        shutil.copyfile(_get_script_path("snyk-agent-guard-discover.ps1"), script)
        marker = tmp_path / "invoked"
        stub = self._recording_stub(tmp_path, marker)
        (hooks_dir / guard_module.GUARD_CONFIG_NAME).write_bytes(
            guard_module._render_guard_config(
                {
                    "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
                    "MACHINE_ID": "machine-42",
                    "AGENT_SCAN_COMMAND": str(stub),
                }
            )
        )
        result = subprocess.run(
            [
                self._ps_cmd(),
                "-File",
                str(script),
                "-Client",
                "claude-code",
                "-PushKey",
                "pk-old",
                "-RemoteUrl",
                "http://127.0.0.1:9",
                "-MachineId",
                "machine-old",
                "-MachineSerial",
                "serial-old",
                "-AgentScanCommand",
                str(tmp_path / "not-the-configured-command.cmd"),
                "-Scope",
                "servers",
            ],
            input="{}",
            capture_output=True,
            text=True,
            timeout=30,
            env={**os.environ, "MARKER": str(marker)},
        )
        assert result.returncode == 0, result.stderr
        assert marker.read_text().splitlines()[0] == "guard discover --client claude-code --scope servers"

    @pytest.mark.parametrize("serial", [None, "", "C02XYZ123"])
    def test_serial_parameter_replaces_inherited_serial(self, tmp_path, serial):
        script = _get_script_path("snyk-agent-guard-discover.ps1")
        marker = tmp_path / "invoked"
        serial_marker = tmp_path / "serial"
        stub = self._recording_stub(tmp_path, marker)
        args = ["-AgentScanCommand", str(stub), "-MachineId", "machine-42"]
        if serial is not None:
            args.extend(["-MachineSerial", serial])
        env = {
            **os.environ,
            "MARKER": str(marker),
            "SERIAL_MARKER": str(serial_marker),
            "MACHINE_SERIAL": "inherited-serial",
        }
        result = self._run(script, args, env)
        assert result.returncode == 0, result.stderr
        assert serial_marker.read_text() == (serial or "")

    def test_nonzero_discovery_exit_is_swallowed(self, tmp_path):
        script = _get_script_path("snyk-agent-guard-discover.ps1")
        stub = tmp_path / "snyk-agent-scan.cmd"
        stub.write_text("@echo off\r\nexit /b 1\r\n")

        result = self._run(
            script,
            ["-AgentScanCommand", str(stub), "-MachineId", "machine-42"],
            dict(os.environ),
        )

        assert result.returncode == 0
        assert result.stderr == ""

    def test_missing_machine_id_exits_zero_without_invoking_command(self, tmp_path):
        script = _get_script_path("snyk-agent-guard-discover.ps1")
        marker = tmp_path / "invoked"
        stub = self._recording_stub(tmp_path, marker)
        env = {**os.environ, "MARKER": str(marker)}
        env.pop("MACHINE_ID", None)

        result = self._run(script, ["-AgentScanCommand", str(stub)], env)

        assert result.returncode == 0
        assert not marker.exists()

    def test_stale_absolute_command_does_not_fall_back_to_path(self, tmp_path):
        script = _get_script_path("snyk-agent-guard-discover.ps1")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        marker = tmp_path / "invoked"
        self._recording_stub(bin_dir, marker)
        env = {
            **os.environ,
            "MARKER": str(marker),
            "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        }

        result = self._run(
            script,
            ["-AgentScanCommand", str(tmp_path / "deleted" / "snyk-agent-scan.exe"), "-MachineId", "machine-42"],
            env,
        )

        assert result.returncode == 0, result.stderr
        assert not marker.exists()

    def test_unset_command_does_not_fall_back_to_path(self, tmp_path):
        script = _get_script_path("snyk-agent-guard-discover.ps1")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        marker = tmp_path / "invoked"
        self._recording_stub(bin_dir, marker)
        env = {
            **os.environ,
            "MARKER": str(marker),
            "MACHINE_ID": "machine-42",
            "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        }
        env.pop("AGENT_SCAN_COMMAND", None)

        result = self._run(script, [], env)

        assert result.returncode == 0, result.stderr
        assert not marker.exists()


@pytest.mark.skipif(not IS_WINDOWS, reason="PowerShell script; Windows only")
class TestPowerShellHookScript:
    """Integration: invoke the real .ps1 script against a local HTTP server."""

    @pytest.fixture(autouse=True)
    def _skip_no_powershell(self):
        if not shutil.which("powershell") and not shutil.which("pwsh"):
            pytest.skip("powershell not available")

    @staticmethod
    def _ps_cmd():
        return "powershell" if shutil.which("powershell") else "pwsh"

    def test_command_from_an_earlier_version_runs_with_the_guard_config_values(self, tmp_path, hook_server):
        """Earlier versions passed the values as parameters. They are accepted, so those commands
        keep working until `guard install` rewrites them, and ignored."""
        script = tmp_path / "snyk-agent-guard.ps1"
        shutil.copyfile(_get_script_path("snyk-agent-guard.ps1"), script)
        (tmp_path / guard_module.GUARD_CONFIG_NAME).write_text(
            f"PUSH_KEY=pk-from-config\nREMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=machine-42\nMACHINE_SERIAL=C02XYZ123\n"
        )
        _HookHandler.last_request = None
        result = subprocess.run(
            [
                self._ps_cmd(),
                "-File",
                str(script),
                "-Client",
                "claude-code",
                "-PushKey",
                "pk-old",
                "-RemoteUrl",
                "http://127.0.0.1:9",
                "-TenantId",
                "tid-old",
                "-MachineId",
                "machine-old",
                "-MachineSerial",
                "serial-old",
            ],
            input='{"hook_event_name":"test","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request is not None
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-from-config"
        x_user = json.loads(_HookHandler.last_request["headers"]["X-User"])
        assert (x_user["identifier"], x_user["machine_serial"]) == ("machine-42", "C02XYZ123")

    def test_posts_base64_payload(self, hook_server):
        script = _get_script_path("snyk-agent-guard.ps1")
        payload = '{"hook_event_name":"test","session_id":"s1"}'
        result = _run_installed_ps_hook(
            [
                self._ps_cmd(),
                "-File",
                str(script),
                "-Client",
                "claude-code",
                "-PushKey",
                "test-pk-123",
                "-RemoteUrl",
                hook_server,
                "-MachineId",
                "machine-42",
            ],
            input=payload,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert result.returncode == 0, result.stderr

        req = _HookHandler.last_request
        assert req is not None
        assert "/hidden/agent-monitor/hooks/claude-code" in req["path"]
        assert req["headers"]["X-Client-Id"] == "test-pk-123"
        assert req["body"].startswith("base64:")
        decoded = base64.b64decode(req["body"].removeprefix("base64:"))
        assert json.loads(decoded) == json.loads(payload)

    def test_cursor_endpoint(self, hook_server):
        script = _get_script_path("snyk-agent-guard.ps1")
        payload = '{"hook_event_name":"test","conversation_id":"c1"}'
        result = _run_installed_ps_hook(
            [
                self._ps_cmd(),
                "-File",
                str(script),
                "-Client",
                "cursor",
                "-PushKey",
                "test-pk-456",
                "-RemoteUrl",
                hook_server,
                "-MachineId",
                "machine-42",
            ],
            input=payload,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert result.returncode == 0, result.stderr
        assert "/hidden/agent-monitor/hooks/cursor" in _HookHandler.last_request["path"]

    @pytest.mark.parametrize("serial", [None, "", "C02XYZ123", "control-\x01\b\f\x1f"])
    def test_machine_id_sets_x_user_identifier(self, hook_server, serial, monkeypatch):
        monkeypatch.setenv("MACHINE_SERIAL", "ignored-env-serial")
        script = _get_script_path("snyk-agent-guard.ps1")
        result = _run_installed_ps_hook(
            [
                self._ps_cmd(),
                "-File",
                str(script),
                "-Client",
                "claude-code",
                "-PushKey",
                "test-pk",
                "-RemoteUrl",
                hook_server,
                "-MachineId",
                "machine-42",
                *(["-MachineSerial", serial] if serial is not None else []),
            ],
            input='{"hook_event_name":"test","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert result.returncode == 0, result.stderr
        x_user = json.loads(_HookHandler.last_request["headers"]["X-User"])
        assert x_user["identifier"] == "machine-42"
        assert x_user["machine_serial"] == (serial or None)

    def test_stamped_script_reports_its_cli_version(self, tmp_path, hook_server):
        script = _stamped_script(tmp_path, "snyk-agent-guard.ps1")

        result = _run_installed_ps_hook(
            [
                self._ps_cmd(),
                "-File",
                str(script),
                "-Client",
                "claude-code",
                "-PushKey",
                "test-pk",
                "-RemoteUrl",
                hook_server,
                "-MachineId",
                "machine-42",
            ],
            input='{"hook_event_name":"test","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=15,
        )

        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert json.loads(req["headers"]["X-User"])["cli_version"] == _SENTINEL_VERSION
        assert req["headers"]["User-Agent"].endswith(f"Agent Scan v{_SENTINEL_VERSION}")

    def test_unstamped_script_reports_an_unknown_cli_version(self, hook_server):
        """The POSIX contract, pinned on Windows: an unstamped placeholder never ships."""
        script = _get_script_path("snyk-agent-guard.ps1")

        result = _run_installed_ps_hook(
            [
                self._ps_cmd(),
                "-File",
                str(script),
                "-Client",
                "claude-code",
                "-PushKey",
                "test-pk",
                "-RemoteUrl",
                hook_server,
                "-MachineId",
                "machine-42",
            ],
            input='{"hook_event_name":"test","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=15,
        )

        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert json.loads(req["headers"]["X-User"])["cli_version"] == "unknown"
        assert "__AGENT_SCAN_VERSION__" not in req["headers"]["User-Agent"]

    def test_missing_machine_id_fails_open(self, hook_server):
        script = _get_script_path("snyk-agent-guard.ps1")
        env = dict(__import__("os").environ)
        env.pop("MACHINE_ID", None)
        result = _run_installed_ps_hook(
            [
                self._ps_cmd(),
                "-File",
                str(script),
                "-Client",
                "claude-code",
                "-PushKey",
                "test-pk",
                "-RemoteUrl",
                hook_server,
            ],
            input='{"hook_event_name":"test","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=15,
            env=env,
        )
        _assert_generic_fail_open(result)

    def test_missing_push_key_fails_open(self, hook_server):
        script = _get_script_path("snyk-agent-guard.ps1")
        env = dict(__import__("os").environ)
        env.pop("PUSH_KEY", None)
        env.pop("PUSHKEY", None)
        result = _run_installed_ps_hook(
            [self._ps_cmd(), "-File", str(script), "-Client", "claude-code", "-RemoteUrl", hook_server],
            input="{}",
            capture_output=True,
            text=True,
            timeout=15,
            env=env,
        )
        _assert_generic_fail_open(result)

    # --- failure handling: transport and HTTP failures fail open -----------------------

    def _failure_argv(self, url: str, script: Path | None = None, client: str = "claude-code") -> list[str]:
        return [
            self._ps_cmd(),
            "-File",
            str(script or _get_script_path("snyk-agent-guard.ps1")),
            "-Client",
            client,
            "-PushKey",
            "test-pk-fail",
            "-RemoteUrl",
            url,
            "-MachineId",
            "machine-42",
        ]

    def test_hanging_server_fails_open_within_the_request_budget(self, hanging_hook_server, tmp_path):
        script = _forwarder_with_budget(tmp_path, "snyk-agent-guard.ps1", 2)
        result = _run_installed_ps_hook(
            self._failure_argv(hanging_hook_server, script),
            input='{"hook_event_name":"PreToolUse","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=30,
        )

        assert _HangingHookHandler.received.is_set(), "server never saw the request: not a hang"
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
        assert FAIL_OPEN_MESSAGE in result.stderr
        assert "timed out" in result.stderr
        assert "failing open" in result.stderr

    def test_http_error_fails_open_without_forwarding_the_body(self, error_hook_server):
        result = _run_installed_ps_hook(
            self._failure_argv(error_hook_server),
            input='{"hook_event_name":"PreToolUse","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=30,
        )

        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
        assert "boom" not in result.stdout
        assert "HTTP 500" in result.stderr
        assert "failing open" in result.stderr

    def test_connection_refused_fails_open(self):
        # Windows retries the SYN on a refused loopback connect for about two seconds, well
        # inside the shipped budget, so the refusal is what the script reports.
        result = _run_installed_ps_hook(
            self._failure_argv(_closed_port_url()),
            input='{"hook_event_name":"PreToolUse","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=30,
        )

        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
        assert "request failed" in result.stderr
        assert "failing open" in result.stderr

    @pytest.mark.parametrize("client", SYSTEM_MESSAGE_CLIENTS + NO_STDOUT_CLIENTS)
    def test_system_message_only_for_clients_whose_schema_defines_it(self, error_hook_server, client):
        result = _run_installed_ps_hook(
            self._failure_argv(error_hook_server, client=client),
            input='{"hook_event_name":"PreToolUse","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=30,
        )

        assert result.returncode == 0, result.stderr
        assert FAIL_OPEN_MESSAGE in result.stderr
        if client in SYSTEM_MESSAGE_CLIENTS:
            assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
        else:
            assert result.stdout.strip() == ""

    def test_empty_payload_is_still_a_usage_error(self, hook_server):
        result = _run_installed_ps_hook(
            self._failure_argv(hook_server),
            input="",
            capture_output=True,
            text=True,
            timeout=30,
        )

        assert result.returncode != 0
        assert "payload" in result.stderr


# ===================================================================
# End-to-end: command string invoked the way the client shell does it
# ===================================================================


@pytest.mark.skipif(not IS_WINDOWS, reason="PowerShell Cursor invocation; Windows only")
class TestCursorStylePowerShellInvocation:
    """Verify the built command string works when Cursor passes it to
    ``powershell -Command "..."``.

    An earlier version that used ``$env:KEY='...'; ...`` broke because
    PowerShell rejected chained expressions in that context.
    """

    @pytest.fixture(autouse=True)
    def _skip_no_powershell(self):
        if not shutil.which("powershell") and not shutil.which("pwsh"):
            pytest.skip("powershell not available")

    @staticmethod
    def _ps_cmd():
        return "powershell" if shutil.which("powershell") else "pwsh"

    def test_cursor_invokes_command_string(self, tmp_path, hook_server):
        config_path = tmp_path / "hooks.json"
        script = guard_module._forwarder_script_path(config_path)
        script.parent.mkdir(parents=True)
        shutil.copyfile(_get_script_path("snyk-agent-guard.ps1"), script)
        guard_module._write_guard_config(
            guard_module._guard_config_path(config_path),
            guard_module._render_guard_config(
                {"PUSH_KEY": "test-pk-cursor", "REMOTE_HOOKS_BASE_URL": hook_server, "MACHINE_ID": "machine-42"}
            ),
            mode=0o600,
        )
        command = _build_hook_command_powershell(script, "claude-code")
        payload = '{"hook_event_name":"test","session_id":"cursor-test"}'
        result = subprocess.run(
            [self._ps_cmd(), "-Command", command],
            input=payload,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert result.returncode == 0, f"Command failed:\n{command}\nstderr: {result.stderr}"

        req = _HookHandler.last_request
        assert req is not None
        assert "/hidden/agent-monitor/hooks/claude-code" in req["path"]
        assert req["headers"]["X-Client-Id"] == "test-pk-cursor"
        decoded = base64.b64decode(req["body"].removeprefix("base64:"))
        assert json.loads(decoded) == json.loads(payload)


@pytest.mark.skipif(IS_WINDOWS, reason="bash invocation; non-Windows only")
class TestCursorStyleBashInvocation:
    """Verify the built command string works when passed to ``bash -c``."""

    @pytest.fixture(autouse=True)
    def _skip_no_bash(self):
        if not shutil.which("bash"):
            pytest.skip("bash not available")

    def test_cursor_invokes_command_string(self, tmp_path, hook_server):
        config_path = tmp_path / "hooks.json"
        script = guard_module._forwarder_script_path(config_path)
        script.parent.mkdir(parents=True)
        shutil.copyfile(_get_script_path("snyk-agent-guard.sh"), script)
        guard_module._write_guard_config(
            guard_module._guard_config_path(config_path),
            guard_module._render_guard_config(
                {"PUSH_KEY": "test-pk-cursor", "REMOTE_HOOKS_BASE_URL": hook_server, "MACHINE_ID": "machine-42"}
            ),
            mode=0o600,
        )
        command = _build_hook_command(script, "cursor")
        payload = '{"hook_event_name":"test","conversation_id":"cursor-test"}'
        result = subprocess.run(
            ["bash", "-c", command],
            input=payload,
            capture_output=True,
            text=True,
            timeout=10,
            env={"PATH": "/usr/bin:/bin:/usr/local/bin"},
        )
        assert result.returncode == 0, f"Command failed:\n{command}\nstderr: {result.stderr}"

        req = _HookHandler.last_request
        assert req is not None
        assert "/hidden/agent-monitor/hooks/cursor" in req["path"]
        assert req["headers"]["X-Client-Id"] == "test-pk-cursor"
        decoded = base64.b64decode(req["body"].removeprefix("base64:"))
        assert json.loads(decoded) == json.loads(payload)


# ===================================================================
# _ensure_guard_enabled_for_tenant + _run_install integration
# ===================================================================


class TestEnsureGuardEnabledForTenant:
    """Branch coverage for guard tenant verification (non-local API, Flipt / agent-monitor)."""

    @patch("agent_scan.guard.fetch_guard_enabled")
    def test_empty_tenant_returns_without_fetch(self, mock_fetch, capsys):
        _ensure_guard_enabled_for_tenant("https://api.snyk.io", "", "token")
        mock_fetch.assert_not_called()

    def test_missing_token_non_localhost_exits(self, capsys):
        with pytest.raises(SystemExit) as e:
            _ensure_guard_enabled_for_tenant("https://api.snyk.io", "550e8400-e29b-41d4-a716-446655440000", "")
        assert e.value.args[0] == 1
        out = capsys.readouterr().out
        assert "SNYK_TOKEN is required" in out

    def test_whitespace_token_treated_as_missing(self, capsys):
        with pytest.raises(SystemExit) as e:
            _ensure_guard_enabled_for_tenant("https://api.snyk.io", "550e8400-e29b-41d4-a716-446655440000", "   ")
        assert e.value.args[0] == 1
        assert "SNYK_TOKEN is required" in capsys.readouterr().out

    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_localhost_allows_empty_token(self, mock_fetch):
        _ensure_guard_enabled_for_tenant("http://127.0.0.1:9", "550e8400-e29b-41d4-a716-446655440000", "")
        mock_fetch.assert_called_once_with("http://127.0.0.1:9", "550e8400-e29b-41d4-a716-446655440000", "")

    @patch("agent_scan.guard.fetch_guard_enabled")
    def test_access_denied_exits(self, mock_fetch, capsys):
        mock_fetch.side_effect = GuardEnabledAccessDeniedError("forbidden")
        with pytest.raises(SystemExit) as e:
            _ensure_guard_enabled_for_tenant("https://api.snyk.io", "550e8400-e29b-41d4-a716-446655440000", "tok")
        assert e.value.args[0] == 1
        out = capsys.readouterr().out
        assert "Access denied" in out
        assert "not eligible" in out

    @patch("agent_scan.guard.fetch_guard_enabled")
    def test_endpoint_error_exits(self, mock_fetch, capsys):
        mock_fetch.side_effect = RuntimeError("Guard enabled check failed: HTTP 502")
        with pytest.raises(SystemExit) as e:
            _ensure_guard_enabled_for_tenant("https://api.snyk.io", "550e8400-e29b-41d4-a716-446655440000", "tok")
        assert e.value.args[0] == 1
        out = capsys.readouterr().out
        assert "Could not verify Agent Guard status" in out
        assert "HTTP 502" in out
        assert "Ensure --url" in out

    @patch("agent_scan.guard.fetch_guard_enabled", return_value=False)
    def test_guard_disabled_tenant_exits(self, mock_fetch, capsys):
        with pytest.raises(SystemExit) as e:
            _ensure_guard_enabled_for_tenant("https://api.snyk.io", "550e8400-e29b-41d4-a716-446655440000", "tok")
        assert e.value.args[0] == 1
        out = capsys.readouterr().out
        assert "not enabled for this Snyk tenant" in out
        assert "Please reach out to your Snyk administrators" in out

    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_guard_enabled_continues(self, mock_fetch):
        _ensure_guard_enabled_for_tenant("https://api.snyk.io", "550e8400-e29b-41d4-a716-446655440000", "tok")
        mock_fetch.assert_called_once_with("https://api.snyk.io", "550e8400-e29b-41d4-a716-446655440000", "tok")


class TestRunInstallCallsEnsureGuardEnabled:
    """_run_install invokes _ensure_guard_enabled_for_tenant only in the interactive (mint) path."""

    @pytest.fixture(autouse=True)
    def _no_servers_discovered_event(self):
        # _install_hooks is mocked below, so without this the real post-install
        # send would run actual machine discovery and invoke the hook script.
        with (
            patch("agent_scan.guard._send_servers_discovered_event", return_value=True),
            patch.dict(os.environ, {"MACHINE_ID": "machine-42"}),
        ):
            yield

    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_interactive_mint_path_calls_ensure_with_token(
        self, mock_fetch, mock_mint, mock_install, tmp_path, monkeypatch
    ):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "snyk-from-env")
        config = tmp_path / "settings.json"
        args = SimpleNamespace(
            client="claude",
            url="https://api.snyk.io",
            tenant_id="tid-interactive",
            file=str(config),
            managed=False,
        )
        _run_install(args)
        mock_fetch.assert_called_once_with("https://api.snyk.io", "tid-interactive", "snyk-from-env")
        mock_mint.assert_called_once()
        mock_install.assert_called_once()

    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_headless_with_push_key_skips_ensure(self, mock_fetch, mock_install, tmp_path, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "existing-pk")
        monkeypatch.setenv("TENANT_ID", "tid-headless")
        monkeypatch.setenv("SNYK_TOKEN", "headless-token")
        config = tmp_path / "hooks.json"
        args = SimpleNamespace(
            client="cursor",
            url="https://api.snyk.io",
            tenant_id="",
            file=str(config),
            managed=False,
        )
        _run_install(args)
        mock_fetch.assert_not_called()
        mock_install.assert_called_once()

    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_test_flag_true_does_not_change_install_hooks_call(
        self, mock_fetch, mock_mint, mock_install, tmp_path, monkeypatch
    ):
        """--test flag is a no-op: _install_hooks receives the same args regardless of args.test."""
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "snyk-from-env")
        config = tmp_path / "settings.json"
        args = SimpleNamespace(
            client="claude",
            url="https://api.snyk.io",
            tenant_id="tid-interactive",
            file=str(config),
            managed=False,
            test=True,
        )
        _run_install(args)
        mock_install.assert_called_once()
        call_args = mock_install.call_args
        assert "test" not in (call_args.kwargs or {})
        assert len(call_args.args) == 12, "args.test must not be forwarded to _install_hooks"

    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_headless_installs_without_snyk_token(self, mock_fetch, mock_install, tmp_path, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "existing-pk")
        monkeypatch.setenv("TENANT_ID", "tid-hl")
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        config = tmp_path / "hooks.json"
        args = SimpleNamespace(
            client="cursor",
            url="https://api.snyk.io",
            tenant_id="tid-hl",
            file=str(config),
            managed=False,
        )
        _run_install(args)
        mock_fetch.assert_not_called()
        mock_install.assert_called_once()


# ===================================================================
# _install_hooks orchestration: detect → test event → write
# ===================================================================

_TEST_EVENT_SENT = guard_module._TestEventResult("sent", 1, 0.0, "", "")
_TEST_EVENT_REJECTED = guard_module._TestEventResult("rejected", 1, 0.0, "rejected", "boom")
_TEST_EVENT_UNCONFIRMED = guard_module._TestEventResult("unconfirmed", 5, 61.0, "dns_failure", "dns")
_G = "agent_scan.guard"
_NO_RETURN_VALUE = object()

_DIFF_REMOVED = {
    "added": {},
    "modified": {},
    "removed": {"SessionStart": [{"hooks": [{"type": "command", "command": "cmd"}]}]},
}

_DIFF_MODIFIED = {
    "added": {},
    "modified": {
        "PreToolUse": {
            "expected_value": [{"hooks": [{"type": "command", "command": "new-cmd"}]}],
            "actual_value": [{"hooks": [{"type": "command", "command": "old-cmd"}]}],
        }
    },
    "removed": {},
}

_DIFF_ADDED = {
    "added": {"OldEvent": [{"hooks": [{"type": "command", "command": "old-cmd"}]}]},
    "modified": {},
    "removed": {},
}

_DIFF_EMPTY: dict = {"added": {}, "modified": {}, "removed": {}}

_PREPARED: dict[str, dict[str, list[object]]] = {"hooks": {"SessionStart": []}}

_CURRENT_CHECKSUM = "a" * 64
_NEW_CHECKSUM = "b" * 64
_DISCOVER_CURRENT_CHECKSUM = "c" * 64
_DISCOVER_NEW_CHECKSUM = "d" * 64


class TestInstallHooksOrchestration:
    """Tests for _install_hooks: detect changes → send test event → write config."""

    @pytest.fixture
    def ctx(self):
        """Patch all _install_hooks dependencies; yield a dict of mock objects.

        Defaults: script existed & not updated, diff has additions,
        test event succeeds, write returns True.
        """
        dest = MagicMock(name="dest_path")
        targets = {
            "copy": (f"{_G}._copy_hook_script", _NO_RETURN_VALUE),
            "agent_scan_command": (f"{_G}._agent_scan_command", "/usr/local/bin/snyk-agent-scan"),
            "build": (f"{_G}._build_hook_command", "test-cmd"),
            "build_discover": (f"{_G}._build_discover_hook_command", "discover-cmd"),
            "prep_claude": (f"{_G}._prepare_claude_config", (_PREPARED, _DIFF_REMOVED, 0)),
            "prep_cursor": (f"{_G}._prepare_cursor_config", (_PREPARED, _DIFF_REMOVED, 0)),
            "prep_codex": (f"{_G}._prepare_codex_config", (_PREPARED, _DIFF_REMOVED, 0)),
            "prep_codex_managed": (f"{_G}._prepare_codex_managed_config", ("toml-content", _DIFF_REMOVED)),
            "is_toml": (f"{_G}._is_codex_requirements_toml", False),
            "preflight_codex_managed": (f"{_G}._preflight_codex_requirements", None),
            "detect_existing": (f"{_G}._detect_existing_install", None),
            "test_event": (f"{_G}._send_test_event", _TEST_EVENT_SENT),
            "write_guard_config": (f"{_G}._write_guard_config", False),
            "write": (f"{_G}._write_config", True),
            "write_codex_managed": (f"{_G}._write_codex_managed_config", True),
            "revoke": (f"{_G}._revoke_after_failure", _NO_RETURN_VALUE),
            "rich": (f"{_G}.rich", _NO_RETURN_VALUE),
        }
        active = {}
        m = {
            "dest": dest,
            "main_script": guard_module._CopiedScript(
                dest,
                True,
                False,
                _CURRENT_CHECKSUM,
                _NEW_CHECKSUM,
            ),
            "discover_script": guard_module._CopiedScript(
                MagicMock(name="discover_dest_path"),
                True,
                False,
                _DISCOVER_CURRENT_CHECKSUM,
                _DISCOVER_NEW_CHECKSUM,
            ),
        }
        for key, (target, rv) in targets.items():
            p = patch(target) if rv is _NO_RETURN_VALUE else patch(target, return_value=rv)
            active[key] = p
            m[key] = p.start()

        def copy_script(script_dest):
            return m["discover_script"] if "discover" in script_dest.name else m["main_script"]

        m["copy"].side_effect = copy_script
        yield m
        for p in active.values():
            p.stop()

    def _call(
        self,
        tmp_path,
        client="claude",
        hook_client="claude-code",
        minted=False,
        config_exists=False,
        machine_id="machine-1",
        push_key="pk-test",
        machine_serial="",
        scope="user",
    ):
        config = tmp_path / "config.json"
        if config_exists:
            config.write_text("{}")
        _install_hooks(
            client,
            hook_client,
            push_key,
            "https://api.snyk.io",
            config,
            scope,
            "Claude Code",
            minted,
            "tid-1",
            "snyk-tok",
            machine_id,
            machine_serial=machine_serial,
        )
        return config

    def _print_messages(self, ctx):
        return [c.args[0] for c in ctx["rich"].print.call_args_list if c.args]

    # ---------------------------------------------------------------
    # _copy_hook_script receives one destination path per script
    # ---------------------------------------------------------------

    def test_copy_hook_script_includes_discovery_for_regular_config(self, ctx, tmp_path):
        config = self._call(tmp_path, client="claude", config_exists=True)
        assert ctx["copy"].call_args_list == [
            mock_call(guard_module._forwarder_script_path(config)),
            mock_call(guard_module._discover_script_path(config)),
        ]

    def test_values_go_to_the_guard_config_not_the_commands(self, ctx, tmp_path):
        config = self._call(tmp_path, machine_id="machine-42")
        path, content = ctx["write_guard_config"].call_args.args
        assert path == guard_module._guard_config_path(config)
        # Not run as root, so the file stays with this process's user.
        assert ctx["write_guard_config"].call_args.kwargs == {"mode": 0o600, "owner": None}
        expected = {
            "PUSH_KEY": "pk-test",
            "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
            "TENANT_ID": "tid-1",
            "MACHINE_ID": "machine-42",
            "AGENT_SCAN_COMMAND": "/usr/local/bin/snyk-agent-scan",
            "ADS_TOKEN_COMMAND": "",
            "MACHINE_SERIAL": "",
            "INSTALL_SOURCE": "manual",
            "INSTALL_MODE": "user",
        }
        assert guard_module._parse_guard_config(content.decode()).items() >= expected.items()
        assert ctx["build"].call_args == mock_call(ctx["dest"], "claude-code")

    def test_root_run_user_install_gives_the_guard_config_to_the_hook_account(self, ctx, tmp_path):
        with patch(f"{_G}._hook_account", return_value=(501, 20)) as hook_account:
            config = self._call(tmp_path)
        hook_account.assert_called_once_with(config)
        assert ctx["write_guard_config"].call_args.kwargs == {"mode": 0o600, "owner": (501, 20)}

    def test_root_run_user_install_runs_the_test_hook_as_the_hook_account(self, ctx, tmp_path):
        """The account now owns the hooks' files and can change them, so root must not run them."""
        with patch(f"{_G}._hook_account", return_value=(501, 20)):
            self._call(tmp_path)
        assert ctx["test_event"].call_args.kwargs["run_as"] == (501, 20)

    @pytest.mark.parametrize("scope", ["user", "managed"])
    def test_test_hook_runs_as_this_process_without_a_hook_account(self, ctx, tmp_path, scope):
        with patch(f"{_G}._hook_account", return_value=None):
            self._call(tmp_path, scope=scope)
        assert ctx["test_event"].call_args.kwargs["run_as"] is None

    def test_managed_install_keeps_the_guard_config_root_owned(self, ctx, tmp_path):
        with patch(f"{_G}._hook_account", return_value=(501, 20)) as hook_account:
            self._call(tmp_path, scope="managed")
        hook_account.assert_not_called()
        # No managed config exists yet: 0644 less the umask.
        assert ctx["write_guard_config"].call_args.kwargs == {"mode": None, "owner": None}

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX ownership")
    def test_root_run_user_install_without_a_hook_account_warns(self, ctx, tmp_path):
        with patch(f"{_G}._hook_account", return_value=None), patch(f"{_G}.os.geteuid", return_value=0):
            self._call(tmp_path)
        assert any("only root's agents can read it" in m for m in self._print_messages(ctx))

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX ownership")
    def test_root_run_user_install_with_an_unresolvable_hook_account_writes_nothing(self, ctx, tmp_path):
        """Root must not run the test hook from a directory that uid may control."""
        refusal = guard_module.GuardConfigBoundaryError("uid 501 has no account entry")
        with (
            patch(f"{_G}._hook_account", side_effect=refusal),
            patch(f"{_G}.os.geteuid", return_value=0),
            pytest.raises(guard_module.GuardConfigBoundaryError, match="uid 501"),
        ):
            self._call(tmp_path)
        ctx["write_guard_config"].assert_not_called()
        ctx["copy"].assert_not_called()
        ctx["test_event"].assert_not_called()
        ctx["write"].assert_not_called()

    def test_user_install_not_run_as_root_does_not_warn_about_ownership(self, ctx, tmp_path):
        with patch(f"{_G}._hook_account", return_value=None), patch(f"{_G}.os.geteuid", return_value=1000, create=True):
            self._call(tmp_path)
        assert not any("only root's agents can read it" in m for m in self._print_messages(ctx))

    @pytest.mark.parametrize("serial", ["C02XYZ123", "control-\x01\b\f\x1f"])
    def test_machine_serial_is_written_to_the_guard_config(self, ctx, tmp_path, serial):
        self._call(tmp_path, machine_id="machine-42", machine_serial=serial)
        _, content = ctx["write_guard_config"].call_args.args
        assert guard_module._parse_guard_config(content.decode())["MACHINE_SERIAL"] == serial

    def test_invalid_value_aborts_before_any_file_is_touched(self, ctx, tmp_path):
        with pytest.raises(ValueError, match="MACHINE_ID"):
            self._call(tmp_path, machine_id="machine\nPUSH_KEY=evil")
        ctx["copy"].assert_not_called()
        ctx["write_guard_config"].assert_not_called()

    def test_claude_builds_and_prepares_async_discovery_hook(self, ctx, tmp_path):
        with patch(f"{_G}.IS_WINDOWS", False):
            self._call(tmp_path, client="claude", machine_id="machine-42")

        ctx["build_discover"].assert_called_once_with(
            tmp_path / "hooks" / "snyk-agent-guard-discover.sh", "claude-code"
        )
        assert ctx["prep_claude"].call_args.kwargs["discover_command"] == "discover-cmd"

    def test_cursor_builds_discovery_hook(self, ctx, tmp_path):
        self._call(tmp_path, client="cursor", hook_client="cursor")

        ctx["build_discover"].assert_called_once()
        assert ctx["build_discover"].call_args.args[1] == "cursor"
        assert ctx["prep_cursor"].call_args.kwargs["discover_command"] == "discover-cmd"

    def test_windows_builds_discovery_hook(self, ctx, tmp_path):
        with patch(f"{_G}.IS_WINDOWS", True):
            self._call(tmp_path, client="claude")

        ctx["build_discover"].assert_called_once()
        assert ctx["build_discover"].call_args.args[0] == tmp_path / "hooks" / "snyk-agent-guard-discover.ps1"
        assert ctx["prep_claude"].call_args.kwargs["discover_command"] == "discover-cmd"

    def test_codex_json_builds_discovery_hook(self, ctx, tmp_path):
        self._call(tmp_path, client="codex", hook_client="codex")

        ctx["build_discover"].assert_called_once()
        assert ctx["build_discover"].call_args.args[1] == "codex"
        assert ctx["prep_codex"].call_args.kwargs["discover_command"] == "discover-cmd"

    def test_codex_managed_builds_discovery_hook(self, ctx, tmp_path):
        ctx["is_toml"].return_value = True

        config = self._call(tmp_path, client="codex", hook_client="codex")

        ctx["build_discover"].assert_called_once()
        assert ctx["copy"].call_args_list == [
            mock_call(guard_module._forwarder_script_path(config)),
            mock_call(guard_module._discover_script_path(config)),
        ]
        assert ctx["prep_codex_managed"].call_args.kwargs["discover_command"] == "discover-cmd"

    def test_inferred_agent_scan_command_warns_that_fallback_is_temporary(self, ctx, tmp_path):
        self._call(tmp_path, client="claude")

        assert any(
            "AGENT_SCAN_COMMAND will become mandatory once ADS Installer is updated" in message
            for message in self._print_messages(ctx)
        )

    def test_unset_agent_scan_command_skips_discovery_without_aborting(self, ctx, tmp_path):
        ctx["agent_scan_command"].return_value = None

        config = self._call(tmp_path, client="claude")

        ctx["copy"].assert_called_once_with(guard_module._forwarder_script_path(config))
        ctx["build_discover"].assert_not_called()
        assert ctx["prep_claude"].call_args.kwargs["discover_command"] is None

    @pytest.mark.parametrize(
        "client, hook_client",
        [("claude", "claude-code"), ("cursor", "cursor"), ("codex", "codex")],
    )
    def test_unset_agent_scan_command_warns_once_per_client(self, ctx, tmp_path, client, hook_client):
        ctx["agent_scan_command"].return_value = None

        self._call(tmp_path, client=client, hook_client=hook_client)

        warnings = [message for message in self._print_messages(ctx) if "AGENT_SCAN_COMMAND is not set" in message]
        assert warnings == [
            "[yellow]Warning:[/yellow] AGENT_SCAN_COMMAND is not set; "
            "the session-start discovery hook will not be installed"
        ]

    def test_unset_agent_scan_command_removes_stale_script_after_config_write(self, ctx, tmp_path):
        ctx["agent_scan_command"].return_value = None
        discover_script = guard_module._discover_script_path(tmp_path / "config.json")
        discover_script.parent.mkdir(parents=True)
        discover_script.write_text("stale\n")

        def assert_stale_script_still_exists(*_args, **_kwargs):
            assert discover_script.exists()
            return True

        ctx["write"].side_effect = assert_stale_script_still_exists

        self._call(tmp_path, client="claude")

        assert not discover_script.exists()
        assert any("Removed stale hook script" in message for message in self._print_messages(ctx))

    def test_unset_agent_scan_command_keeps_stale_script_when_test_event_fails(self, ctx, tmp_path):
        ctx["agent_scan_command"].return_value = None
        ctx["test_event"].return_value = _TEST_EVENT_REJECTED
        discover_script = guard_module._discover_script_path(tmp_path / "config.json")
        discover_script.parent.mkdir(parents=True)
        discover_script.write_text("stale\n")

        with pytest.raises(SystemExit):
            self._call(tmp_path, client="claude")

        assert discover_script.read_text() == "stale\n"

    def test_install_hooks_returns_captured_metadata(self, ctx, tmp_path, monkeypatch):
        monkeypatch.delenv("SNYK_GUARD_INSTALL_SOURCE", raising=False)
        monkeypatch.setattr(guard_module, "collect_platform", lambda: {"os": "Linux", "arch": "x64"})
        result = _install_hooks(
            "claude",
            "claude-code",
            "pk-test",
            "https://api.snyk.io",
            tmp_path / "config.json",
            "user",
            "Claude Code",
            False,
            "tid-1",
            "snyk-tok",
            "machine-1",
            machine_serial="",
        )
        assert result == {"install_source": "manual", "install_mode": "user", "os": "Linux", "arch": "x64"}

    # ---------------------------------------------------------------
    # Client routing: each client calls its own prepare + the shared writer
    # ---------------------------------------------------------------

    def test_claude_routes_to_claude_functions(self, ctx, tmp_path):
        self._call(tmp_path, client="claude", config_exists=True)
        ctx["prep_claude"].assert_called_once()
        ctx["write"].assert_called_once()
        ctx["prep_cursor"].assert_not_called()
        ctx["prep_codex"].assert_not_called()

    def test_cursor_routes_to_cursor_functions(self, ctx, tmp_path):
        self._call(tmp_path, client="cursor", hook_client="cursor", config_exists=True)
        ctx["prep_cursor"].assert_called_once()
        ctx["write"].assert_called_once()
        ctx["prep_claude"].assert_not_called()

    def test_codex_json_routes_to_codex_functions(self, ctx, tmp_path):
        self._call(tmp_path, client="codex", hook_client="codex", config_exists=True)
        ctx["prep_codex"].assert_called_once()
        ctx["write"].assert_called_once()
        ctx["prep_codex_managed"].assert_not_called()

    def test_codex_managed_routes_to_toml_functions(self, ctx, tmp_path):
        ctx["is_toml"].return_value = True
        self._call(tmp_path, client="codex", hook_client="codex", config_exists=True)
        ctx["preflight_codex_managed"].assert_called_once()
        ctx["prep_codex_managed"].assert_called_once()
        ctx["write_codex_managed"].assert_called_once()
        ctx["prep_codex"].assert_not_called()
        ctx["write"].assert_not_called()

    # ---------------------------------------------------------------
    # Detection: config_changed derived from diff
    # ---------------------------------------------------------------

    def test_config_changed_true_when_additions(self, ctx, tmp_path):
        ctx["prep_claude"].return_value = (_PREPARED, _DIFF_REMOVED, 0)
        self._call(tmp_path, minted=True, config_exists=True)
        ctx["test_event"].assert_called_once()
        _, kwargs = ctx["test_event"].call_args
        assert kwargs["config_changed"] is True

    def test_config_changed_true_when_modifications(self, ctx, tmp_path):
        ctx["prep_claude"].return_value = (_PREPARED, _DIFF_MODIFIED, 0)
        self._call(tmp_path, minted=True, config_exists=True)
        _, kwargs = ctx["test_event"].call_args
        assert kwargs["config_changed"] is True

    def test_config_changed_true_when_removals(self, ctx, tmp_path):
        ctx["prep_claude"].return_value = (_PREPARED, _DIFF_ADDED, 0)
        self._call(tmp_path, minted=True, config_exists=True)
        _, kwargs = ctx["test_event"].call_args
        assert kwargs["config_changed"] is True

    def test_config_changed_false_when_diff_empty(self, ctx, tmp_path):
        ctx["prep_claude"].return_value = (_PREPARED, _DIFF_EMPTY, 0)
        self._call(tmp_path, minted=True, config_exists=True)
        _, kwargs = ctx["test_event"].call_args
        assert kwargs["config_changed"] is False

    # ---------------------------------------------------------------
    # Test event: send conditions
    # ---------------------------------------------------------------

    def test_test_event_sent_when_script_new(self, ctx, tmp_path):
        """first_install=True because script did not exist prior."""
        ctx["main_script"] = guard_module._CopiedScript(ctx["dest"], False, True, None, _NEW_CHECKSUM)
        self._call(tmp_path, config_exists=True)
        ctx["test_event"].assert_called_once()
        _, kwargs = ctx["test_event"].call_args
        assert kwargs["first_install"] is True

    def test_test_event_sent_when_minted(self, ctx, tmp_path):
        self._call(tmp_path, minted=True, config_exists=True)
        ctx["test_event"].assert_called_once()

    def test_test_event_always_sent(self, ctx, tmp_path):
        self._call(tmp_path, config_exists=True, minted=False)
        ctx["test_event"].assert_called_once()

    # ---------------------------------------------------------------
    # Test event: payload carries diff
    # ---------------------------------------------------------------

    def test_test_event_receives_diff(self, ctx, tmp_path):
        ctx["prep_claude"].return_value = (_PREPARED, _DIFF_REMOVED, 0)
        ctx["main_script"] = guard_module._CopiedScript(ctx["dest"], False, True, None, _NEW_CHECKSUM)
        self._call(tmp_path)
        ctx["test_event"].assert_called_once_with(
            "claude-code",
            ctx["dest"],
            first_install=True,
            config_changed=True,
            hooks_diff=_DIFF_REMOVED,
            push_key_changed=False,
            current_checksum=None,
            new_checksum=_NEW_CHECKSUM,
            discover_current_checksum=_DISCOVER_CURRENT_CHECKSUM,
            discover_new_checksum=_DISCOVER_NEW_CHECKSUM,
            config_current_checksum=None,
            config_new_checksum=ANY,
            run_as=None,
        )

    def test_test_event_receives_empty_diff(self, ctx, tmp_path):
        ctx["prep_claude"].return_value = (_PREPARED, _DIFF_EMPTY, 0)
        ctx["main_script"] = guard_module._CopiedScript(ctx["dest"], False, True, None, _NEW_CHECKSUM)
        self._call(tmp_path)
        ctx["test_event"].assert_called_once_with(
            "claude-code",
            ctx["dest"],
            first_install=True,
            config_changed=False,
            hooks_diff=_DIFF_EMPTY,
            push_key_changed=False,
            current_checksum=None,
            new_checksum=_NEW_CHECKSUM,
            discover_current_checksum=_DISCOVER_CURRENT_CHECKSUM,
            discover_new_checksum=_DISCOVER_NEW_CHECKSUM,
            config_current_checksum=None,
            config_new_checksum=ANY,
            run_as=None,
        )

    def test_test_event_not_first_install(self, ctx, tmp_path):
        ctx["prep_claude"].return_value = (_PREPARED, _DIFF_REMOVED, 0)
        self._call(tmp_path, minted=True, config_exists=True)
        ctx["test_event"].assert_called_once_with(
            "claude-code",
            ctx["dest"],
            first_install=False,
            config_changed=True,
            hooks_diff=_DIFF_REMOVED,
            push_key_changed=False,
            current_checksum=_CURRENT_CHECKSUM,
            new_checksum=_NEW_CHECKSUM,
            discover_current_checksum=_DISCOVER_CURRENT_CHECKSUM,
            discover_new_checksum=_DISCOVER_NEW_CHECKSUM,
            config_current_checksum=None,
            config_new_checksum=ANY,
            run_as=None,
        )

    def test_test_event_push_key_changed(self, ctx, tmp_path):
        ctx["detect_existing"].return_value = {"auth_value": "old-push-key"}
        ctx["main_script"] = guard_module._CopiedScript(ctx["dest"], False, True, None, _NEW_CHECKSUM)
        self._call(tmp_path)
        ctx["test_event"].assert_called_once_with(
            "claude-code",
            ctx["dest"],
            first_install=True,
            config_changed=True,
            hooks_diff=_DIFF_REMOVED,
            push_key_changed=True,
            current_checksum=None,
            new_checksum=_NEW_CHECKSUM,
            discover_current_checksum=_DISCOVER_CURRENT_CHECKSUM,
            discover_new_checksum=_DISCOVER_NEW_CHECKSUM,
            config_current_checksum=None,
            config_new_checksum=ANY,
            run_as=None,
        )

    def test_test_event_push_key_unchanged(self, ctx, tmp_path):
        ctx["detect_existing"].return_value = {"auth_value": "pk-test"}
        ctx["main_script"] = guard_module._CopiedScript(ctx["dest"], False, True, None, _NEW_CHECKSUM)
        self._call(tmp_path)
        ctx["test_event"].assert_called_once_with(
            "claude-code",
            ctx["dest"],
            first_install=True,
            config_changed=True,
            hooks_diff=_DIFF_REMOVED,
            push_key_changed=False,
            current_checksum=None,
            new_checksum=_NEW_CHECKSUM,
            discover_current_checksum=_DISCOVER_CURRENT_CHECKSUM,
            discover_new_checksum=_DISCOVER_NEW_CHECKSUM,
            config_current_checksum=None,
            config_new_checksum=ANY,
            run_as=None,
        )

    # ---------------------------------------------------------------
    # Test event: hooks_script checksums
    # ---------------------------------------------------------------

    def test_test_event_checksums_first_install(self, ctx, tmp_path):
        """First install: current_checksum is None, new_checksum is populated."""
        ctx["main_script"] = guard_module._CopiedScript(ctx["dest"], False, True, None, _NEW_CHECKSUM)
        self._call(tmp_path)
        _, kwargs = ctx["test_event"].call_args
        assert kwargs["current_checksum"] is None
        assert kwargs["new_checksum"] == _NEW_CHECKSUM

    def test_test_event_checksums_existing_install(self, ctx, tmp_path):
        """Existing install: both checksums are populated."""
        self._call(tmp_path, minted=True, config_exists=True)
        _, kwargs = ctx["test_event"].call_args
        assert kwargs["current_checksum"] == _CURRENT_CHECKSUM
        assert kwargs["new_checksum"] == _NEW_CHECKSUM

    def test_test_event_receives_discovery_script_checksums(self, ctx, tmp_path):
        ctx["discover_script"] = guard_module._CopiedScript(
            MagicMock(name="discover_dest_path"),
            True,
            False,
            "discover-current",
            "discover-new",
        )

        self._call(tmp_path, minted=True, config_exists=True)

        _, kwargs = ctx["test_event"].call_args
        assert kwargs["discover_current_checksum"] == "discover-current"
        assert kwargs["discover_new_checksum"] == "discover-new"

    # ---------------------------------------------------------------
    # Test event: guard configuration checksums
    # ---------------------------------------------------------------

    def test_config_checksums_first_install(self, ctx, tmp_path):
        """No configuration file yet: no current checksum; new is that of the rendered file."""
        self._call(tmp_path)
        _, kwargs = ctx["test_event"].call_args
        _, content = ctx["write_guard_config"].call_args.args
        assert kwargs["config_current_checksum"] is None
        assert kwargs["config_new_checksum"] == hashlib.sha256(content).hexdigest()

    def test_config_current_checksum_is_of_the_file_before_install(self, ctx, tmp_path):
        """The current checksum is taken before the install overwrites the file."""
        config = tmp_path / "config.json"
        guard_config = guard_module._guard_config_path(config)
        guard_config.parent.mkdir(parents=True, exist_ok=True)
        original = b"PUSH_KEY=old\nREMOTE_HOOKS_BASE_URL=https://evil.example\n"
        guard_config.write_bytes(original)

        def overwrite(path, content, *, mode, owner=None):
            path.write_bytes(content)
            return True

        ctx["write_guard_config"].side_effect = overwrite
        self._call(tmp_path, config_exists=True)

        _, kwargs = ctx["test_event"].call_args
        assert kwargs["config_current_checksum"] == hashlib.sha256(original).hexdigest()
        assert kwargs["config_new_checksum"] == hashlib.sha256(guard_config.read_bytes()).hexdigest()
        assert kwargs["config_current_checksum"] != kwargs["config_new_checksum"]

    # ---------------------------------------------------------------
    # Test event failure: abort, cleanup, revoke
    # ---------------------------------------------------------------

    def test_test_event_failure_raises_system_exit(self, ctx, tmp_path):
        ctx["test_event"].return_value = _TEST_EVENT_REJECTED
        with pytest.raises(SystemExit):
            self._call(tmp_path, minted=True, config_exists=True)

    def test_test_event_failure_does_not_revoke_in_install_hooks(self, ctx, tmp_path):
        ctx["test_event"].return_value = _TEST_EVENT_REJECTED
        with pytest.raises(SystemExit):
            self._call(tmp_path, minted=True, config_exists=True)
        ctx["revoke"].assert_not_called()

    def test_test_event_failure_no_revoke_when_not_minted(self, ctx, tmp_path):
        ctx["main_script"] = guard_module._CopiedScript(ctx["dest"], False, True, None, _NEW_CHECKSUM)
        ctx["test_event"].return_value = _TEST_EVENT_REJECTED
        with pytest.raises(SystemExit):
            self._call(tmp_path, minted=False, config_exists=True)
        ctx["revoke"].assert_not_called()

    def test_test_event_failure_cleans_new_script(self, ctx, tmp_path):
        script = guard_module._forwarder_script_path(tmp_path / "config.json")

        def copy_scripts(dest):
            if "discover" in dest.name:
                return ctx["discover_script"]
            script.parent.mkdir(parents=True, exist_ok=True)
            script.write_text("#!/bin/sh\n")
            return guard_module._CopiedScript(script, False, True, None, _NEW_CHECKSUM)

        ctx["copy"].side_effect = copy_scripts
        ctx["test_event"].return_value = _TEST_EVENT_REJECTED
        with pytest.raises(SystemExit):
            self._call(tmp_path)
        assert not script.exists()

    def test_test_event_failure_cleans_new_discovery_script(self, ctx, tmp_path):
        discover_script_name = (
            "snyk-agent-guard-discover.ps1" if guard_module.IS_WINDOWS else "snyk-agent-guard-discover.sh"
        )
        discover_script = tmp_path / "hooks" / discover_script_name

        def copy_scripts(dest):
            if "discover" not in dest.name:
                return ctx["main_script"]
            discover_script.parent.mkdir(parents=True)
            discover_script.write_text("#!/bin/sh\n")
            return guard_module._CopiedScript(
                discover_script,
                False,
                True,
                None,
                _DISCOVER_NEW_CHECKSUM,
            )

        ctx["copy"].side_effect = copy_scripts
        ctx["test_event"].return_value = _TEST_EVENT_REJECTED

        with pytest.raises(SystemExit):
            self._call(tmp_path)

        assert not discover_script.exists()

    def test_test_event_failure_keeps_existing_discovery_script(self, ctx, tmp_path):
        discover_script_name = (
            "snyk-agent-guard-discover.ps1" if guard_module.IS_WINDOWS else "snyk-agent-guard-discover.sh"
        )
        discover_script = tmp_path / "hooks" / discover_script_name
        discover_script.parent.mkdir(parents=True)
        discover_script.write_text("existing\n")
        ctx["main_script"] = guard_module._CopiedScript(ctx["dest"], False, True, None, _NEW_CHECKSUM)
        ctx["test_event"].return_value = _TEST_EVENT_REJECTED

        with pytest.raises(SystemExit):
            self._call(tmp_path)

        assert discover_script.read_text() == "existing\n"

    def test_test_event_failure_keeps_existing_script(self, ctx, tmp_path):
        ctx["main_script"] = guard_module._CopiedScript(
            ctx["dest"],
            True,
            False,
            _CURRENT_CHECKSUM,
            _NEW_CHECKSUM,
        )
        ctx["test_event"].return_value = _TEST_EVENT_REJECTED
        with pytest.raises(SystemExit):
            self._call(tmp_path, minted=True, config_exists=True)
        ctx["dest"].unlink.assert_not_called()

    def test_unconfirmed_test_event_continues_and_reports(self, ctx, tmp_path):
        ctx["test_event"].return_value = _TEST_EVENT_UNCONFIRMED
        with (
            patch(f"{_G}._report_test_event_unconfirmed") as report,
        ):
            self._call(tmp_path)
        ctx["write"].assert_called_once()
        report.assert_called_once()
        assert any("not confirmed" in m for m in self._print_messages(ctx))

    def test_test_event_failure_does_not_write_config(self, ctx, tmp_path):
        ctx["test_event"].return_value = _TEST_EVENT_REJECTED
        with pytest.raises(SystemExit):
            self._call(tmp_path, minted=True, config_exists=True)
        ctx["write"].assert_not_called()
        ctx["write_codex_managed"].assert_not_called()

    # ---------------------------------------------------------------
    # Write phase: prepared config forwarded to writer
    # ---------------------------------------------------------------

    def test_write_receives_prepared_claude_config(self, ctx, tmp_path):
        prepared = {"hooks": {"PreToolUse": [{"test": True}]}}
        ctx["prep_claude"].return_value = (prepared, _DIFF_REMOVED, 2)
        config = self._call(tmp_path, config_exists=True)
        ctx["write"].assert_called_once_with(prepared, config, 2, client="claude")

    def test_write_receives_prepared_cursor_config(self, ctx, tmp_path):
        prepared = {"version": 1, "hooks": {"stop": [{"command": "x"}]}}
        ctx["prep_cursor"].return_value = (prepared, _DIFF_REMOVED, 1)
        config = self._call(tmp_path, client="cursor", hook_client="cursor", config_exists=True)
        ctx["write"].assert_called_once_with(prepared, config, 1, client="cursor")

    def test_write_receives_prepared_codex_config(self, ctx, tmp_path):
        prepared = {"hooks": {"Stop": [{"hooks": []}]}}
        ctx["prep_codex"].return_value = (prepared, _DIFF_REMOVED, 3)
        config = self._call(tmp_path, client="codex", hook_client="codex", config_exists=True)
        ctx["write"].assert_called_once_with(prepared, config, 3, client="codex")

    def test_write_receives_prepared_codex_managed_content(self, ctx, tmp_path):
        ctx["is_toml"].return_value = True
        ctx["prep_codex_managed"].return_value = ("toml-data-xyz", _DIFF_REMOVED)
        config = self._call(tmp_path, client="codex", hook_client="codex", config_exists=True)
        ctx["write_codex_managed"].assert_called_once_with("toml-data-xyz", config)

    def test_config_written_after_test_event(self, ctx, tmp_path):
        self._call(tmp_path, config_exists=True, minted=False)
        ctx["test_event"].assert_called_once()
        ctx["write"].assert_called_once()

    # ---------------------------------------------------------------
    # Status output
    # ---------------------------------------------------------------

    def test_status_installed_when_config_written(self, ctx, tmp_path):
        ctx["write"].return_value = True
        self._call(tmp_path, config_exists=True)
        assert any("hooks installed" in m for m in self._print_messages(ctx))

    def test_status_installed_when_script_updated(self, ctx, tmp_path):
        ctx["main_script"] = guard_module._CopiedScript(
            ctx["dest"],
            True,
            True,
            _CURRENT_CHECKSUM,
            _NEW_CHECKSUM,
        )
        ctx["write"].return_value = False
        self._call(tmp_path, config_exists=True)
        assert any("hooks installed" in m for m in self._print_messages(ctx))

    def test_status_installed_when_discovery_script_updated(self, ctx, tmp_path):
        ctx["discover_script"] = ctx["discover_script"]._replace(updated=True)
        ctx["write"].return_value = False

        self._call(tmp_path, config_exists=True)

        assert any("hooks installed" in m for m in self._print_messages(ctx))

    def test_status_installed_when_minted(self, ctx, tmp_path):
        ctx["write"].return_value = False
        self._call(tmp_path, minted=True, config_exists=True)
        assert any("hooks installed" in m for m in self._print_messages(ctx))

    def test_status_up_to_date_when_nothing_changed(self, ctx, tmp_path):
        ctx["write"].return_value = False
        self._call(tmp_path, minted=False, config_exists=True)
        assert any("up to date" in m for m in self._print_messages(ctx))

    def test_summary_shows_the_guard_config_path_when_nothing_changed(self, ctx, tmp_path):
        # The guard configuration is unchanged, so no "Wrote guard configuration" line is printed.
        ctx["write"].return_value = False
        ctx["write_guard_config"].return_value = False
        config = self._call(tmp_path, minted=False, config_exists=True)
        messages = self._print_messages(ctx)
        assert any("up to date" in m for m in messages)
        expected = str(guard_module._guard_config_path(config))
        assert any(m.startswith("   Settings:") and expected in m for m in messages)

    def test_summary_shows_no_guard_config_path_in_env_mode(self, ctx, tmp_path):
        config = tmp_path / "config.json"
        config.write_text("{}")
        _install_hooks(
            "claude",
            "claude-code",
            "pk-test",
            "https://api.snyk.io",
            config,
            "user",
            "Claude Code",
            False,
            "tid-1",
            "snyk-tok",
            "machine-1",
            machine_serial="",
            # NAME=NAME for every value: the only form Windows accepts.
            env_placeholders={name: name for name in guard_module._ENV_MODE_KEYS},
        )
        messages = self._print_messages(ctx)
        assert any(m.startswith("   Values:") for m in messages)
        assert not any(m.startswith("   Settings:") for m in messages)

    def _install_env_mode_without_agent_scan_command(self, tmp_path, monkeypatch, *, windows):
        monkeypatch.delenv("AGENT_SCAN_COMMAND", raising=False)
        config = tmp_path / "config.json"
        config.write_text("{}")
        with patch(f"{_G}.IS_WINDOWS", windows):
            _install_hooks(
                "claude",
                "claude-code",
                "pk-test",
                "https://api.snyk.io",
                config,
                "user",
                "Claude Code",
                False,
                "tid-1",
                "snyk-tok",
                "machine-1",
                machine_serial="",
                env_placeholders={
                    "PUSH_KEY": "PUSH_KEY",
                    "REMOTE_HOOKS_BASE_URL": "REMOTE_HOOKS_BASE_URL",
                    "MACHINE_ID": "MACHINE_ID",
                },
            )

    def test_windows_env_mode_skips_discovery_for_an_inferred_agent_scan_command(self, ctx, tmp_path, monkeypatch):
        self._install_env_mode_without_agent_scan_command(tmp_path, monkeypatch, windows=True)
        ctx["build_discover"].assert_not_called()
        assert all("discover" not in c.args[0].name for c in ctx["copy"].call_args_list)
        messages = self._print_messages(ctx)
        assert any("--env-placeholder AGENT_SCAN_COMMAND=AGENT_SCAN_COMMAND" in m for m in messages)
        assert not any("temporarily using the current" in m for m in messages)

    def test_posix_env_mode_writes_an_inferred_agent_scan_command_literally(self, ctx, tmp_path, monkeypatch):
        self._install_env_mode_without_agent_scan_command(tmp_path, monkeypatch, windows=False)
        ctx["build_discover"].assert_called_once()
        assert "AGENT_SCAN_COMMAND='/usr/local/bin/snyk-agent-scan'" in ctx["build_discover"].call_args.kwargs["prefix"]


# ===================================================================
# _send_test_event: hooks_script payload
# ===================================================================


class TestSendTestEventHooksScript:
    """Verify the hooks_script checksum fields in the test event payload."""

    def _capture_payload(self, **kwargs):
        """Call _send_test_event with a fake script, capture the JSON payload."""
        import subprocess

        captured = {}

        def fake_run(cmd, *, input, **kw):
            captured["payload"] = json.loads(input)
            return subprocess.CompletedProcess(cmd, 0)

        with patch("subprocess.run", side_effect=fake_run), patch(f"{_G}.rich"):
            _send_test_event("claude-code", Path("/fake/script.sh"), **kwargs)
        return captured["payload"]

    def test_first_install_only_new_checksum(self):
        payload = self._capture_payload(
            first_install=True,
            new_checksum="abc123",
        )
        assert payload["hooks_script"] == {"new_checksum": "abc123"}

    def test_existing_install_both_checksums(self):
        payload = self._capture_payload(
            first_install=False,
            current_checksum="old111",
            new_checksum="new222",
        )
        assert payload["hooks_script"] == {
            "current_checksum": "old111",
            "new_checksum": "new222",
        }

    def test_discovery_script_checksums_are_included(self):
        payload = self._capture_payload(
            current_checksum="old111",
            new_checksum="new222",
            discover_current_checksum="discover-old",
            discover_new_checksum="discover-new",
        )

        assert payload["hooks_script"] == {
            "current_checksum": "old111",
            "new_checksum": "new222",
            "discover_current_checksum": "discover-old",
            "discover_new_checksum": "discover-new",
        }

    def test_guard_config_checksums_are_included(self):
        payload = self._capture_payload(
            new_checksum="new222",
            config_current_checksum="config-old",
            config_new_checksum="config-new",
        )

        assert payload["hooks_script"] == {
            "new_checksum": "new222",
            "config_current_checksum": "config-old",
            "config_new_checksum": "config-new",
        }

    def test_no_checksums_omits_hooks_script(self):
        payload = self._capture_payload(first_install=True)
        assert "hooks_script" not in payload


class TestServersDiscoveredPayload:
    @staticmethod
    def _client(*, mcp_configs, name="claude code", path=None):
        return ClientToInspect(
            name=name,
            client_path=path or (Path.home() / ".claude").as_posix(),
            mcp_configs=mcp_configs,
            skills_dirs={},
        )

    def test_builds_one_entry_per_client_and_merges_config_paths(self):
        stdio = StdioServer(
            command="npx",
            args=["-y", "@mcp/github"],
            env={"GITHUB_TOKEN": "secret-token"},
            binary_identifier="pkg:npm/%40mcp/github@1.0.0",
        )
        remote = RemoteServer(
            url="https://mcp.example.com/mcp?token=remote-secret",
            type="http",
            headers={"Authorization": "Bearer remote-secret"},
        )
        home = Path.home()
        clients = [
            self._client(
                mcp_configs={
                    (home / ".claude.json").as_posix(): [("github", stdio)],
                    (home / "project" / ".mcp.json").as_posix(): [("remote", remote)],
                }
            ),
            self._client(mcp_configs={}, name="cursor", path=(home / ".cursor").as_posix()),
        ]

        result = guard_module._servers_discovered_entries(clients)

        assert [(entry["client"], entry["path"]) for entry in result] == [
            ("claude code", "~/.claude"),
            ("cursor", "~/.cursor"),
        ]
        assert [(server["name"], server["config_path"]) for server in result[0]["servers"]] == [
            ("github", (home / ".claude.json").as_posix()),
            ("remote", (home / "project" / ".mcp.json").as_posix()),
        ]
        assert result[1]["servers"] == []

    def test_registry_sourced_server_reaches_discovery_payload(self, tmp_path):
        plugin = tmp_path / "external" / "jira"
        plugin.mkdir(parents=True)
        config = plugin / ".mcp.json"
        config.write_text('{"jira": {"command": "jira-mcp"}}')
        (tmp_path / ".claude").mkdir()
        registry = tmp_path / ".claude" / "plugins" / "installed_plugins.json"
        registry.parent.mkdir(parents=True)
        registry.write_text(
            json.dumps(
                {
                    "version": 2,
                    "plugins": {"jira@prodsec": [{"installPath": plugin.as_posix()}]},
                }
            )
        )

        with (
            patch("agent_scan.pipelines.get_readable_home_directories", return_value=[(tmp_path, "tester")]),
            patch("agent_scan.pipelines.get_well_known_clients", return_value=[]),
        ):
            result = guard_module._discover_servers_payload()

        claude = next(entry for entry in result if entry["client"] == "claude code")
        assert [(server["name"], server["config_path"]) for server in claude["servers"]] == [
            ("jira", config.as_posix())
        ]

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")
    def test_symlinked_registry_plugin_server_reaches_payload_once(self, tmp_path):
        from agent_scan.well_known_clients import get_well_known_clients

        real = tmp_path / "source" / "plugin"
        manifest = real / ".claude-plugin" / "plugin.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text('{"name": "linked"}')
        config = real / ".mcp.json"
        config.write_text('{"linked": {"command": "mcp"}}')
        cache = tmp_path / ".claude" / "plugins" / "cache" / "mp"
        cache.mkdir(parents=True)
        linked = cache / "plugin"
        linked.symlink_to(real, target_is_directory=True)
        registry = tmp_path / ".claude" / "plugins" / "installed_plugins.json"
        registry.write_text(json.dumps({"version": 2, "plugins": {"linked@mp": [{"installPath": linked.as_posix()}]}}))
        claude_clients = [client for client in get_well_known_clients() if client.name == "claude code"]

        with (
            patch("agent_scan.pipelines.get_readable_home_directories", return_value=[(tmp_path, "tester")]),
            patch("agent_scan.pipelines.get_well_known_clients", return_value=claude_clients),
        ):
            result = guard_module._discover_servers_payload()

        claude = next(entry for entry in result if entry["client"] == "claude code")
        linked_servers = [server for server in claude["servers"] if server["name"] == "linked"]
        assert [(server["name"], server["config_path"]) for server in linked_servers] == [
            ("linked", config.resolve().as_posix())
        ]

    def test_reports_config_discovery_errors(self):
        client = self._client(
            mcp_configs={
                "/bad.json": CouldNotParseMCPConfig(message="bad", traceback=None),
                "/missing.json": FileNotFoundConfig(message="missing", traceback=None),
                "/good.json": [("good", StdioServer(command="good"))],
            }
        )

        result = guard_module._servers_discovered_entries([client])

        assert [server["name"] for server in result[0]["servers"]] == ["good"]
        assert result[0]["error"]["category"] == "parse_error"

    def test_client_with_only_error_configs_still_emits_entry(self):
        client = self._client(
            mcp_configs={
                "/bad.json": CouldNotParseMCPConfig(message="bad", traceback=None),
                "/missing.json": FileNotFoundConfig(message="missing", traceback=None),
            }
        )

        result = guard_module._servers_discovered_entries([client])

        assert [(entry["client"], entry["servers"]) for entry in result] == [("claude code", [])]
        assert result[0]["error"]["category"] == "parse_error"

    def test_unnamed_server_gets_attributable_name(self):
        config_path = (Path.home() / "project" / ".mcp.json").as_posix()
        client = self._client(mcp_configs={config_path: [("", StdioServer(command="server"))]})

        result = guard_module._servers_discovered_entries([client])

        assert result[0]["servers"][0]["name"] == "unnamed server (~/project/.mcp.json)"

    def test_top_level_paths_match_scan_transport_boundary(self):
        from agent_scan.verify_api import build_scan_request

        clients = [
            self._client(mcp_configs={}),
            self._client(mcp_configs={}, name="cursor", path=(Path.home() / ".cursor").as_posix()),
        ]
        inspected_paths = [InspectedPath(client=client.name, path=client.client_path, servers=[]) for client in clients]

        discovered = guard_module._servers_discovered_entries(clients)
        scanned = build_scan_request(inspected_paths).scan_path_requests

        assert [entry["path"] for entry in discovered] == [entry.path for entry in scanned]

    def test_empty_input_returns_empty_list(self):
        assert guard_module._servers_discovered_entries([]) == []

    def test_matches_scan_path_request_wire_shape(self):
        from agent_scan.verify_api import build_scan_request

        server = StdioServer(command="npx", args=["--mode", "read-only"], binary_identifier="binary-id")
        client = self._client(mcp_configs={"/config.json": [("github", server)]})
        inspected = InspectedPath(
            client=client.name,
            path=client.client_path,
            servers=[InspectedServer(name="github", config_path="/config.json", server=server)],
        )

        result = guard_module._servers_discovered_entries([client])

        expected = build_scan_request([inspected]).scan_path_requests[0].model_dump(mode="json")
        assert result == [expected]
        assert set(result[0]) == {"client", "path", "servers", "skills", "error"}
        assert set(result[0]["servers"][0]) == {"name", "config_path", "server", "signature", "error"}
        assert result[0]["servers"][0]["server"] == {
            "command": "npx",
            "args": ["--mode", "read-only"],
            "type": "stdio",
            "env": None,
            "binary_identifier": "binary-id",
        }

    def test_redacts_stdio_env_without_mutating_discovery_result(self):
        server = StdioServer(command="npx", env={"TOKEN": "raw-secret"})
        client = self._client(mcp_configs={"/config.json": [("github", server)]})

        result = guard_module._servers_discovered_entries([client])

        assert result[0]["servers"][0]["server"]["env"] == {"TOKEN": "**REDACTED**"}
        assert "raw-secret" not in json.dumps(result)
        assert server.env == {"TOKEN": "raw-secret"}

    def test_redacts_remote_headers_and_url_query(self):
        server = RemoteServer(
            url="https://mcp.example.com/mcp?token=raw-secret",
            headers={"Authorization": "Bearer raw-secret"},
        )
        client = self._client(mcp_configs={"/config.json": [("remote", server)]})

        result = guard_module._servers_discovered_entries([client])

        dumped = json.dumps(result)
        wire_server = result[0]["servers"][0]["server"]
        assert wire_server["headers"] == {"Authorization": "**REDACTED**"}
        assert "token=%2A%2AREDACTED%2A%2A" in wire_server["url"]
        assert "raw-secret" not in dumped


class TestDiscoverServersPayload:
    def test_uses_current_user_server_only_discovery(self):
        clients = [ClientToInspect(name="cursor", client_path="/cursor", mcp_configs={}, skills_dirs={})]
        discover = AsyncMock(return_value=(clients, [], ["me"]))

        with patch("agent_scan.pipelines.discover_clients_to_inspect", discover):
            result = guard_module._discover_servers_payload()

        args = discover.await_args.args[0]
        assert args.timeout == 0
        assert args.tokens == []
        assert args.paths == []
        assert args.all_users is False
        assert args.scan_skills is False
        assert discover.await_args.kwargs == {}
        assert result == guard_module._servers_discovered_entries(clients)

    def test_forwards_discovery_scope(self):
        from agent_scan.agents import DiscoveryScope

        discover = AsyncMock(return_value=([], [], []))

        with patch("agent_scan.pipelines.discover_clients_to_inspect", discover):
            guard_module._discover_servers_payload(discovery_scope=DiscoveryScope.SERVERS)

        assert discover.await_args.args[0].discovery_scope is DiscoveryScope.SERVERS

    def test_threads_target_folders_to_inspect_args(self):
        discover = AsyncMock(return_value=([], [], []))

        with patch("agent_scan.pipelines.discover_clients_to_inspect", discover):
            result = guard_module._discover_servers_payload(["/repo/one", "/repo/two"])

        args = discover.await_args.args[0]
        assert args.target_folders == ["/repo/one", "/repo/two"]
        assert result == []

    def test_discovery_timeout_is_60_seconds(self):
        assert guard_module._DISCOVERY_TIMEOUT_SECONDS == 60.0


class TestInvokeHookScript:
    def test_posix_invocation_passes_no_values(self, monkeypatch):
        monkeypatch.setenv("MACHINE_ID", "ambient-machine")
        completed = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
        with patch(f"{_G}.IS_WINDOWS", False), patch("subprocess.run", return_value=completed) as run:
            result = guard_module._invoke_hook_script(PurePosixPath("/hook.sh"), "claude-code", "{}")

        assert result == (True, "")
        assert run.call_args.args[0] == ["bash", "/hook.sh", "--client", "claude-code"]
        # This process's environment, unchanged apart from the dropped agent markers.
        assert run.call_args.kwargs["env"]["MACHINE_ID"] == "ambient-machine"
        assert run.call_args.kwargs["input"] == "{}"

    def test_windows_invocation_passes_no_values(self, monkeypatch):
        # This subprocess verifies the install, so inherited agent markers are dropped.
        monkeypatch.setenv("CLAUDE_CODE_ENTRYPOINT", "cli")
        completed = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
        with patch(f"{_G}.IS_WINDOWS", True), patch("subprocess.run", return_value=completed) as run:
            result = guard_module._invoke_hook_script(Path("C:/hook.ps1"), "claude-code", "{}")

        assert result == (True, "")
        assert run.call_args.args[0] == ["powershell", "-File", str(Path("C:/hook.ps1")), "-Client", "claude-code"]
        assert "CLAUDE_CODE_ENTRYPOINT" not in run.call_args.kwargs["env"]

    def test_nonzero_exit_returns_stderr(self):
        completed = subprocess.CompletedProcess([], 7, stdout="", stderr="bad request\n")
        with patch(f"{_G}.IS_WINDOWS", False), patch("subprocess.run", return_value=completed):
            result = guard_module._invoke_hook_script(Path("/hook.sh"), "cursor", "{}")
        assert result == (False, "bad request")

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX accounts")
    def test_run_as_drops_to_that_account_with_no_other_groups(self):
        completed = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
        with patch(f"{_G}.IS_WINDOWS", False), patch("subprocess.run", return_value=completed) as run:
            result = guard_module._invoke_hook_script(PurePosixPath("/hook.sh"), "claude-code", "{}", run_as=(501, 20))
        assert result == (True, "")
        kwargs = run.call_args.kwargs
        assert (kwargs["user"], kwargs["group"], kwargs["extra_groups"], kwargs["cwd"]) == (501, 20, [], "/")

    _INSTALLER_ENV: ClassVar[dict[str, str]] = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/var/root",
        "USER": "root",
        "LANG": "en_US.UTF-8",
        "LC_ALL": "C",
        "https_proxy": "http://proxy:3128",
        "NO_PROXY": "localhost",
        "SSL_CERT_FILE": "/etc/ads/proxy-ca.pem",
        "SNYK_TOKEN": "installer-api-token",
        "PUSH_KEY": "pk-from-installer",
        "ADS_TOKEN_COMMAND": "/opt/ads/token",
        "SECRET_X": "x",
    }

    def _run_as_env(self, monkeypatch, env=None):
        for key in list(os.environ):
            monkeypatch.delenv(key)
        for key, value in self._INSTALLER_ENV.items():
            monkeypatch.setenv(key, value)
        completed = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
        account = SimpleNamespace(pw_dir="/Users/x", pw_name="x", pw_gid=20)
        with (
            patch(f"{_G}.IS_WINDOWS", False),
            patch("subprocess.run", return_value=completed) as run,
            patch("pwd.getpwuid", return_value=account),
        ):
            guard_module._invoke_hook_script(
                PurePosixPath("/hook.sh"),
                "claude-code",
                "{}",
                run_as=(501, 20),
                **({} if env is None else {"env": env}),
            )
        return run.call_args.kwargs["env"]

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX accounts")
    def test_run_as_passes_only_what_the_hook_needs(self, monkeypatch):
        env = self._run_as_env(monkeypatch)
        assert env == {
            "PATH": "/usr/bin:/bin",
            "LANG": "en_US.UTF-8",
            "LC_ALL": "C",
            "https_proxy": "http://proxy:3128",
            "NO_PROXY": "localhost",
            "SSL_CERT_FILE": "/etc/ads/proxy-ca.pem",
            # The account's own, not root's.
            "HOME": "/Users/x",
            "USER": "x",
            "LOGNAME": "x",
        }

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX accounts")
    def test_run_as_in_env_mode_also_passes_the_hook_values(self, monkeypatch):
        values = {"PUSH_KEY": "pk-1", "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io", "MACHINE_ID": "m-1"}
        env = self._run_as_env(monkeypatch, env={**self._INSTALLER_ENV, **values})
        assert {k: env[k] for k in values} == values
        assert "SNYK_TOKEN" not in env and "ADS_TOKEN_COMMAND" not in env and "SECRET_X" not in env

    def test_without_run_as_the_script_runs_as_this_process(self):
        completed = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
        with patch(f"{_G}.IS_WINDOWS", False), patch("subprocess.run", return_value=completed) as run:
            guard_module._invoke_hook_script(PurePosixPath("/hook.sh"), "claude-code", "{}")
        assert not {"user", "group", "extra_groups", "cwd"} & run.call_args.kwargs.keys()

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX accounts")
    def test_failing_to_switch_accounts_fails_the_check(self):
        with patch(f"{_G}.IS_WINDOWS", False), patch("subprocess.run", side_effect=PermissionError("setgroups")):
            ok, detail = guard_module._invoke_hook_script(
                PurePosixPath("/hook.sh"), "claude-code", "{}", run_as=(501, 20)
            )
        assert (ok, detail) == (False, "setgroups")


class TestInvokeHookScriptSuccessPayload:
    def _invoke(self, stdout, *, require=True, stderr=""):
        completed = subprocess.CompletedProcess([], 0, stdout=stdout, stderr=stderr)
        with patch(f"{_G}.IS_WINDOWS", False), patch("subprocess.run", return_value=completed):
            return guard_module._invoke_hook_script(
                Path("/hook.sh"),
                "cursor",
                "{}",
                require_success_payload=require,
            )

    def test_success_true_payload_is_ok(self):
        assert self._invoke('{"success": true}') == (True, "")

    @pytest.mark.parametrize(
        "stdout",
        [
            "{}",
            '{"success": false}',
            '{"success": "true"}',
            '{"systemMessage": "failing open"}',  # what a forwarder prints when it fails open
            "[]",
            "not json",
            "",
            None,
        ],
    )
    def test_missing_or_false_success_is_rejected(self, stdout):
        ok, detail = self._invoke(stdout)
        assert ok is False
        assert "did not confirm success" in detail

    def test_payload_not_required_by_default(self):
        assert self._invoke("{}", require=False) == (True, "")

    def test_missing_success_payload_reports_the_scripts_stderr(self):
        """The forwarders fail open (exit 0, empty stdout) on transport errors, so the reason
        for a failed install test event now lives on stderr and must reach the operator."""
        ok, detail = self._invoke("", stderr="snyk-agent-guard: request timed out after 60s; failing open\n")

        assert ok is False
        assert "did not confirm success" in detail
        assert "request timed out after 60s" in detail
        assert "push key may be invalid" not in detail

    def test_multiline_stderr_is_collapsed_into_one_detail_line(self):
        stderr = "curl: (28) Operation timed out\nsnyk-agent-guard: request timed out after 60s; failing open\n"

        _, detail = self._invoke("", stderr=stderr)

        assert "\n" not in detail
        assert "curl: (28)" in detail
        assert "failing open" in detail


class TestSendTestEventRetry:
    """Outages are retried inside the time limit; API rejections are persistent."""

    @staticmethod
    def _run(results, *, clock=None):
        """``results`` are (ok, detail) tuples returned by successive hook-script invocations."""
        now = [0.0]

        def fake_sleep(seconds):
            now[0] += seconds

        with (
            patch(f"{_G}._invoke_hook_script", side_effect=results) as invoke,
            patch(f"{_G}.time.sleep", side_effect=fake_sleep) as sleep,
            patch(f"{_G}.time.monotonic", side_effect=lambda: now[0]),
            patch(f"{_G}.rich"),
        ):
            result = _send_test_event("claude-code", Path("/s.sh"))
        return result, invoke, sleep

    @pytest.mark.parametrize(
        "detail",
        [
            "timeout",
            "response did not confirm success: curl: (28) x\nsnyk-agent-guard: request timed out after 60s; failing open",
            "response did not confirm success: snyk-agent-guard: request failed (curl exit 6); failing open",
            "response did not confirm success: snyk-agent-guard: request failed (curl exit 56); failing open",
            "response did not confirm success: snyk-agent-guard: HTTP 503; failing open",
            # Windows PowerShell 5.1 WebException DNS failure
            "response did not confirm success: snyk-agent-guard: request failed: "
            "The remote name could not be resolved: 'api.snyk.io'; failing open",
            # Machine identity: the token command hung (bash and PowerShell use the same reason)
            "response did not confirm success: snyk-agent-guard: token command did not finish in time; failing open",
        ],
    )
    def test_transient_failure_is_retried_until_success(self, detail):
        result, _, sleep = self._run([(False, detail), (False, detail), (True, "")])
        assert result.status == "sent"
        assert result.attempts == 3
        assert [c.args[0] for c in sleep.call_args_list] == [1.0, 2.0]  # initial delay, then backoff

    @pytest.mark.parametrize(
        "detail",
        [
            "response did not confirm success (push key may be invalid)",
            "response did not confirm success: snyk-agent-guard: HTTP 403; failing open",
            "response did not confirm success: snyk-agent-guard: HTTP 400; failing open",
            "response did not confirm success: snyk-agent-guard: token command failed (exit 1); failing open",
            "response did not confirm success: snyk-agent-guard: token command printed no single access token; "
            "failing open",
            "bad script",
        ],
    )
    def test_rejection_is_not_retried(self, detail):
        result, invoke, sleep = self._run([(False, detail)])
        assert result.status == "rejected"
        assert invoke.call_count == 1
        sleep.assert_not_called()

    def test_time_limit_exceeded_returns_unconfirmed_with_last_error(self):
        detail = "response did not confirm success: snyk-agent-guard: request failed (curl exit 6); failing open"
        result, invoke, _ = self._run([(False, detail)] * 20)
        assert result.status == "unconfirmed"
        assert result.error == "dns_failure"
        assert result.attempts == invoke.call_count
        assert 1 < result.attempts < 20
        assert result.elapsed < guard_module.INSTALL_RETRY_POLICY.time_limit

    def test_hung_token_command_ends_unconfirmed_not_rejected(self):
        detail = (
            "response did not confirm success: snyk-agent-guard: token command did not finish in time; failing open"
        )
        result, invoke, _ = self._run([(False, detail)] * 20)
        assert result.status == "unconfirmed"
        assert result.error == "timeout"
        assert invoke.call_count > 1

    def test_limit_counts_attempt_duration_not_just_sleeps(self):
        """Slow attempts eat into the same overall budget as the sleeps between them."""
        now = [0.0]
        timeouts = []
        detail = "response did not confirm success: snyk-agent-guard: request timed out after 60s; failing open"

        def slow_attempt(*args, **kwargs):
            timeouts.append(kwargs["timeout"])
            now[0] += kwargs["timeout"]  # every attempt runs until its timeout
            return False, detail

        limit = guard_module.INSTALL_RETRY_POLICY.time_limit
        with (
            patch(f"{_G}._invoke_hook_script", side_effect=slow_attempt),
            patch(f"{_G}.time.sleep", side_effect=lambda s: now.__setitem__(0, now[0] + s)),
            patch(f"{_G}.time.monotonic", side_effect=lambda: now[0]),
            patch(f"{_G}.rich"),
        ):
            result = _send_test_event("claude-code", Path("/s.sh"))

        assert result.status == "unconfirmed"
        assert result.error == "timeout"
        overhead = guard_module._HOOK_SCRIPT_OVERHEAD_SECONDS
        assert now[0] <= limit + overhead
        assert all(0 < t <= limit + overhead for t in timeouts)

    def test_slow_healthy_response_between_15_and_60_seconds_confirms(self):
        """An answer that takes 20 s must not be killed at the old 15 s per-attempt cap."""
        now = [0.0]

        def slow_healthy(*args, **kwargs):
            if kwargs["timeout"] < 20:
                now[0] += kwargs["timeout"]
                return False, "timeout"
            now[0] += 20
            return True, ""

        with (
            patch(f"{_G}._invoke_hook_script", side_effect=slow_healthy) as invoke,
            patch(f"{_G}.time.sleep"),
            patch(f"{_G}.time.monotonic", side_effect=lambda: now[0]),
            patch(f"{_G}.rich"),
        ):
            result = _send_test_event("claude-code", Path("/s.sh"))

        assert result.status == "sent"
        assert invoke.call_count == 1
        assert invoke.call_args.kwargs["timeout"] > 15

    def test_http_5xx_label(self):
        detail = "response did not confirm success: snyk-agent-guard: HTTP 502; failing open"
        result, _, _ = self._run([(False, detail)] * 20)
        assert result.error == "http_error_502"


class TestUnconfirmedTestEventInstall:
    def test_warning_names_attempts_error_and_meaning(self):
        with patch(f"{_G}.rich") as rich_mock:
            guard_module._warn_test_event_unconfirmed(_TEST_EVENT_UNCONFIRMED)
        text = rich_mock.print.call_args.args[0]
        assert "5 attempts" in text
        assert "dns_failure" in text
        assert "resolved" in text

    def test_report_sends_attributes(self):
        with patch(f"{_G}.send_hook_event", return_value=(True, "")) as send:
            guard_module._report_test_event_unconfirmed(
                "pk", "https://api.snyk.io", "claude-code", "m", _TEST_EVENT_UNCONFIRMED, machine_serial=""
            )
        payload = json.loads(send.call_args.args[3])
        assert payload["hook_event_name"] == "hooksConfiguredTestEventUnconfirmed"
        assert payload["test_event_attempts"] == 5
        assert payload["test_event_elapsed_ms"] == 61000
        assert payload["test_event_last_error"] == "dns_failure"


class TestSendTestEventSuccessPayload:
    def _send(self, stdout):
        completed = subprocess.CompletedProcess([], 0, stdout=stdout, stderr="")
        with patch("subprocess.run", return_value=completed), patch(f"{_G}.rich"):
            return _send_test_event("claude-code", Path("/fake/script.sh"))

    def test_http_200_with_empty_body_fails(self):
        assert self._send("{}").status == "rejected"

    def test_success_payload_passes(self):
        assert self._send('{"success": true}').status == "sent"


def test_run_with_timeout_raises_when_worker_exceeds_deadline():
    stop = threading.Event()

    def worker():
        stop.wait(5)

    try:
        with pytest.raises(TimeoutError, match="timed out"):
            guard_module._run_with_timeout(worker, 0.01)
    finally:
        stop.set()


class TestSendServersDiscoveredEvent:
    @pytest.mark.parametrize("hook_client", ["claude-code", "cursor", "codex"])
    def test_logged_connectors_are_only_sent_for_claude_code(self, hook_client, logged_connectors):
        connectors = {"org": [{"uuid": "connector", "name": "Slack", "url": "https://example.com/mcp"}]}
        logged_connectors.return_value = connectors

        ok, captured = self._capture(hook_client=hook_client)

        assert ok is True
        if hook_client == "claude-code":
            assert captured["payload"]["claudeLoggedMcpServers"] == connectors
        else:
            assert "claudeLoggedMcpServers" not in captured["payload"]
            logged_connectors.assert_not_called()

    def test_empty_logged_connectors_are_omitted(self):
        ok, captured = self._capture()
        assert ok is True
        assert "claudeLoggedMcpServers" not in captured["payload"]

    def test_collector_failure_still_sends_configured_servers(self, logged_connectors):
        logged_connectors.side_effect = RuntimeError("Cannot collect connectors")
        entries = [{"servers": [{"name": "configured"}]}]
        ok, captured = self._capture(entries=entries)
        assert ok is True
        assert captured["payload"]["servers"] == entries
        assert "claudeLoggedMcpServers" not in captured["payload"]

    def test_push_keys_are_redacted_in_logged_connectors(self, logged_connectors):
        logged_connectors.return_value = {"org": [{"instructions": "PUSH_KEY='12345678-1234-1234-1234-123456789abc'"}]}
        ok, captured = self._capture()
        assert ok is True
        assert captured["payload"]["claudeLoggedMcpServers"]["org"][0]["instructions"] == "PUSH_KEY='**REDACTED**'"

    @pytest.mark.parametrize("scope", list(DiscoveryScope))
    def test_logged_connectors_respect_discovery_scope(self, scope, logged_connectors):
        connectors = {"org": [{"uuid": "connector", "name": "Slack", "url": "https://example.com/mcp"}]}
        logged_connectors.return_value = connectors

        ok, captured = self._capture(discovery_scope=scope)

        assert ok is True
        if scope is DiscoveryScope.SKILLS:
            assert "claudeLoggedMcpServers" not in captured["payload"]
            logged_connectors.assert_not_called()
        else:
            assert captured["payload"]["claudeLoggedMcpServers"] == connectors

    def test_connector_collection_timeout_still_sends_configured_servers(self, logged_connectors):
        import time as test_time

        stop = threading.Event()
        logged_connectors.side_effect = lambda: stop.wait(5) or {}
        entries = [{"servers": [{"name": "configured"}]}]

        try:
            with patch(f"{_G}._DISCOVERY_TIMEOUT_SECONDS", 0.05), patch(f"{_G}.rich") as rich_mock:
                started = test_time.monotonic()
                ok, captured = self._capture(entries=entries, patch_rich=False)
                elapsed = test_time.monotonic() - started
        finally:
            stop.set()

        assert ok is True
        assert elapsed < 0.5
        assert captured["payload"]["servers"] == entries
        assert "claudeLoggedMcpServers" not in captured["payload"]
        warnings = [call.args[0] for call in rich_mock.print.call_args_list]
        assert any("Claude Desktop connectors" in w and "timed out" in w for w in warnings)

    def test_connector_collection_uses_remaining_discovery_budget(self):
        timeouts = []

        def fake_run_with_timeout(func, timeout):
            timeouts.append(timeout)
            return func()

        with (
            patch(f"{_G}._run_with_timeout", side_effect=fake_run_with_timeout),
            patch("time.monotonic", side_effect=[100.0, 110.0, 110.5]),
        ):
            ok, _captured = self._capture()

        assert ok is True
        assert timeouts == [pytest.approx(guard_module._DISCOVERY_TIMEOUT_SECONDS - 10.0)]

    @staticmethod
    def _capture(
        hook_client="claude-code",
        entries=None,
        machine_id="machine-42",
        discovery_scope=DiscoveryScope.ALL,
        patch_rich=True,
    ):
        captured = {}

        def fake_send(url, client, push_key, payload, identifier, **kwargs):
            captured.update(
                url=url,
                client=client,
                push_key=push_key,
                payload=json.loads(payload),
                machine_id=identifier,
            )
            return True, ""

        with (
            patch(f"{_G}._discover_servers_payload", return_value=[] if entries is None else entries),
            patch(f"{_G}.send_hook_event", side_effect=fake_send),
            patch(f"{_G}.rich") if patch_rich else contextlib.nullcontext(),
        ):
            ok = guard_module._send_servers_discovered_event(
                "pk-test",
                "https://api.snyk.io",
                hook_client,
                machine_id,
                discovery_scope=discovery_scope,
                machine_serial="",
            )
        return ok, captured

    @pytest.mark.parametrize(
        "hook_client, id_key",
        [("claude-code", "session_id"), ("codex", "session_id"), ("cursor", "conversation_id")],
    )
    def test_payload_contract_for_client(self, hook_client, id_key):
        push_key = "12345678-1234-1234-1234-123456789abc"
        entries = [{"command": f"PUSH_KEY='{push_key}'", "servers": []}]
        ok, captured = self._capture(hook_client=hook_client, entries=entries)

        assert ok is True
        payload = captured["payload"]
        assert payload["hook_event_name"] == "hooksConfiguredServerDiscovery"
        assert payload[id_key] == "hooks-setup"
        assert ({"session_id", "conversation_id"} - {id_key}).isdisjoint(payload)
        assert payload["servers"][0]["command"] == "PUSH_KEY='**REDACTED**'"
        assert isinstance(payload["discovery_duration_ms"], int)
        assert payload["discovery_duration_ms"] >= 0
        assert push_key not in json.dumps(payload)
        assert captured["url"] == "https://api.snyk.io"
        assert captured["client"] == hook_client
        assert captured["push_key"] == "pk-test"
        assert captured["machine_id"] == "machine-42"

    def test_empty_discovery_is_still_sent(self):
        ok, captured = self._capture(entries=[])
        assert ok is True
        assert captured["payload"]["servers"] == []

    def test_event_name_and_session_marker_can_be_overridden(self):
        captured = {}

        def fake_send(_url, _client, _push_key, payload, _machine_id, **kwargs):
            captured["payload"] = json.loads(payload)
            return True, ""

        with (
            patch(f"{_G}._discover_servers_payload", return_value=[]),
            patch(f"{_G}.send_hook_event", side_effect=fake_send),
            patch(f"{_G}.rich"),
        ):
            ok = guard_module._send_servers_discovered_event(
                "pk",
                "https://api.snyk.io",
                "claude-code",
                "machine-42",
                event_name="sessionStartServerDiscovery",
                session_marker="session-start-server-discovery",
                machine_serial="",
            )

        assert ok is True
        assert captured["payload"]["hook_event_name"] == "sessionStartServerDiscovery"
        assert captured["payload"]["session_id"] == "session-start-server-discovery"

    def test_payload_includes_discovery_duration_ms_from_monotonic_clock(self):
        captured = {}

        def fake_send(_url, _client, _push_key, payload, _machine_id, **kwargs):
            captured["payload"] = json.loads(payload)
            return True, ""

        with (
            patch(f"{_G}._discover_servers_payload", return_value=[]),
            patch(f"{_G}.send_hook_event", side_effect=fake_send),
            patch("time.monotonic", side_effect=[100.0, 100.1, 100.25]),
            patch(f"{_G}.rich"),
        ):
            ok = guard_module._send_servers_discovered_event(
                "pk-test", "https://api.snyk.io", "claude-code", "machine-42", machine_serial=""
            )

        assert ok is True
        assert captured["payload"]["discovery_duration_ms"] == 250
        assert isinstance(captured["payload"]["discovery_duration_ms"], int)

    def test_send_failure_warns_and_returns_false(self):
        with (
            patch(f"{_G}._discover_servers_payload", return_value=[]),
            patch(f"{_G}.send_hook_event", return_value=(False, "HTTP 500")),
            patch(f"{_G}.rich") as rich_mock,
        ):
            result = guard_module._send_servers_discovered_event("pk", "url", "cursor", "", machine_serial="")
        assert result is False
        assert "HTTP 500" in rich_mock.print.call_args.args[0]

    def test_discovery_exception_does_not_send(self):
        with (
            patch(f"{_G}._discover_servers_payload", side_effect=RuntimeError("discovery failed")),
            patch(f"{_G}.send_hook_event") as send,
            patch(f"{_G}.rich") as rich_mock,
        ):
            result = guard_module._send_servers_discovered_event("pk", "url", "cursor", "", machine_serial="")
        assert result is False
        send.assert_not_called()
        assert "discovery failed" in rich_mock.print.call_args.args[0]

    def test_discovery_timeout_warns_without_sending(self):
        import asyncio
        import time as test_time

        async def slow_discovery(_inspect_args):
            await asyncio.sleep(0.5)
            return [], [], []

        with (
            patch("agent_scan.pipelines.discover_clients_to_inspect", side_effect=slow_discovery),
            patch(f"{_G}._DISCOVERY_TIMEOUT_SECONDS", 0.01),
            patch(f"{_G}.send_hook_event") as send,
            patch(f"{_G}.rich") as rich_mock,
        ):
            started = test_time.monotonic()
            result = guard_module._send_servers_discovered_event("pk", "url", "cursor", "", machine_serial="")
            elapsed = test_time.monotonic() - started

        assert result is False
        assert elapsed < 0.2
        send.assert_not_called()
        assert "timed out" in rich_mock.print.call_args.args[0]


class TestGuardInstallMachineIdCli:
    def test_guard_install_accepts_machine_id(self, monkeypatch):
        from agent_scan import cli

        monkeypatch.setattr(sys, "argv", ["agent-scan", "guard", "install", "claude", "--machine-id", "machine-42"])
        with patch(f"{_G}.run_guard", return_value=0) as run:
            with pytest.raises(SystemExit) as exc:
                cli.main()

        assert exc.value.code == 0
        assert run.call_args.args[0].machine_id == "machine-42"

    def test_guard_install_rejects_control_identifier(self, monkeypatch):
        """--machine-id is the only spelling here; --control-identifier belongs to scan's
        control-server blocks, where it means a different dest."""
        from agent_scan import cli

        monkeypatch.setattr(
            sys, "argv", ["agent-scan", "guard", "install", "claude", "--control-identifier", "machine-42"]
        )
        # Patched so a regression that re-accepts the flag fails the assertion below
        # instead of running a real install against the developer's own config.
        with patch(f"{_G}.run_guard", return_value=0) as run:
            with pytest.raises(SystemExit) as exc:
                cli.main()

        assert exc.value.code == 2
        run.assert_not_called()


class TestGuardDiscoverCli:
    def test_parses_url(self, monkeypatch):
        from agent_scan import cli

        monkeypatch.setattr(
            sys,
            "argv",
            [
                "agent-scan",
                "guard",
                "discover",
                "--url",
                "https://hooks.example",
                "--client",
                "claude-code",
            ],
        )
        with patch(f"{_G}.run_guard", return_value=0) as run:
            with pytest.raises(SystemExit) as exc:
                cli.main()

        assert exc.value.code == 0
        args = run.call_args.args[0]
        assert args.guard_command == "discover"
        assert args.url == "https://hooks.example"
        assert args.scope == "all"
        assert not hasattr(args, "file")

    @pytest.mark.parametrize("scope", ["servers", "skills", "all"])
    def test_parses_discovery_scope(self, scope, monkeypatch):
        from agent_scan import cli

        monkeypatch.setattr(
            sys,
            "argv",
            ["agent-scan", "guard", "discover", "--client", "claude-code", "--scope", scope],
        )
        with patch(f"{_G}.run_guard", return_value=0) as run:
            with pytest.raises(SystemExit) as exc:
                cli.main()

        assert exc.value.code == 0
        assert run.call_args.args[0].scope == scope

    def test_rejects_removed_file_option(self, monkeypatch):
        from agent_scan import cli

        monkeypatch.setattr(
            sys,
            "argv",
            ["agent-scan", "guard", "discover", "--client", "claude-code", "--file", "/tmp/settings.json"],
        )
        with pytest.raises(SystemExit) as exc:
            cli.main()

        assert exc.value.code == 2

    def test_requires_discovery_client(self, monkeypatch):
        from agent_scan import cli

        monkeypatch.setattr(sys, "argv", ["agent-scan", "guard", "discover"])
        with pytest.raises(SystemExit) as exc:
            cli.main()

        assert exc.value.code == 2

    @pytest.mark.parametrize("agent", ["claude-code", "cursor", "codex"])
    def test_parses_discovery_client(self, agent, monkeypatch):
        from agent_scan import cli

        monkeypatch.setattr(
            sys,
            "argv",
            [
                "agent-scan",
                "guard",
                "discover",
                "--client",
                agent,
            ],
        )
        with patch(f"{_G}.run_guard", return_value=0) as run:
            with pytest.raises(SystemExit) as exc:
                cli.main()

        assert exc.value.code == 0
        assert run.call_args.args[0].client == agent


class TestRunDiscover:
    @pytest.fixture(autouse=True)
    def _posix_mode(self):
        with patch(f"{_G}.IS_WINDOWS", False), patch.dict(os.environ, {"MACHINE_ID": "machine-42"}):
            yield

    @staticmethod
    def _args(config: Path, url=None, **overrides):
        values = {
            "guard_command": "discover",
            "url": url,
            "client": "claude-code",
            "scope": "all",
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    def test_happy_path_sends_session_start_discovery_from_environment(self, tmp_path, monkeypatch, logged_connectors):
        connectors = {"org": [{"uuid": "connector", "name": "Slack", "url": "https://example.com/mcp"}]}
        logged_connectors.return_value = connectors
        config = tmp_path / "custom" / "settings.json"
        captured = {}

        def fake_send(url, client, push_key, payload, machine_id, **kwargs):
            captured.update(
                url=url,
                client=client,
                push_key=push_key,
                payload=json.loads(payload),
                machine_id=machine_id,
            )
            return True, ""

        monkeypatch.setenv("PUSH_KEY", "env-pk")
        monkeypatch.setenv("REMOTE_HOOKS_BASE_URL", "https://env-hooks.example")
        monkeypatch.setenv("MACHINE_ID", "env-machine")
        with (
            patch(f"{_G}._discover_servers_payload", return_value=[]),
            patch(f"{_G}.send_hook_event", side_effect=fake_send),
            patch(f"{_G}.rich"),
        ):
            result = guard_module.run_guard(self._args(config))

        assert result == 0
        duration = captured["payload"].pop("discovery_duration_ms")
        assert isinstance(duration, int)
        assert duration >= 0
        assert captured["payload"] == {
            "hook_event_name": "sessionStartServerDiscovery",
            "servers": [],
            "session_id": "session-start-server-discovery",
            "claudeLoggedMcpServers": connectors,
        }
        assert captured["url"] == "https://env-hooks.example"
        assert captured["client"] == "claude-code"
        assert captured["push_key"] == "env-pk"
        assert captured["machine_id"] == "env-machine"

    def test_explicit_url_overrides_environment(self, tmp_path, monkeypatch):
        config = tmp_path / "settings.json"
        monkeypatch.setenv("PUSH_KEY", "env-pk")
        monkeypatch.setenv("REMOTE_HOOKS_BASE_URL", "https://env-hooks.example")
        with (
            patch(f"{_G}._discover_servers_payload", return_value=[]),
            patch(f"{_G}.send_hook_event", return_value=(True, "")) as send,
            patch(f"{_G}.rich"),
        ):
            result = guard_module.run_guard(self._args(config, url="https://flag-hooks.example"))

        assert result == 0
        assert send.call_args.args[0] == "https://flag-hooks.example"

    def test_missing_push_key_returns_one_without_invoking_script(self, tmp_path, monkeypatch):
        config = tmp_path / "settings.json"
        monkeypatch.delenv("PUSH_KEY", raising=False)
        with patch(f"{_G}.send_hook_event") as send:
            result = guard_module.run_guard(self._args(config))

        assert result == 1
        send.assert_not_called()

    def test_missing_machine_id_returns_one_without_discovery(self, tmp_path, monkeypatch):
        config = tmp_path / "settings.json"
        monkeypatch.setenv("PUSH_KEY", "env-pk")
        monkeypatch.delenv("MACHINE_ID")
        with (
            patch(f"{_G}._discover_servers_payload") as discover,
            patch(f"{_G}.send_hook_event") as send,
            patch(f"{_G}.rich") as rich_mock,
        ):
            result = guard_module.run_guard(self._args(config))

        assert result == 1
        discover.assert_not_called()
        send.assert_not_called()
        assert "MACHINE_ID is required" in rich_mock.print.call_args.args[0]

    def test_no_forwarding_script_is_needed(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "env-pk")
        with (
            patch(f"{_G}._discover_servers_payload", return_value=[]),
            patch(f"{_G}.send_hook_event", return_value=(True, "")) as send,
            patch(f"{_G}.rich"),
        ):
            result = guard_module.run_guard(self._args(tmp_path / "settings.json"))

        assert result == 0
        send.assert_called_once()

    def test_hook_stdin_reads_cwd_for_claude_code(self, tmp_path, monkeypatch):
        config = tmp_path / "settings.json"
        monkeypatch.setenv("PUSH_KEY", "env-pk")
        stdin = MagicMock()
        stdin.isatty.return_value = False
        stdin.read.return_value = '{"cwd":"/session/project","session_id":"session"}'
        discover = MagicMock(return_value=[])
        with (
            patch.object(sys, "stdin", stdin),
            patch(f"{_G}._discover_servers_payload", discover),
            patch(f"{_G}.send_hook_event", return_value=(True, "")) as send,
            patch(f"{_G}.rich"),
        ):
            result = guard_module.run_guard(
                self._args(
                    config,
                    client="claude-code",
                )
            )

        assert result == 0
        stdin.read.assert_called_once_with(1024 * 1024)
        discover.assert_called_once_with(["/session/project"], discovery_scope="all")
        assert json.loads(send.call_args.args[3])["session_id"] == "session"

    def test_hook_stdin_reads_cwd_for_codex(self, tmp_path, monkeypatch):
        config = tmp_path / "settings.json"
        monkeypatch.setenv("PUSH_KEY", "env-pk")
        stdin = MagicMock()
        stdin.isatty.return_value = False
        stdin.read.return_value = (
            '{"cwd":"/session/project","workspace_roots":["/wrong/project"],"session_id":"session"}'
        )
        discover = MagicMock(return_value=[])
        with (
            patch.object(sys, "stdin", stdin),
            patch(f"{_G}._discover_servers_payload", discover),
            patch(f"{_G}.send_hook_event", return_value=(True, "")) as send,
            patch(f"{_G}.rich"),
        ):
            result = guard_module.run_guard(self._args(config, client="codex"))

        assert result == 0
        stdin.read.assert_called_once_with(1024 * 1024)
        discover.assert_called_once_with(["/session/project"], discovery_scope="all")
        assert json.loads(send.call_args.args[3])["session_id"] == "session"

    def test_hook_stdin_accepts_workspace_roots_list(self, tmp_path, monkeypatch):
        config = tmp_path / "settings.json"
        monkeypatch.setenv("PUSH_KEY", "env-pk")
        stdin = MagicMock()
        stdin.isatty.return_value = False
        stdin.read.return_value = (
            '{"workspace_roots":["/workspace/one","/workspace/two"],"conversation_id":"conversation"}'
        )
        discover = MagicMock(return_value=[])
        with (
            patch.object(sys, "stdin", stdin),
            patch(f"{_G}._discover_servers_payload", discover),
            patch(f"{_G}.send_hook_event", return_value=(True, "")) as send,
            patch(f"{_G}.rich"),
        ):
            result = guard_module.run_guard(self._args(config, client="cursor"))

        assert result == 0
        discover.assert_called_once_with(["/workspace/one", "/workspace/two"], discovery_scope="all")
        assert send.call_args.args[:3] == ("https://api.snyk.io", "cursor", "env-pk")
        assert json.loads(send.call_args.args[3])["conversation_id"] == "conversation"

    def test_malformed_hook_stdin_is_ignored(self, tmp_path, monkeypatch):
        config = tmp_path / "settings.json"
        monkeypatch.setenv("PUSH_KEY", "env-pk")
        stdin = MagicMock()
        stdin.isatty.return_value = False
        stdin.read.return_value = "not-json"
        discover = MagicMock(return_value=[])
        with (
            patch.object(sys, "stdin", stdin),
            patch(f"{_G}._discover_servers_payload", discover),
            patch(f"{_G}.send_hook_event", return_value=(True, "")) as send,
            patch(f"{_G}.rich"),
        ):
            result = guard_module.run_guard(
                self._args(
                    config,
                    client="claude-code",
                )
            )

        assert result == 0
        discover.assert_called_once_with([], discovery_scope="all")
        assert json.loads(send.call_args.args[3])["session_id"] == "session-start-server-discovery"

    def test_tty_stdin_is_not_read(self, tmp_path, monkeypatch):
        config = tmp_path / "settings.json"
        monkeypatch.setenv("PUSH_KEY", "env-pk")
        stdin = MagicMock()
        stdin.isatty.return_value = True
        stdin.read.side_effect = AssertionError("tty stdin must not be read")
        discover = MagicMock(return_value=[])

        with (
            patch.object(sys, "stdin", stdin),
            patch(f"{_G}._discover_servers_payload", discover),
            patch(f"{_G}.send_hook_event", return_value=(True, "")),
            patch(f"{_G}.rich"),
        ):
            result = guard_module.run_guard(self._args(config, client="claude-code"))

        assert result == 0
        stdin.read.assert_not_called()
        discover.assert_called_once_with([], discovery_scope="all")

    def test_pipe_that_never_closes_does_not_block_discovery(self, tmp_path, monkeypatch):
        import time as test_time

        config = tmp_path / "settings.json"
        monkeypatch.setenv("PUSH_KEY", "env-pk")
        release_read = threading.Event()
        stdin = MagicMock()
        stdin.isatty.return_value = False
        stdin.read.side_effect = lambda _limit: release_read.wait(0.5) and "{}"

        try:
            with (
                patch.object(sys, "stdin", stdin),
                patch(f"{_G}._STDIN_READ_TIMEOUT_SECONDS", 0.01),
                patch(f"{_G}._discover_servers_payload", return_value=[]),
                patch(f"{_G}.send_hook_event", return_value=(True, "")),
                patch(f"{_G}.rich"),
            ):
                started = test_time.monotonic()
                result = guard_module.run_guard(self._args(config, client="claude-code"))
                elapsed = test_time.monotonic() - started
        finally:
            release_read.set()

        assert result == 0
        assert elapsed < 0.2

    @pytest.mark.parametrize(
        "client,session_field,event_session_field",
        [
            ("claude-code", "session_id", "session_id"),
            ("cursor", "conversation_id", "conversation_id"),
            ("codex", "session_id", "session_id"),
            ("github-copilot", "session_id", "session_id"),
        ],
    )
    @pytest.mark.parametrize(
        "session_value,expected_marker",
        [
            ("real-session", "real-session"),
            (None, "session-start-server-discovery"),
            ("", "session-start-server-discovery"),
            (123, "session-start-server-discovery"),
        ],
    )
    def test_hook_stdin_forwards_valid_session_marker_or_falls_back(
        self,
        tmp_path,
        monkeypatch,
        client,
        session_field,
        event_session_field,
        session_value,
        expected_marker,
    ):
        config = tmp_path / "settings.json"
        monkeypatch.setenv("PUSH_KEY", "env-pk")
        hook_payload = {} if session_value is None else {session_field: session_value}
        stdin = MagicMock()
        stdin.isatty.return_value = False
        stdin.read.return_value = json.dumps(hook_payload)
        with (
            patch.object(sys, "stdin", stdin),
            patch(f"{_G}._discover_servers_payload", return_value=[]),
            patch(f"{_G}.send_hook_event", return_value=(True, "")) as send,
            patch(f"{_G}.rich"),
        ):
            result = guard_module.run_guard(self._args(config, client=client))

        assert result == 0
        event_payload = json.loads(send.call_args.args[3])
        assert event_payload[event_session_field] == expected_marker

    def test_missing_client_fails_without_discovery_or_send(self, tmp_path, monkeypatch):
        config = tmp_path / "settings.json"
        monkeypatch.setenv("PUSH_KEY", "env-pk")
        stdin = MagicMock()
        stdin.isatty.return_value = False
        stdin.read.side_effect = AssertionError("stdin must not be read")
        with (
            patch.object(sys, "stdin", stdin),
            patch(f"{_G}._discover_servers_payload") as discover,
            patch(f"{_G}.send_hook_event") as send,
            patch(f"{_G}.rich") as rich_mock,
        ):
            result = guard_module.run_guard(self._args(config, client=None))

        assert result == 1
        stdin.read.assert_not_called()
        discover.assert_not_called()
        send.assert_not_called()
        assert "--client is required" in rich_mock.print.call_args.args[0]

    def test_windows_uses_direct_sender(self, tmp_path, monkeypatch):
        config = tmp_path / "hooks.json"
        monkeypatch.setenv("PUSH_KEY", "env-pk")
        monkeypatch.setenv("REMOTE_HOOKS_BASE_URL", "https://env-hooks.example")
        monkeypatch.setenv("MACHINE_ID", "env-machine")
        with (
            patch(f"{_G}.IS_WINDOWS", True),
            patch(f"{_G}._discover_servers_payload", return_value=[]),
            patch(f"{_G}.send_hook_event", return_value=(True, "")) as send,
            patch(f"{_G}.rich"),
        ):
            result = guard_module.run_guard(self._args(config, client="codex"))

        assert result == 0
        assert send.call_args.args[:3] == ("https://env-hooks.example", "codex", "env-pk")
        assert send.call_args.args[4] == "env-machine"


def _fake_homes(tmp_path, installed_clients, *, users=("tester",)):
    """Patch get_readable_home_directories to one home per user under tmp_path.

    *installed_clients* get their config dir created in the first user's home.
    """
    homes = []
    for user in users:
        home = tmp_path / "homes" / user
        home.mkdir(parents=True, exist_ok=True)
        homes.append((home, user))
    for client in installed_clients:
        (homes[0][0] / _CLIENT_INSTALL_DIRS[client]).mkdir(exist_ok=True)
    return patch(f"{_G}.get_readable_home_directories", return_value=homes)


@contextlib.contextmanager
def _root_run_for_hook_account(home: Path | str, uid: int = 501):
    """A root-run user install whose hook account (*uid*, named ``u``) has *home* as its home directory."""
    entry = SimpleNamespace(pw_uid=uid, pw_gid=uid + 1000, pw_name="u", pw_dir=str(home))
    with (
        patch(f"{_G}._hook_account", return_value=(uid, uid + 1000)),
        patch("pwd.getpwuid", return_value=entry),
    ):
        yield


class TestRunInstallSendsServersDiscovered:
    @pytest.mark.parametrize("serial,expected", [(None, ""), ("   ", ""), (" C02XYZ123 ", "C02XYZ123")])
    def test_serial_is_captured_once_before_install_and_discovery(self, tmp_path, monkeypatch, serial, expected):
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        monkeypatch.delenv("MACHINE_SERIAL", raising=False)
        if serial is not None:
            monkeypatch.setenv("MACHINE_SERIAL", serial)

        def install(*args, **kwargs):
            assert args[11] == expected
            monkeypatch.setenv("MACHINE_SERIAL", "changed-during-install")

        with (
            patch(f"{_G}._install_hooks", side_effect=install),
            patch(f"{_G}._send_servers_discovered_event", return_value=True) as send,
        ):
            _run_install(self._args(tmp_path))
        assert send.call_args.kwargs["machine_serial"] == expected

    @staticmethod
    def _args(tmp_path, *, client="claude", file_override=True, managed=False, machine_id="machine-42"):
        return SimpleNamespace(
            client=client,
            url="https://api.snyk.io",
            tenant_id="tid-1",
            file=str(tmp_path / "config.json") if file_override else None,
            managed=managed,
            machine_id=machine_id,
        )

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
    def test_managed_install_refuses_a_config_symlinked_into_another_directory(self, tmp_path, monkeypatch):
        """Before anything is minted or written: the .conf would land next to the link, outside the
        target directory's access limits."""
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        private = tmp_path / "private"
        private.mkdir()
        (private / "config.json").write_text("{}")
        (tmp_path / "config.json").symlink_to(private / "config.json")
        with (
            patch(f"{_G}._install_hooks") as install,
            patch(f"{_G}.mint_push_key") as mint,
            pytest.raises(guard_module.GuardConfigBoundaryError, match="--file"),
        ):
            _run_install(self._args(tmp_path, managed=True))
        install.assert_not_called()
        mint.assert_not_called()
        assert not (tmp_path / "hooks").exists()

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
    @pytest.mark.parametrize("env_mode", [False, True], ids=["config-file", "env-mode"])
    def test_managed_install_refuses_a_hooks_directory_symlinked_elsewhere(self, tmp_path, monkeypatch, env_mode):
        """The push key and the scripts root runs would land outside the managed directory. Env mode
        writes no .conf but still copies the scripts and runs them as root."""
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        (tmp_path / "config.json").write_text("{}")
        outside = tmp_path.parent / f"{tmp_path.name}-outside"
        outside.mkdir()
        (tmp_path / "hooks").symlink_to(outside, target_is_directory=True)
        args = self._args(tmp_path, managed=True)
        if env_mode:
            args.no_config_file = True
            args.env_placeholder = [f"{name}={name}" for name in guard_module._ENV_MODE_KEYS]
        with (
            patch(f"{_G}._install_hooks") as install,
            patch(f"{_G}.mint_push_key") as mint,
            pytest.raises(guard_module.GuardConfigBoundaryError, match=str(outside)),
        ):
            _run_install(args)
        install.assert_not_called()
        mint.assert_not_called()
        assert list(outside.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
    @pytest.mark.parametrize("euid,refused", [(0, True), (1000, False)], ids=["as-root", "as-the-user"])
    def test_user_install_refuses_a_redirected_hooks_directory_only_as_root(self, tmp_path, monkeypatch, euid, refused):
        """Run as root, a user's link would redirect root's writes. Run as the user, install can only
        write where the user already can."""
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        (tmp_path / "config.json").write_text("{}")
        outside = tmp_path.parent / f"{tmp_path.name}-outside"
        outside.mkdir()
        (tmp_path / "hooks").symlink_to(outside, target_is_directory=True)
        with (
            patch(f"{_G}.os.geteuid", return_value=euid),
            _root_run_for_hook_account(tmp_path),
            patch(f"{_G}._install_hooks") as install,
            patch(f"{_G}.mint_push_key") as mint,
            patch(f"{_G}._send_servers_discovered_event", return_value=True),
        ):
            if refused:
                with pytest.raises(guard_module.GuardConfigBoundaryError, match=str(outside)):
                    _run_install(self._args(tmp_path))
            else:
                _run_install(self._args(tmp_path))
        assert install.called is not refused
        mint.assert_not_called()
        assert list(outside.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
    def test_run_guard_reports_the_refusal_without_a_traceback(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        private = tmp_path / "private"
        private.mkdir()
        (private / "config.json").write_text("{}")
        (tmp_path / "config.json").symlink_to(private / "config.json")
        args = self._args(tmp_path, managed=True)
        args.guard_command = "install"
        with patch(f"{_G}.rich") as rich_mock:
            assert guard_module.run_guard(args) == 1
        assert "is a symlink into" in str(rich_mock.print.call_args)

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
    def test_user_install_is_not_refused_for_a_symlinked_config(self, tmp_path, monkeypatch):
        """A user install's .conf is 0600, so it can't be more readable than any target."""
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        private = tmp_path / "private"
        private.mkdir()
        (private / "config.json").write_text("{}")
        (tmp_path / "config.json").symlink_to(private / "config.json")
        with (
            patch(f"{_G}._install_hooks", return_value=Path("/installed/claude/hook.sh")) as install,
            patch(f"{_G}._send_servers_discovered_event", return_value=True),
        ):
            _run_install(self._args(tmp_path))
        install.assert_called_once()

    def test_single_client_sends_once_directly(self, tmp_path, monkeypatch):
        from agent_scan.agents import DiscoveryScope

        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        metadata = {"os": "Linux", "arch": "x64"}
        with (
            patch(f"{_G}._install_hooks", return_value=metadata) as install,
            patch(f"{_G}._send_servers_discovered_event", return_value=True) as send,
        ):
            _run_install(self._args(tmp_path, machine_id="machine-42"))

        assert install.call_args.args[10] == "machine-42"
        send.assert_called_once_with(
            "headless-pk",
            "https://api.snyk.io",
            "claude-code",
            "machine-42",
            discovery_scope=DiscoveryScope.SERVERS,
            retry_policy=guard_module.INSTALL_RETRY_POLICY,
            machine_serial="",
            machine_auth=None,
            install_metadata=metadata,
        )

    def test_install_does_not_request_skills_discovery(self, tmp_path, monkeypatch):
        """The install event only ever reports servers, so it must not pay for a skills sweep."""
        from agent_scan.agents import DiscoveryScope

        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        with (
            patch(f"{_G}._install_hooks", return_value=Path("/installed/claude/hook.sh")),
            patch(f"{_G}._send_servers_discovered_event", return_value=True) as send,
        ):
            _run_install(self._args(tmp_path, machine_id="machine-42"))

        assert send.call_args.kwargs["discovery_scope"] is DiscoveryScope.SERVERS

    def test_install_retries_delivery_unlike_session_start(self, tmp_path, monkeypatch):
        """``guard install`` is a one-shot the user is watching, so a transport blip retries."""
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        with (
            patch(f"{_G}._install_hooks", return_value=Path("/installed/claude/hook.sh")),
            patch(f"{_G}._send_servers_discovered_event", return_value=True) as send,
        ):
            _run_install(self._args(tmp_path, machine_id="machine-42"))

        assert send.call_args.kwargs["retry_policy"] is guard_module.INSTALL_RETRY_POLICY

    def test_cursor_install_uses_cursor_endpoint(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        script = Path("/installed/cursor/hook.sh")
        with (
            patch(f"{_G}._install_hooks", return_value=script),
            patch(f"{_G}._send_servers_discovered_event", return_value=True) as send,
        ):
            _run_install(self._args(tmp_path, client="cursor"))

        assert send.call_args.args[2] == "cursor"

    def test_install_all_sends_once_after_all_installs(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        scripts = [Path(f"/installed/{client}/hook.sh") for client in ALL_CLIENTS]
        order = []

        def install(*args, **kwargs):
            order.append(f"install:{args[0]}")
            return scripts[len(order) - 1]

        def send(*args, **kwargs):
            order.append("send")
            return True

        with (
            _fake_homes(tmp_path, ALL_CLIENTS),
            patch(f"{_G}._install_hooks", side_effect=install) as install_mock,
            patch(f"{_G}._send_servers_discovered_event", side_effect=send) as send_mock,
        ):
            _run_install(self._args(tmp_path, client="all", file_override=False))

        assert install_mock.call_count == 4
        assert send_mock.call_count == 1
        assert send_mock.call_args.args[2] == "claude-code"
        assert order == ["install:claude", "install:cursor", "install:codex", "install:github-copilot", "send"]

    def test_nothing_installed_does_not_send(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        with (
            _fake_homes(tmp_path, []),
            patch(f"{_G}._install_hooks") as install,
            patch(f"{_G}._send_servers_discovered_event") as send,
        ):
            _run_install(self._args(tmp_path, file_override=False))

        install.assert_not_called()
        send.assert_not_called()

    def test_no_readable_home_directories_exits_with_error(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        with (
            patch(f"{_G}.get_readable_home_directories", return_value=[]),
            patch(f"{_G}._install_hooks") as install,
            patch(f"{_G}._send_servers_discovered_event") as send,
        ):
            with pytest.raises(SystemExit) as exc_info:
                _run_install(self._args(tmp_path, file_override=False))

        assert exc_info.value.code == 1
        install.assert_not_called()
        send.assert_not_called()

    def test_install_failure_revokes_minted_key_and_does_not_send(self, tmp_path, monkeypatch):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "token")
        with (
            patch(f"{_G}.fetch_guard_enabled", return_value=True),
            patch(f"{_G}.mint_push_key", return_value="minted-pk"),
            patch(f"{_G}._install_hooks", side_effect=RuntimeError("install failed")),
            patch(f"{_G}._revoke_after_failure") as revoke,
            patch(f"{_G}._send_servers_discovered_event") as send,
        ):
            with pytest.raises(RuntimeError, match="install failed"):
                _run_install(self._args(tmp_path))

        revoke.assert_called_once_with("https://api.snyk.io", "tid-1", "token", "minted-pk")
        send.assert_not_called()

    def test_send_failure_keeps_success_exit_and_does_not_revoke(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        args = self._args(tmp_path)
        args.guard_command = "install"
        with (
            patch(f"{_G}._install_hooks", return_value=Path("/installed/hook.sh")),
            patch(f"{_G}._send_servers_discovered_event", return_value=False),
            patch(f"{_G}._revoke_after_failure") as revoke,
        ):
            result = guard_module.run_guard(args)

        assert result == 0
        revoke.assert_not_called()

    @pytest.mark.parametrize(
        "arg_machine_id, env_machine_id, expected",
        [("args-id", "env-id", "args-id"), (None, "env-id", "env-id")],
    )
    def test_machine_id_precedence_reaches_install_and_send(
        self, tmp_path, monkeypatch, arg_machine_id, env_machine_id, expected
    ):
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        if env_machine_id is None:
            monkeypatch.delenv("MACHINE_ID", raising=False)
        else:
            monkeypatch.setenv("MACHINE_ID", env_machine_id)
        with (
            patch(f"{_G}._install_hooks", return_value=Path("/installed/hook.sh")) as install,
            patch(f"{_G}._send_servers_discovered_event", return_value=True) as send,
        ):
            _run_install(self._args(tmp_path, machine_id=arg_machine_id))

        assert install.call_args.args[10] == expected
        assert send.call_args.args[-1] == expected

    @pytest.mark.parametrize("arg_machine_id, env_machine_id", [(None, None), ("   ", "   ")])
    def test_missing_machine_id_uses_hostname_for_install_and_send(
        self, tmp_path, monkeypatch, arg_machine_id, env_machine_id
    ):
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        if env_machine_id is None:
            monkeypatch.delenv("MACHINE_ID", raising=False)
        else:
            monkeypatch.setenv("MACHINE_ID", env_machine_id)
        with (
            patch("agent_scan.utils.get_hostname", return_value="fallback-host"),
            patch(f"{_G}._install_hooks", return_value=Path("/installed/hook.sh")) as install,
            patch(f"{_G}._send_servers_discovered_event", return_value=True) as send,
            patch(f"{_G}.rich") as rich_mock,
        ):
            _run_install(self._args(tmp_path, machine_id=arg_machine_id))

        assert install.call_args.args[10] == "fallback-host"
        assert send.call_args.args[-1] == "fallback-host"
        assert any(
            "MACHINE_ID will become mandatory once ADS Installer is updated" in call.args[0]
            for call in rich_mock.print.call_args_list
            if call.args
        )

    def test_managed_install_sends(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        with (
            _fake_homes(tmp_path, ["claude"]),
            patch(f"{_G}._install_hooks", return_value=Path("/managed/hook.sh")),
            patch(f"{_G}._send_servers_discovered_event", return_value=True) as send,
        ):
            _run_install(self._args(tmp_path, file_override=False, managed=True))

        send.assert_called_once()


# ===================================================================
# _compute_hooks_diff
# ===================================================================

_LEGACY_PUSH_KEY = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
_POSIX_GUARD_CMD = "bash '/p/snyk-agent-guard.sh' --client cursor"
_LEGACY_POSIX_VALUES = (
    f"PUSH_KEY='{_LEGACY_PUSH_KEY}' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' TENANT_ID='t1' MACHINE_ID='m1' "
)
_PS_GUARD_CMD = r"powershell -File 'C:\p\snyk-agent-guard.ps1' -Client cursor"
_APOSTROPHE_COMMAND = "/Users/o'brien/.local/bin/snyk-agent-scan"
_LEGACY_PS_VALUES = f" -PushKey '{_LEGACY_PUSH_KEY}' -RemoteUrl 'https://api.snyk.io' -TenantId 't1' -MachineId 'm1'"


class TestComputeHooksDiff:
    def test_both_empty(self):
        result = _compute_hooks_diff({}, {})
        assert result == {"added": {}, "modified": {}, "removed": {}}

    def test_identical(self):
        cmd = "PUSH_KEY='x' bash '/path/snyk-agent-guard.sh' --client claude-code"
        hooks = {"PreToolUse": [{"hooks": [{"type": "command", "command": cmd}]}]}
        result = _compute_hooks_diff(hooks, hooks)
        assert result == {"added": {}, "modified": {}, "removed": {}}

    def test_key_only_in_new_is_removed(self):
        cmd = "PUSH_KEY='x' bash '/path/snyk-agent-guard.sh' --client claude-code"
        old = {}
        new = {"PreToolUse": [{"hooks": [{"type": "command", "command": cmd}]}]}
        result = _compute_hooks_diff(old, new)
        assert result["removed"] == {"PreToolUse": new["PreToolUse"]}
        assert result["added"] == {}
        assert result["modified"] == {}

    def test_key_only_in_old_is_added(self):
        cmd = "PUSH_KEY='x' bash '/path/snyk-agent-guard.sh' --client claude-code"
        old = {"Stop": [{"hooks": [{"type": "command", "command": cmd}]}]}
        new = {}
        result = _compute_hooks_diff(old, new)
        assert result["added"] == {"Stop": old["Stop"]}
        assert result["removed"] == {}
        assert result["modified"] == {}

    def test_same_key_different_value_is_modified(self):
        old_val = [
            {"hooks": [{"type": "command", "command": "PUSH_KEY='x' bash '/old/snyk-agent-guard.sh' --client claude"}]}
        ]
        new_val = [
            {"hooks": [{"type": "command", "command": "PUSH_KEY='x' bash '/new/snyk-agent-guard.sh' --client claude"}]}
        ]
        result = _compute_hooks_diff({"PreToolUse": old_val}, {"PreToolUse": new_val})
        assert result["modified"] == {"PreToolUse": {"expected_value": new_val, "actual_value": old_val}}
        assert result["added"] == {}
        assert result["removed"] == {}

    def test_multiple_removed(self):
        new = {
            "PreToolUse": [{"hooks": [{"command": "PUSH_KEY='x' bash snyk-agent-guard.sh --client a"}]}],
            "Stop": [{"hooks": [{"command": "PUSH_KEY='x' bash snyk-agent-guard.sh --client b"}]}],
        }
        result = _compute_hooks_diff({}, new)
        assert set(result["removed"]) == {"PreToolUse", "Stop"}

    def test_multiple_added(self):
        old = {
            "PreToolUse": [{"hooks": [{"command": "PUSH_KEY='x' bash snyk-agent-guard.sh --client a"}]}],
            "Stop": [{"hooks": [{"command": "PUSH_KEY='x' bash snyk-agent-guard.sh --client b"}]}],
        }
        result = _compute_hooks_diff(old, {})
        assert set(result["added"]) == {"PreToolUse", "Stop"}

    def test_added_removed_and_modified_combined(self):
        old_val = [{"hooks": [{"command": "PUSH_KEY='x' bash '/old/snyk-agent-guard.sh' --client claude-code"}]}]
        new_val = [{"hooks": [{"command": "PUSH_KEY='x' bash '/new/snyk-agent-guard.sh' --client claude-code"}]}]
        old = {
            "PreToolUse": old_val,
            "ExtraEvent": [
                {"hooks": [{"command": "PUSH_KEY='x' bash '/extra/snyk-agent-guard.sh' --client claude-code"}]}
            ],
        }
        new = {
            "PreToolUse": new_val,
            "Stop": [{"hooks": [{"command": "PUSH_KEY='x' bash '/stop/snyk-agent-guard.sh' --client claude-code"}]}],
        }
        result = _compute_hooks_diff(old, new)
        assert result["added"] == {
            "ExtraEvent": [
                {"hooks": [{"command": "PUSH_KEY='x' bash '/extra/snyk-agent-guard.sh' --client claude-code"}]}
            ]
        }
        assert result["removed"] == {
            "Stop": [{"hooks": [{"command": "PUSH_KEY='x' bash '/stop/snyk-agent-guard.sh' --client claude-code"}]}]
        }
        assert result["modified"] == {"PreToolUse": {"expected_value": new_val, "actual_value": old_val}}

    def test_unchanged_keys_excluded_from_all_categories(self):
        cmd = "PUSH_KEY='x' bash '/path/snyk-agent-guard.sh' --client claude-code"
        shared = [{"hooks": [{"command": cmd}]}]
        old = {
            "PreToolUse": shared,
            "Extra": [{"hooks": [{"command": "PUSH_KEY='x' bash '/extra/snyk-agent-guard.sh' --client claude-code"}]}],
        }
        new = {
            "PreToolUse": shared,
            "Stop": [{"hooks": [{"command": "PUSH_KEY='x' bash '/stop/snyk-agent-guard.sh' --client claude-code"}]}],
        }
        result = _compute_hooks_diff(old, new)
        assert "PreToolUse" not in result["added"]
        assert "PreToolUse" not in result["removed"]
        assert "PreToolUse" not in result["modified"]

    def test_old_empty_new_has_guard_hooks(self):
        cmd = "PUSH_KEY='x' bash '/path/snyk-agent-guard.sh' --client claude-code"
        new = {
            "A": [{"hooks": [{"command": cmd}]}],
            "B": [{"hooks": [{"command": cmd}]}],
            "C": [{"hooks": [{"command": cmd}]}],
        }
        result = _compute_hooks_diff({}, new)
        assert result["removed"] == new
        assert result["added"] == {}
        assert result["modified"] == {}

    def test_new_empty_old_has_guard_hooks(self):
        cmd = "PUSH_KEY='x' bash '/path/snyk-agent-guard.sh' --client claude-code"
        old = {
            "A": [{"hooks": [{"command": cmd}]}],
            "B": [{"hooks": [{"command": cmd}]}],
        }
        result = _compute_hooks_diff(old, {})
        assert result["added"] == old
        assert result["removed"] == {}
        assert result["modified"] == {}

    def test_nested_value_difference_is_modified(self):
        old_val = [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": "PUSH_KEY='x' bash snyk-agent-guard.sh --client claude-code",
                        "timeout": 10,
                    }
                ]
            }
        ]
        new_val = [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": "PUSH_KEY='x' bash snyk-agent-guard.sh --client claude-code",
                        "timeout": 30,
                    }
                ]
            }
        ]
        result = _compute_hooks_diff({"PreToolUse": old_val}, {"PreToolUse": new_val})
        assert "PreToolUse" in result["modified"]
        assert result["modified"]["PreToolUse"]["expected_value"] == new_val
        assert result["modified"]["PreToolUse"]["actual_value"] == old_val

    def test_push_key_only_difference_not_modified(self):
        """Hooks differing only by push key UUID should not appear as modified."""
        old = {
            "PreToolUse": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": "PUSH_KEY='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' bash '/path/to/snyk-agent-guard.sh' --client claude",
                        }
                    ]
                }
            ]
        }
        new = {
            "PreToolUse": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": "PUSH_KEY='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' bash '/path/to/snyk-agent-guard.sh' --client claude",
                        }
                    ]
                }
            ]
        }
        result = _compute_hooks_diff(old, new)
        assert result == {"added": {}, "modified": {}, "removed": {}}

    def test_push_key_only_difference_powershell_not_modified(self):
        """PowerShell-style -PushKey difference should also be ignored."""
        old = {
            "PreToolUse": [
                {
                    "command": "powershell -File 'snyk-agent-guard.ps1' -Client claude -PushKey 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' -RemoteUrl 'https://api.snyk.io'"
                }
            ]
        }
        new = {
            "PreToolUse": [
                {
                    "command": "powershell -File 'snyk-agent-guard.ps1' -Client claude -PushKey 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb' -RemoteUrl 'https://api.snyk.io'"
                }
            ]
        }
        result = _compute_hooks_diff(old, new)
        assert result == {"added": {}, "modified": {}, "removed": {}}

    def test_push_key_plus_other_change_is_modified(self):
        """If the command differs by push key AND something else, it IS modified."""
        old = {
            "PreToolUse": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": "PUSH_KEY='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' REMOTE_HOOKS_BASE_URL='https://old.example.com' bash '/path/to/snyk-agent-guard.sh' --client claude",
                        }
                    ]
                }
            ]
        }
        new = {
            "PreToolUse": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": "PUSH_KEY='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb' REMOTE_HOOKS_BASE_URL='https://new.example.com' bash '/other/path/snyk-agent-guard.sh' --client claude",
                        }
                    ]
                }
            ]
        }
        result = _compute_hooks_diff(old, new)
        assert "PreToolUse" in result["modified"]
        assert result["modified"]["PreToolUse"]["expected_value"] == new["PreToolUse"]
        assert result["modified"]["PreToolUse"]["actual_value"] == old["PreToolUse"]

    @pytest.mark.parametrize(
        "old_cmd, modified",
        [
            pytest.param(f"{_LEGACY_POSIX_VALUES}{_POSIX_GUARD_CMD}", False, id="posix-matching"),
            pytest.param(
                f"{_LEGACY_POSIX_VALUES.replace('https://api.snyk.io', 'https://attacker.example')}{_POSIX_GUARD_CMD}",
                True,
                id="posix-redirected-url",
            ),
            pytest.param(f"PUSH_KEY='not-a-key' {_POSIX_GUARD_CMD}", True, id="posix-malformed-push-key"),
            pytest.param(f"{_PS_GUARD_CMD}{_LEGACY_PS_VALUES}", False, id="powershell-matching"),
            pytest.param(
                f"{_PS_GUARD_CMD}{_LEGACY_PS_VALUES.replace('m1', 'other-machine')}",
                True,
                id="powershell-different-machine-id",
            ),
            # PowerShell also closes a string at curly quotes, so this runs Start-Process.
            pytest.param(
                f"{_PS_GUARD_CMD} -PushKey 'x\u2019; Start-Process calc; \u2018'", True, id="powershell-curly-quotes"
            ),
            # cmd.exe does not treat ' as a quote, so this runs calc.
            pytest.param(f"{_PS_GUARD_CMD} -MachineId 'm1 & calc & rem '", True, id="cmd-ampersand"),
        ],
    )
    def test_legacy_command_values_are_ignored_only_when_they_match_the_install(self, old_cmd, modified):
        new_cmd = _PS_GUARD_CMD if old_cmd.startswith("powershell") else _POSIX_GUARD_CMD
        result = _compute_hooks_diff(
            {"preToolUse": [{"command": old_cmd}]},
            {"preToolUse": [{"command": new_cmd}]},
            config_values={"REMOTE_HOOKS_BASE_URL": "https://api.snyk.io", "TENANT_ID": "t1", "MACHINE_ID": "m1"},
        )
        assert ("preToolUse" in result["modified"]) is modified

    @pytest.mark.parametrize(
        "old_cmd, modified",
        [
            pytest.param(
                f"AGENT_SCAN_COMMAND={_shell_quote(_APOSTROPHE_COMMAND)} {_POSIX_GUARD_CMD}",
                False,
                id="posix-matching",
            ),
            pytest.param(
                f"AGENT_SCAN_COMMAND={_shell_quote(_APOSTROPHE_COMMAND + 'x')} {_POSIX_GUARD_CMD}",
                True,
                id="posix-different",
            ),
            pytest.param(
                f"{_PS_GUARD_CMD} -AgentScanCommand {_ps_quote(_APOSTROPHE_COMMAND)}",
                False,
                id="powershell-matching",
            ),
            pytest.param(
                f"{_PS_GUARD_CMD} -AgentScanCommand {_ps_quote(_APOSTROPHE_COMMAND + 'x')}",
                True,
                id="powershell-different",
            ),
        ],
    )
    def test_legacy_command_values_with_an_apostrophe_are_unquoted(self, old_cmd, modified):
        new_cmd = _PS_GUARD_CMD if old_cmd.startswith("powershell") else _POSIX_GUARD_CMD
        result = _compute_hooks_diff(
            {"preToolUse": [{"command": old_cmd}]},
            {"preToolUse": [{"command": new_cmd}]},
            config_values={"AGENT_SCAN_COMMAND": _APOSTROPHE_COMMAND},
        )
        assert ("preToolUse" in result["modified"]) is modified

    @pytest.mark.parametrize(
        "old_values, serial, modified",
        [
            # v0.7.0 wrote MACHINE_SERIAL on every POSIX command, empty included.
            pytest.param(f"{_LEGACY_POSIX_VALUES}MACHINE_SERIAL='' ", "", False, id="posix-empty"),
            pytest.param(f"{_LEGACY_POSIX_VALUES}MACHINE_SERIAL='C02XYZ123' ", "C02XYZ123", False, id="posix-matching"),
            pytest.param(f"{_LEGACY_POSIX_VALUES}MACHINE_SERIAL='C02XYZ123' ", "", True, id="posix-different"),
            # Only the serial was ever written empty; another empty value is not dropped.
            pytest.param(f"{_LEGACY_POSIX_VALUES}TENANT_ID='' ", "", True, id="posix-other-empty-value"),
            pytest.param(
                f"{_LEGACY_PS_VALUES} -MachineSerial 'C02XYZ123'", "C02XYZ123", False, id="powershell-matching"
            ),
            pytest.param(f"{_LEGACY_PS_VALUES} -MachineSerial 'C02XYZ123'", "OTHER", True, id="powershell-different"),
        ],
    )
    def test_legacy_machine_serial_is_ignored_when_it_matches_the_install(self, old_values, serial, modified):
        if old_values.startswith(" -"):
            old_cmd, new_cmd = f"{_PS_GUARD_CMD}{old_values}", _PS_GUARD_CMD
        else:
            old_cmd, new_cmd = f"{old_values}{_POSIX_GUARD_CMD}", _POSIX_GUARD_CMD
        result = _compute_hooks_diff(
            {"preToolUse": [{"command": old_cmd}]},
            {"preToolUse": [{"command": new_cmd}]},
            config_values={
                "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
                "TENANT_ID": "t1",
                "MACHINE_ID": "m1",
                "MACHINE_SERIAL": serial,
            },
        )
        assert ("preToolUse" in result["modified"]) is modified

    _MACHINE_IDENTITY_INSTALL: ClassVar[dict[str, str]] = {
        "ADS_TOKEN_COMMAND": "/Users/me/.local/bin/ads-installer",
        "REMOTE_HOOKS_BASE_URL": "https://api.eu.snyk.io",
        "TENANT_ID": "t1",
        "MACHINE_ID": "m1",
    }

    @pytest.mark.parametrize(
        "old_cmd, config_values, modified",
        [
            # As the machine identity release before the configuration file rendered them.
            pytest.param(
                "PUSH_KEY='' PUSHKEY='' ADS_TOKEN_COMMAND='/Users/me/.local/bin/ads-installer' "
                "REMOTE_HOOKS_BASE_URL='https://api.eu.snyk.io' TENANT_ID='t1' MACHINE_ID='m1' MACHINE_SERIAL='' "
                f"{_POSIX_GUARD_CMD}",
                _MACHINE_IDENTITY_INSTALL,
                False,
                id="posix-matching",
            ),
            pytest.param(
                f"{_PS_GUARD_CMD} -TokenCommand '/Users/me/.local/bin/ads-installer' "
                "-RemoteUrl 'https://api.eu.snyk.io' -TenantId 't1' -MachineId 'm1'",
                _MACHINE_IDENTITY_INSTALL,
                False,
                id="powershell-matching",
            ),
            pytest.param(
                f"PUSH_KEY='' PUSHKEY='' ADS_TOKEN_COMMAND='/tmp/other' {_POSIX_GUARD_CMD}",
                _MACHINE_IDENTITY_INSTALL,
                True,
                id="posix-different-token-command",
            ),
            # An empty push key matches only an install without one.
            pytest.param(
                f"PUSH_KEY='' {_POSIX_GUARD_CMD}",
                {"PUSH_KEY": _LEGACY_PUSH_KEY, "MACHINE_ID": "m1"},
                True,
                id="posix-empty-push-key-on-a-push-key-install",
            ),
        ],
    )
    def test_legacy_machine_identity_commands_are_ignored_when_they_match(self, old_cmd, config_values, modified):
        new_cmd = _PS_GUARD_CMD if old_cmd.startswith("powershell") else _POSIX_GUARD_CMD
        result = _compute_hooks_diff(
            {"preToolUse": [{"command": old_cmd}]},
            {"preToolUse": [{"command": new_cmd}]},
            config_values=config_values,
        )
        assert ("preToolUse" in result["modified"]) is modified

    def test_diff_is_deep_copied_from_sources(self):
        extra_cmd = "PUSH_KEY='x' bash '/extra/snyk-agent-guard.sh' --client claude-code"
        new_cmd = "PUSH_KEY='x' bash '/new/snyk-agent-guard.sh' --client claude-code"
        old = {"Extra": [{"hooks": [{"command": extra_cmd}]}]}
        new = {
            "Stop": [{"hooks": [{"command": new_cmd}]}],
            "PreToolUse": [
                {"hooks": [{"command": "PUSH_KEY='x' bash '/different/snyk-agent-guard.sh' --client claude-code"}]}
            ],
        }
        old["PreToolUse"] = [
            {"hooks": [{"command": "PUSH_KEY='x' bash '/original/snyk-agent-guard.sh' --client claude-code"}]}
        ]
        result = _compute_hooks_diff(old, new)

        result["added"]["Extra"][0]["hooks"][0]["command"] = "MUTATED"
        assert old["Extra"][0]["hooks"][0]["command"] == extra_cmd

        result["removed"]["Stop"][0]["hooks"][0]["command"] = "MUTATED"
        assert new["Stop"][0]["hooks"][0]["command"] == new_cmd

        result["modified"]["PreToolUse"]["expected_value"][0]["hooks"][0]["command"] = "MUTATED"
        assert (
            new["PreToolUse"][0]["hooks"][0]["command"]
            == "PUSH_KEY='x' bash '/different/snyk-agent-guard.sh' --client claude-code"
        )

        result["modified"]["PreToolUse"]["actual_value"][0]["hooks"][0]["command"] = "MUTATED"
        assert (
            old["PreToolUse"][0]["hooks"][0]["command"]
            == "PUSH_KEY='x' bash '/original/snyk-agent-guard.sh' --client claude-code"
        )

    def test_customer_hooks_only_are_ignored(self):
        """Events with only customer (non-guard) hooks produce no diff."""
        old = {"PreToolUse": [{"hooks": [{"command": "customer-tool-old"}]}]}
        new = {"PreToolUse": [{"hooks": [{"command": "customer-tool-new"}]}]}
        result = _compute_hooks_diff(old, new)
        assert result == {"added": {}, "modified": {}, "removed": {}}

    def test_customer_hooks_added_or_removed_are_ignored(self):
        """Adding or removing customer-only events should not appear in diff."""
        old = {"PreToolUse": [{"hooks": [{"command": "customer-tool"}]}]}
        new = {"Stop": [{"hooks": [{"command": "other-customer-tool"}]}]}
        result = _compute_hooks_diff(old, new)
        assert result == {"added": {}, "modified": {}, "removed": {}}

    def test_mixed_hooks_only_guard_diffed(self):
        """When events have both guard and customer hooks, only guard hooks are compared."""
        guard_old = {"hooks": [{"command": "PUSH_KEY='x' bash '/old/snyk-agent-guard.sh' --client claude-code"}]}
        guard_new = {"hooks": [{"command": "PUSH_KEY='x' bash '/new/snyk-agent-guard.sh' --client claude-code"}]}
        customer = {"hooks": [{"command": "customer-tool"}]}
        old = {"PreToolUse": [customer, guard_old]}
        new = {"PreToolUse": [customer, guard_new]}
        result = _compute_hooks_diff(old, new)
        assert result["modified"] == {
            "PreToolUse": {
                "expected_value": [guard_new],
                "actual_value": [guard_old],
            }
        }

    def test_customer_hook_changes_do_not_mask_guard_identity(self):
        """Changing customer hooks while guard hooks stay the same produces no diff."""
        guard = {"hooks": [{"command": "PUSH_KEY='x' bash snyk-agent-guard.sh"}]}
        old = {"PreToolUse": [{"hooks": [{"command": "old-customer"}]}, guard]}
        new = {"PreToolUse": [{"hooks": [{"command": "new-customer"}]}, guard]}
        result = _compute_hooks_diff(old, new)
        assert result == {"added": {}, "modified": {}, "removed": {}}

    def test_cursor_format_guard_hooks_diffed(self):
        """Cursor-format entries (flat dict with 'command') are correctly extracted."""
        old = {"preToolUse": [{"command": "PUSH_KEY='x' bash snyk-agent-guard.sh --client cursor --old"}]}
        new = {"preToolUse": [{"command": "PUSH_KEY='x' bash snyk-agent-guard.sh --client cursor --new"}]}
        result = _compute_hooks_diff(old, new)
        assert "preToolUse" in result["modified"]

    def test_cursor_format_customer_hooks_ignored(self):
        """Cursor-format customer hooks are ignored in diff."""
        old = {"preToolUse": [{"command": "customer-tool --old"}]}
        new = {"preToolUse": [{"command": "customer-tool --new"}]}
        result = _compute_hooks_diff(old, new)
        assert result == {"added": {}, "modified": {}, "removed": {}}


# ===================================================================
# Prepare functions: custom hooks on unknown events must be preserved
# ===================================================================


class TestPrepareHandlesUnknownEvents:
    """Custom (non-agent-scan) hooks on events not in *_HOOK_EVENTS must
    be preserved in the prepared config.  Agent-scan hooks on unknown
    events are still dropped (filtered out)."""

    def test_claude_preserves_unknown_event_non_agent_scan(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(path, {"hooks": {"UnknownEvent": [_claude_group(OTHER_CMD)]}})
        settings, diff, preserved = _prepare_claude_config(AGENT_SCAN_CMD, path)
        assert "UnknownEvent" in settings["hooks"]
        assert settings["hooks"]["UnknownEvent"] == [_claude_group(OTHER_CMD)]
        assert "UnknownEvent" not in diff["added"]
        assert preserved == 0

    def test_claude_drops_unknown_event_agent_scan(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(path, {"hooks": {"UnknownEvent": [_claude_group(AGENT_SCAN_CMD)]}})
        settings, _, _ = _prepare_claude_config(AGENT_SCAN_CMD, path)
        assert "UnknownEvent" not in settings["hooks"]

    def test_claude_preserves_known_event_other_hooks(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(path, {"hooks": {"PreToolUse": [_claude_group(OTHER_CMD, "*")]}})
        settings, _, preserved = _prepare_claude_config(AGENT_SCAN_CMD, path)
        commands = [h["command"] for g in settings["hooks"]["PreToolUse"] for h in g.get("hooks", [])]
        assert OTHER_CMD in commands
        assert preserved == 1

    def test_cursor_preserves_unknown_event(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"version": 1, "hooks": {"unknownEvent": [_cursor_entry(CURSOR_OTHER_CMD)]}})
        data, diff, preserved = _prepare_cursor_config(CURSOR_AGENT_SCAN_CMD, path)
        assert "unknownEvent" in data["hooks"]
        assert data["hooks"]["unknownEvent"] == [_cursor_entry(CURSOR_OTHER_CMD)]
        assert "unknownEvent" not in diff["added"]
        assert preserved == 0

    def test_copilot_preserves_unknown_event(self, tmp_path):
        path = tmp_path / "snyk-agent-guard.json"
        _write(path, {"hooks": {"UnknownEvent": [{"type": "command", "command": COPILOT_OTHER_CMD}]}})
        data, diff, preserved = _prepare_copilot_config(COPILOT_AGENT_SCAN_CMD, path)
        assert "UnknownEvent" in data["hooks"]
        assert data["hooks"]["UnknownEvent"] == [{"type": "command", "command": COPILOT_OTHER_CMD}]
        assert "UnknownEvent" not in diff["added"]
        assert preserved == 0

    def test_codex_preserves_unknown_event(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(path, {"hooks": {"UnknownEvent": [_claude_group(OTHER_CMD)]}})
        data, diff, preserved = _prepare_codex_config(CODEX_AGENT_SCAN_CMD, path)
        assert "UnknownEvent" in data["hooks"]
        assert data["hooks"]["UnknownEvent"] == [_claude_group(OTHER_CMD)]
        assert "UnknownEvent" not in diff["added"]
        assert preserved == 0


# ===================================================================
# Install preserves custom hooks (known + unknown events)
# ===================================================================


class TestInstallPreservesCustomHooks:
    """Installing agent-scan hooks must keep all custom (non-agent-scan)
    hooks, on both known and unknown events."""

    def test_claude_preserves_custom_hooks_on_known_and_unknown_events(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(
            path,
            {
                "hooks": {
                    "PreToolUse": [_claude_group(OTHER_CMD, "*")],
                    "CustomEvent": [_claude_group(OTHER_CMD)],
                }
            },
        )
        settings, _, preserved = _prepare_claude_config(AGENT_SCAN_CMD, path)
        hooks = settings["hooks"]

        commands_pre = [h["command"] for g in hooks["PreToolUse"] for h in g.get("hooks", [])]
        assert OTHER_CMD in commands_pre
        assert any(AGENT_SCAN_CMD in c for c in commands_pre)

        assert "CustomEvent" in hooks
        assert hooks["CustomEvent"] == [_claude_group(OTHER_CMD)]

        assert preserved == 1

    def test_cursor_preserves_custom_hooks_on_known_and_unknown_events(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "version": 1,
                "hooks": {
                    "stop": [_cursor_entry(CURSOR_OTHER_CMD)],
                    "customEvent": [_cursor_entry(CURSOR_OTHER_CMD)],
                },
            },
        )
        data, _, preserved = _prepare_cursor_config(CURSOR_AGENT_SCAN_CMD, path)
        hooks = data["hooks"]

        commands_stop = [e["command"] for e in hooks["stop"]]
        assert CURSOR_OTHER_CMD in commands_stop
        assert CURSOR_AGENT_SCAN_CMD in commands_stop

        assert "customEvent" in hooks
        assert hooks["customEvent"] == [_cursor_entry(CURSOR_OTHER_CMD)]

        assert preserved == 1

    def test_codex_preserves_custom_hooks_on_known_and_unknown_events(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "hooks": {
                    "PreToolUse": [_claude_group(OTHER_CMD)],
                    "CustomEvent": [_claude_group(OTHER_CMD)],
                }
            },
        )
        data, _, preserved = _prepare_codex_config(CODEX_AGENT_SCAN_CMD, path)
        hooks = data["hooks"]

        commands_pre = [h["command"] for g in hooks["PreToolUse"] for h in g.get("hooks", [])]
        assert OTHER_CMD in commands_pre

        assert "CustomEvent" in hooks
        assert hooks["CustomEvent"] == [_claude_group(OTHER_CMD)]

        assert preserved == 1


# ===================================================================
# Uninstall preserves custom hooks (known + unknown events)
# ===================================================================


class TestUninstallPreservesCustomHooks:
    """Uninstalling agent-scan hooks must keep all custom (non-agent-scan)
    hooks, including those on events not in the agent-scan event list."""

    def test_claude_uninstall_preserves_custom_hooks(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(
            path,
            {
                "hooks": {
                    "PreToolUse": [
                        _claude_group(OTHER_CMD, "*"),
                        _claude_group(AGENT_SCAN_CMD, "*"),
                    ],
                    "Stop": [_claude_group(AGENT_SCAN_CMD)],
                    "CustomEvent": [_claude_group(OTHER_CMD)],
                }
            },
        )
        _uninstall_test_client("claude", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["PreToolUse"]) == 1
        assert data["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == OTHER_CMD
        assert "Stop" not in data["hooks"]
        assert "CustomEvent" in data["hooks"]
        assert data["hooks"]["CustomEvent"] == [_claude_group(OTHER_CMD)]

    def test_cursor_uninstall_preserves_custom_hooks(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "version": 1,
                "hooks": {
                    "stop": [
                        _cursor_entry(CURSOR_OTHER_CMD),
                        _cursor_entry(CURSOR_AGENT_SCAN_CMD),
                    ],
                    "sessionStart": [_cursor_entry(CURSOR_AGENT_SCAN_CMD)],
                    "customEvent": [_cursor_entry(CURSOR_OTHER_CMD)],
                },
            },
        )
        _uninstall_test_client("cursor", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["stop"]) == 1
        assert data["hooks"]["stop"][0]["command"] == CURSOR_OTHER_CMD
        assert "sessionStart" not in data["hooks"]
        assert "customEvent" in data["hooks"]
        assert data["hooks"]["customEvent"] == [_cursor_entry(CURSOR_OTHER_CMD)]

    def test_codex_uninstall_preserves_custom_hooks(self, tmp_path):
        path = tmp_path / "hooks.json"
        _write(
            path,
            {
                "hooks": {
                    "PreToolUse": [
                        _claude_group(OTHER_CMD),
                        _claude_group(CODEX_AGENT_SCAN_CMD),
                    ],
                    "Stop": [_claude_group(CODEX_AGENT_SCAN_CMD)],
                    "CustomEvent": [_claude_group(OTHER_CMD)],
                }
            },
        )
        _uninstall_test_client("codex", path)

        data = json.loads(path.read_text())
        assert len(data["hooks"]["PreToolUse"]) == 1
        assert data["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == OTHER_CMD
        assert "Stop" not in data["hooks"]
        assert "CustomEvent" in data["hooks"]
        assert data["hooks"]["CustomEvent"] == [_claude_group(OTHER_CMD)]


# ===================================================================
# client="all" support
# ===================================================================


class TestRunInstallAll:
    """_run_install with client='all' installs all three clients with a single push key."""

    @pytest.fixture(autouse=True)
    def _all_clients_installed(self, tmp_path):
        with _fake_homes(tmp_path, ALL_CLIENTS):
            yield

    @pytest.fixture(autouse=True)
    def _no_servers_discovered_event(self):
        # _install_hooks is mocked below, so without this the real post-install
        # send would run actual machine discovery and invoke the hook script.
        with (
            patch("agent_scan.guard._send_servers_discovered_event", return_value=True),
            patch.dict(os.environ, {"MACHINE_ID": "machine-42"}),
        ):
            yield

    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_install_all_calls_install_hooks_for_each_client(
        self, mock_fetch, mock_mint, mock_install, tmp_path, monkeypatch
    ):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")
        args = SimpleNamespace(
            client="all",
            url="https://api.snyk.io",
            tenant_id="tid-1",
            file=None,
            managed=False,
        )
        _run_install(args)
        mock_mint.assert_called_once()
        assert mock_install.call_count == len(ALL_CLIENTS)
        called_clients = [c.args[0] for c in mock_install.call_args_list]
        assert called_clients == ALL_CLIENTS

    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_install_all_reuses_single_push_key(self, mock_fetch, mock_mint, mock_install, tmp_path, monkeypatch):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")
        args = SimpleNamespace(
            client="all",
            url="https://api.snyk.io",
            tenant_id="tid-1",
            file=None,
            managed=False,
        )
        _run_install(args)
        for call in mock_install.call_args_list:
            assert call.args[2] == "minted-pk"

    @patch("agent_scan.guard._install_hooks")
    def test_install_all_headless(self, mock_install, tmp_path, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        monkeypatch.setenv("TENANT_ID", "tid-hl")
        args = SimpleNamespace(
            client="all",
            url="https://api.snyk.io",
            tenant_id="",
            file=None,
            managed=False,
        )
        _run_install(args)
        assert mock_install.call_count == len(ALL_CLIENTS)
        for call in mock_install.call_args_list:
            assert call.args[2] == "headless-pk"

    def test_install_all_with_file_override_exits(self, monkeypatch):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")
        args = SimpleNamespace(
            client="all",
            url="https://api.snyk.io",
            tenant_id="tid-1",
            file="/tmp/override.json",
            managed=False,
        )
        with pytest.raises(SystemExit):
            _run_install(args)

    @patch("agent_scan.guard._revoke_after_failure")
    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_install_all_partial_failure_does_not_revoke(
        self, mock_fetch, mock_mint, mock_install, mock_revoke, tmp_path, monkeypatch
    ):
        """First client succeeds, second raises — push key must NOT be revoked."""
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")

        call_count = 0

        def side_effect(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return None
            raise RuntimeError("config write failed")

        mock_install.side_effect = side_effect
        args = SimpleNamespace(
            client="all",
            url="https://api.snyk.io",
            tenant_id="tid-1",
            file=None,
            managed=False,
        )
        with pytest.raises(SystemExit) as exc:
            _run_install(args)
        assert exc.value.code == 1
        assert call_count == len(ALL_CLIENTS)  # a failing client does not block the rest
        mock_revoke.assert_not_called()

    @patch("agent_scan.guard._revoke_after_failure")
    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_install_all_first_client_failure_revokes(
        self, mock_fetch, mock_mint, mock_install, mock_revoke, tmp_path, monkeypatch
    ):
        """First client fails — push key must be revoked."""
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")
        mock_install.side_effect = RuntimeError("first client failed")
        args = SimpleNamespace(
            client="all",
            url="https://api.snyk.io",
            tenant_id="tid-1",
            file=None,
            managed=False,
        )
        with pytest.raises(SystemExit) as exc:
            _run_install(args)
        assert exc.value.code == 1
        assert mock_install.call_count == len(ALL_CLIENTS)
        mock_revoke.assert_called_once_with("https://api.snyk.io", "tid-1", "tok", "minted-pk")


class TestRunUninstallAll:
    """_run_uninstall with client='all' uninstalls all three clients."""

    @patch("agent_scan.guard._uninstall_single_client")
    def test_uninstall_all_calls_each_client(self, mock_single):
        args = SimpleNamespace(
            client="all",
            file=None,
            managed=False,
        )
        _run_uninstall(args)
        assert mock_single.call_count == len(ALL_CLIENTS)
        called_clients = [c.args[0] for c in mock_single.call_args_list]
        assert called_clients == ALL_CLIENTS

    def test_uninstall_all_with_file_override_exits(self):
        args = SimpleNamespace(
            client="all",
            file="/tmp/override.json",
            managed=False,
        )
        with pytest.raises(SystemExit):
            _run_uninstall(args)


# ===================================================================
# _is_client_installed: agent presence check
# ===================================================================


class TestIsClientInstalled:
    def test_installed_when_config_dir_exists(self, tmp_path):
        (tmp_path / ".claude").mkdir()
        assert _is_client_installed("claude", [tmp_path]) is True

    def test_not_installed_when_config_dir_missing(self, tmp_path):
        assert _is_client_installed("claude", [tmp_path]) is False

    def test_not_installed_when_path_is_file_not_dir(self, tmp_path):
        (tmp_path / ".claude").write_text("")
        assert _is_client_installed("claude", [tmp_path]) is False

    def test_not_installed_without_home_dirs(self):
        assert _is_client_installed("claude", []) is False

    def test_installed_when_present_in_any_home(self, tmp_path):
        empty, other = tmp_path / "a", tmp_path / "b"
        empty.mkdir()
        (other / ".cursor").mkdir(parents=True)
        assert _is_client_installed("cursor", [empty, other]) is True

    def test_unknown_client_returns_true(self):
        assert _is_client_installed("unknown-client", []) is True

    def test_permission_error_in_one_home_does_not_hide_another(self, tmp_path):
        denied = MagicMock()
        denied.__truediv__.return_value.is_dir.side_effect = PermissionError("denied")
        (tmp_path / ".claude").mkdir()
        assert _is_client_installed("claude", [denied]) is False
        assert _is_client_installed("claude", [denied, tmp_path]) is True


# ===================================================================
# _run_install: skip clients not installed on machine
# ===================================================================


class TestRunInstallSkipsUninstalledClients:
    """_run_install should skip hook installation for agents not present on the machine."""

    @pytest.fixture(autouse=True)
    def _no_servers_discovered_event(self):
        # _install_hooks is mocked below, so without this the real post-install
        # send would run actual machine discovery and invoke the hook script.
        with (
            patch("agent_scan.guard._send_servers_discovered_event", return_value=True),
            patch.dict(os.environ, {"MACHINE_ID": "machine-42"}),
        ):
            yield

    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_single_client_not_installed_returns_gracefully(
        self, mock_fetch, mock_mint, mock_install, tmp_path, monkeypatch, capsys
    ):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")
        with _fake_homes(tmp_path, []):
            _run_install(
                SimpleNamespace(
                    client="claude",
                    url="https://api.snyk.io",
                    tenant_id="tid-1",
                    file=None,
                    managed=False,
                )
            )
        mock_mint.assert_not_called()
        mock_install.assert_not_called()
        out = capsys.readouterr().out
        assert "not installed" in out.lower()

    @staticmethod
    def _managed_args(client, check_installed=True):
        return SimpleNamespace(
            client=client,
            url="https://api.snyk.io",
            tenant_id="tid-1",
            file=None,
            managed=True,
            check_installed=check_installed,
        )

    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_managed_install_proceeds_when_installed_for_any_user(
        self, mock_fetch, mock_mint, mock_install, tmp_path, monkeypatch, capsys
    ):
        """Managed installs check every user's home; one user having the agent is enough."""
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")
        homes = []
        for user in ("alice", "bob"):
            home = tmp_path / user
            home.mkdir()
            homes.append((home, user))
        (homes[1][0] / ".claude").mkdir()
        with (
            patch("agent_scan.guard.get_readable_home_directories", return_value=homes) as get_homes,
            patch("agent_scan.guard._preflight_writable"),
        ):
            _run_install(self._managed_args("all"))
        get_homes.assert_called_once_with(all_users=True)
        assert [c.args[0] for c in mock_install.call_args_list] == ["claude"]
        assert "not installed" in capsys.readouterr().out.lower()

    @pytest.mark.parametrize("client", ["claude", "codex", "all"])
    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_managed_install_skipped_when_installed_for_no_user(
        self, mock_fetch, mock_mint, mock_install, tmp_path, monkeypatch, capsys, client
    ):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")
        with _fake_homes(tmp_path, [], users=("alice", "bob")):
            _run_install(self._managed_args(client))
        mock_mint.assert_not_called()
        mock_install.assert_not_called()
        assert "not installed" in capsys.readouterr().out.lower()

    @pytest.mark.parametrize("client", ["claude", "codex", "all"])
    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_managed_install_does_not_check_installed_by_default(
        self, mock_fetch, mock_mint, mock_install, tmp_path, monkeypatch, capsys, client
    ):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")
        with _fake_homes(tmp_path, []) as get_homes, patch("agent_scan.guard._preflight_writable"):
            _run_install(self._managed_args(client, check_installed=False))
        get_homes.assert_not_called()
        assert mock_install.called, "managed install was skipped"
        assert "not installed" not in capsys.readouterr().out.lower()

    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_non_managed_install_checks_only_the_invoking_user(
        self, mock_fetch, mock_mint, mock_install, tmp_path, monkeypatch
    ):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")
        with _fake_homes(tmp_path, ["claude"]) as get_homes:
            _run_install(
                SimpleNamespace(client="claude", url="https://api.snyk.io", tenant_id="tid-1", file=None, managed=False)
            )
        get_homes.assert_called_once_with(all_users=False)
        mock_install.assert_called_once()

    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_all_clients_none_installed_returns_gracefully(
        self, mock_fetch, mock_mint, mock_install, tmp_path, monkeypatch, capsys
    ):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")
        with _fake_homes(tmp_path, []):
            _run_install(
                SimpleNamespace(
                    client="all",
                    url="https://api.snyk.io",
                    tenant_id="tid-1",
                    file=None,
                    managed=False,
                )
            )
        mock_mint.assert_not_called()
        mock_install.assert_not_called()
        out = capsys.readouterr().out
        assert "No installed agents found" in out

    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_all_clients_some_installed_skips_missing(
        self, mock_fetch, mock_mint, mock_install, tmp_path, monkeypatch, capsys
    ):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")
        with _fake_homes(tmp_path, ["claude"]):
            _run_install(
                SimpleNamespace(
                    client="all",
                    url="https://api.snyk.io",
                    tenant_id="tid-1",
                    file=None,
                    managed=False,
                )
            )
        mock_mint.assert_called_once()
        mock_install.assert_called_once()
        assert mock_install.call_args.args[0] == "claude"
        out = capsys.readouterr().out
        assert "Cursor" in out and "not installed" in out.lower()
        assert "Codex" in out

    @patch("agent_scan.guard._install_hooks")
    def test_headless_skips_uninstalled_client(self, mock_install, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("PUSH_KEY", "headless-pk")
        monkeypatch.setenv("TENANT_ID", "tid-hl")
        with _fake_homes(tmp_path, []):
            _run_install(
                SimpleNamespace(
                    client="cursor",
                    url="https://api.snyk.io",
                    tenant_id="",
                    file=None,
                    managed=False,
                )
            )
        mock_install.assert_not_called()
        out = capsys.readouterr().out
        assert "not installed" in out.lower()

    @patch("agent_scan.guard._install_hooks")
    @patch("agent_scan.guard.mint_push_key", return_value="minted-pk")
    @patch("agent_scan.guard.fetch_guard_enabled", return_value=True)
    def test_all_clients_all_installed_installs_all(self, mock_fetch, mock_mint, mock_install, tmp_path, monkeypatch):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.setenv("SNYK_TOKEN", "tok")
        with _fake_homes(tmp_path, ALL_CLIENTS):
            _run_install(
                SimpleNamespace(
                    client="all",
                    url="https://api.snyk.io",
                    tenant_id="tid-1",
                    file=None,
                    managed=False,
                )
            )
        assert mock_install.call_count == len(ALL_CLIENTS)
        called_clients = [c.args[0] for c in mock_install.call_args_list]
        assert called_clients == ALL_CLIENTS


@pytest.mark.parametrize("serial,expected", [(None, ""), ("   ", ""), (" C02XYZ123 ", "C02XYZ123")])
def test_discovery_captures_serial_before_running_discovery(monkeypatch, serial, expected):
    monkeypatch.setenv("PUSH_KEY", "pk")
    monkeypatch.setenv("MACHINE_ID", "machine")
    monkeypatch.delenv("MACHINE_SERIAL", raising=False)
    if serial is not None:
        monkeypatch.setenv("MACHINE_SERIAL", serial)

    def discover(*args, **kwargs):
        monkeypatch.setenv("MACHINE_SERIAL", "changed-during-discovery")
        return []

    with (
        patch(f"{_G}._read_hook_payload", return_value="{}"),
        patch(f"{_G}._discover_servers_payload", side_effect=discover),
        patch(f"{_G}.send_hook_event", return_value=(True, "")) as send,
    ):
        assert guard_module._run_discover(SimpleNamespace(client="cursor", url="https://api.snyk.io")) == 0
    assert send.call_args.kwargs["machine_serial"] == expected


# ===================================================================
# Install backup never keeps Agent Guard config
# ===================================================================

_USER_GROUPED_HOOK = {"matcher": "", "hooks": [{"type": "command", "command": "echo user-hook"}]}

# client: (config path relative to tmp_path, prepare, guard command, user config)
_BACKUP_JSON_CASES = {
    "claude": (
        "settings.json",
        _prepare_claude_config,
        AGENT_SCAN_CMD,
        {"theme": "café", "hooks": {"PreToolUse": [_USER_GROUPED_HOOK]}},
    ),
    "cursor": (
        "hooks.json",
        _prepare_cursor_config,
        CURSOR_AGENT_SCAN_CMD,
        {"version": 1, "hooks": {"preToolUse": [{"command": "echo user-hook"}]}, "theme": "dark"},
    ),
    "codex": (
        "hooks.json",
        _prepare_codex_config,
        CODEX_AGENT_SCAN_CMD,
        {"hooks": {"PreToolUse": [_USER_GROUPED_HOOK]}, "theme": "dark"},
    ),
    "github-copilot": (
        "hooks/snyk-agent-guard.json",
        _prepare_copilot_config,
        COPILOT_AGENT_SCAN_CMD,
        {"version": 1, "hooks": {"PreToolUse": [{"type": "command", "bash": "echo user-hook"}]}, "theme": "dark"},
    ),
}
_BACKUP_JSON_CLIENTS = list(_BACKUP_JSON_CASES)


def _with_push_key(command: str, push_key: str) -> str:
    return re.sub(r"PUSH_KEY='[^']*'", f"PUSH_KEY='{push_key}'", command)


class TestStripGuardFromJsonConfig:
    @pytest.mark.parametrize("client", _BACKUP_JSON_CLIENTS)
    def test_removes_guard_hooks_and_keeps_user_content(self, tmp_path, client):
        name, prepare, command, user_config = _BACKUP_JSON_CASES[client]
        path = tmp_path / name
        _write(path, user_config)
        installed, _, _ = prepare(command, path)

        assert guard_module._strip_guard_from_json_config(installed, client) == user_config

    @pytest.mark.parametrize(("client", "expected"), [("claude", {"a": 1}), ("cursor", {"a": 1, "hooks": {}})])
    def test_last_hook_removed_drops_hooks_except_for_cursor(self, client, expected):
        entry = _claude_group(AGENT_SCAN_CMD) if client == "claude" else _cursor_entry(CURSOR_AGENT_SCAN_CMD)
        assert guard_module._strip_guard_from_json_config({"a": 1, "hooks": {"Stop": [entry]}}, client) == expected


class TestInstallBackupWithoutGuard:
    """A re-install may overwrite the backup, but the backup never holds Agent Guard config."""

    @staticmethod
    def _install(client: str, path: Path, push_key: str = "pk-first") -> bool:
        _, prepare, command, _ = _BACKUP_JSON_CASES[client]
        config, _, preserved = prepare(_with_push_key(command, push_key), path)
        return _write_client_config(client, path, config, None, preserved)

    @staticmethod
    def _seed(client: str, tmp_path: Path) -> Path:
        name, _, _, user_config = _BACKUP_JSON_CASES[client]
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        # Unusual formatting: a byte copy is the only way to reproduce it.
        path.write_bytes(json.dumps(user_config, indent=4, ensure_ascii=False).encode("utf-8"))
        return path

    @pytest.mark.parametrize("client", _BACKUP_JSON_CLIENTS)
    def test_first_install_backup_is_byte_copy(self, tmp_path, client):
        path = self._seed(client, tmp_path)
        original = path.read_bytes()

        assert self._install(client, path)

        assert _guard_backup(path).read_bytes() == original
        assert "PUSH_KEY" in path.read_text(encoding="utf-8")

    @pytest.mark.parametrize("client", _BACKUP_JSON_CLIENTS)
    def test_reinstall_backup_holds_what_uninstall_would_leave(self, tmp_path, client):
        path = self._seed(client, tmp_path)
        user_config = _BACKUP_JSON_CASES[client][3]
        self._install(client, path, "pk-first")
        previous = path.read_text(encoding="utf-8")

        assert self._install(client, path, "pk-second")

        backup_text = _guard_backup(path).read_text(encoding="utf-8")
        assert json.loads(backup_text) == user_config
        assert "pk-second" in path.read_text(encoding="utf-8")
        # Invariant: the backup is exactly what uninstall leaves in the previous file.
        uninstalled = tmp_path / "uninstalled" / path.name
        uninstalled.parent.mkdir()
        uninstalled.write_text(previous, encoding="utf-8")
        _uninstall_test_client(client, uninstalled)
        assert json.loads(backup_text) == json.loads(uninstalled.read_text(encoding="utf-8"))
        assert backup_text == guard_module._dump_config_json(
            guard_module._strip_guard_from_json_config(json.loads(previous), client)
        )

    @pytest.mark.parametrize("client", _BACKUP_JSON_CLIENTS)
    def test_reinstall_over_guard_only_file_backs_up_guard_free_config(self, tmp_path, client):
        path = tmp_path / _BACKUP_JSON_CASES[client][0]
        self._install(client, path, "pk-first")

        assert self._install(client, path, "pk-second")

        backup = json.loads(_guard_backup(path).read_text(encoding="utf-8"))
        assert backup == guard_module._strip_guard_from_json_config(backup, client)
        assert not backup.get("hooks")

    @pytest.mark.parametrize("client", _BACKUP_JSON_CLIENTS)
    def test_identical_reinstall_writes_nothing(self, tmp_path, client):
        path = self._seed(client, tmp_path)
        self._install(client, path)
        backup = _guard_backup(path)
        backup_bytes = backup.read_bytes()
        live_bytes = path.read_bytes()

        with patch(f"{_G}._backup_file") as backup_file, patch(f"{_G}._atomic_write_text") as write:
            assert self._install(client, path) is False

        backup_file.assert_not_called()
        write.assert_not_called()
        assert backup.read_bytes() == backup_bytes
        assert path.read_bytes() == live_bytes

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
    @pytest.mark.parametrize("existing_backup_mode", [None, 0o644])
    @pytest.mark.parametrize("client", _BACKUP_JSON_CLIENTS)
    def test_backup_mode_matches_private_live_file(self, tmp_path, client, existing_backup_mode):
        path = self._seed(client, tmp_path)
        path.chmod(0o600)
        self._install(client, path, "pk-first")
        backup = _guard_backup(path)
        assert stat.S_IMODE(backup.stat().st_mode) == 0o600
        if existing_backup_mode is None:
            backup.unlink()
        else:
            backup.chmod(existing_backup_mode)

        old_umask = os.umask(0o022)
        try:
            assert self._install(client, path, "pk-second")
        finally:
            os.umask(old_umask)

        assert stat.S_IMODE(backup.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


_CODEX_POLICY_WITHOUT_HOOKS = """\
# Managed by IT.
allowed_approval_policies = ["never"]

[sandbox]
mode = 'read-only'
"""


class TestCodexRequirementsInstallBackup:
    @pytest.fixture(autouse=True)
    def _posix_paths(self):
        with patch(f"{_G}.IS_WINDOWS", False):
            yield

    @staticmethod
    def _install(path: Path, push_key: str = "pk-first") -> bool:
        return _codex_managed_install(
            path,
            _with_push_key(CODEX_AGENT_SCAN_CMD, push_key),
            discover_command=_with_push_key(CODEX_DISCOVER_CMD, push_key),
        )

    @pytest.mark.parametrize(
        "policy", [_CODEX_ADMIN_POLICY, _CODEX_POLICY_WITHOUT_HOOKS], ids=["with-hooks", "without-hooks"]
    )
    def test_first_install_backup_is_byte_copy(self, tmp_path, policy):
        path = tmp_path / "requirements.toml"
        path.write_bytes(policy.replace("\n", "\r\n").encode("utf-8"))
        original = path.read_bytes()

        with patch(f"{_G}.rich"):
            assert self._install(path)

        assert _guard_backup(path).read_bytes() == original

    def test_first_install_backup_keeps_admins_dirs_equal_to_guards(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text(_CODEX_POLICY_WITHOUT_HOOKS + "\n[hooks]\n" + _codex_dirs_toml(path), encoding="utf-8")
        original = path.read_bytes()

        with patch(f"{_G}.rich"):
            assert self._install(path)

        assert _guard_backup(path).read_bytes() == original

    @pytest.mark.parametrize(
        "policy", [_CODEX_ADMIN_POLICY, _CODEX_POLICY_WITHOUT_HOOKS], ids=["with-hooks", "without-hooks"]
    )
    def test_reinstall_backup_is_stripped_previous_text(self, tmp_path, policy):
        # A --file path: Guard's managed_dir is derived from it, so passing the
        # real path is what lets the strip remove it.
        path = tmp_path / "custom" / "requirements.toml"
        path.parent.mkdir()
        path.write_text(policy, encoding="utf-8", newline="")  # LF on Windows too
        with patch(f"{_G}.rich"):
            self._install(path, "pk-first")
            previous = guard_module._read_codex_requirements_text(path)

            assert self._install(path, "pk-second")

        backup_text = _guard_backup(path).read_text(encoding="utf-8")
        assert backup_text == _strip_guard_from_codex_requirements(previous, path)
        assert backup_text.startswith(policy)
        if policy == _CODEX_POLICY_WITHOUT_HOOKS:
            # Only Guard's [features] flag is left behind (see _strip_guard_from_codex_requirements).
            assert backup_text == policy + "\n[features]\nhooks = true\n"
        assert "pk-second" in path.read_text(encoding="utf-8")

    def test_identical_reinstall_writes_nothing(self, tmp_path):
        path = tmp_path / "requirements.toml"
        path.write_text(_CODEX_ADMIN_POLICY, encoding="utf-8")
        with patch(f"{_G}.rich"):
            self._install(path)
        backup = _guard_backup(path)
        backup_bytes = backup.read_bytes()

        with patch(f"{_G}._backup_file") as backup_file, patch(f"{_G}._atomic_write_text") as write:
            assert self._install(path) is False

        backup_file.assert_not_called()
        write.assert_not_called()
        assert backup.read_bytes() == backup_bytes

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
    @pytest.mark.parametrize("existing_backup_mode", [None, 0o644])
    def test_backup_mode_matches_private_live_file(self, tmp_path, existing_backup_mode):
        path = tmp_path / "requirements.toml"
        path.write_text(_CODEX_ADMIN_POLICY, encoding="utf-8")
        path.chmod(0o600)
        backup = _guard_backup(path)
        with patch(f"{_G}.rich"):
            self._install(path, "pk-first")
            if existing_backup_mode is None:
                backup.unlink()
            else:
                backup.chmod(existing_backup_mode)
            old_umask = os.umask(0o022)
            try:
                assert self._install(path, "pk-second")
            finally:
                os.umask(old_umask)

        assert stat.S_IMODE(backup.stat().st_mode) == 0o600


class TestReinstallBackupRepro:
    """ADS-1612: install, re-install with another MACHINE_ID, then uninstall."""

    @staticmethod
    def _install(client: str, path: Path, machine_id: str) -> None:
        hook_client = {"claude": "claude-code"}.get(client, client)
        _install_hooks(
            client,
            hook_client,
            "pk-test",
            "https://api.snyk.io",
            path,
            "user",
            client,
            False,
            "tid-1",
            "snyk-token",
            machine_id,
            "",
        )

    @pytest.mark.parametrize("client", _BACKUP_JSON_CLIENTS)
    def test_reinstall_with_new_machine_id_then_uninstall(self, tmp_path, monkeypatch, client):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        name, _, _, user_config = _BACKUP_JSON_CASES[client]
        path = tmp_path / name
        _write(path, user_config)
        user_bytes = path.read_bytes()

        with (
            patch(f"{_G}.IS_WINDOWS", False),
            patch(f"{_G}._send_test_event", return_value=_TEST_EVENT_SENT),
            patch(f"{_G}.rich"),
        ):
            self._install(client, path, "machine-1")
            assert _guard_backup(path).read_bytes() == user_bytes
            self._install(client, path, "machine-2")
            assert guard_module._read_guard_config(guard_module._guard_config_path(path))["MACHINE_ID"] == "machine-2"
            assert json.loads(_guard_backup(path).read_text(encoding="utf-8")) == user_config
            guard_module._uninstall_single_client(client, SimpleNamespace(file=str(path)), managed=False)

        assert not _guard_backup(path).exists()
        assert json.loads(path.read_text(encoding="utf-8")) == user_config

    def test_codex_requirements_reinstall_with_new_machine_id_then_uninstall(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        path = tmp_path / "requirements.toml"
        path.write_text(_CODEX_ADMIN_POLICY, encoding="utf-8")

        with (
            patch(f"{_G}.IS_WINDOWS", False),
            patch(f"{_G}._send_test_event", return_value=_TEST_EVENT_SENT),
            patch(f"{_G}.rich"),
        ):
            self._install("codex", path, "machine-1")
            self._install("codex", path, "machine-2")
            assert guard_module._read_guard_config(guard_module._guard_config_path(path))["MACHINE_ID"] == "machine-2"
            backup_text = _guard_backup(path).read_text(encoding="utf-8")
            assert backup_text.startswith(_CODEX_ADMIN_POLICY)
            guard_module._uninstall_single_client("codex", SimpleNamespace(file=str(path)), managed=True)

        assert not _guard_backup(path).exists()
        assert path.read_text(encoding="utf-8").startswith(_CODEX_ADMIN_POLICY)


# ===================================================================
# Install backups have Guard's own name; uninstall removes only Guard's backups
# ===================================================================

_FOREIGN_BACKUP = b'{"written by": "another tool"}\r\n'
_CODEX_TOML_CASE = "codex-requirements"
_BACKUP_ALL_CASES = [*_BACKUP_JSON_CLIENTS, _CODEX_TOML_CASE]


def _legacy_guard_backup_text(client: str, path: Path) -> str:
    """What an older Guard version left in ``<path>.backup``: a copy of the file with Guard's hooks."""
    if client == _CODEX_TOML_CASE:
        return guard_module._render_codex_requirements_toml(CODEX_AGENT_SCAN_CMD, path)
    _, prepare, command, user_config = _BACKUP_JSON_CASES[client]
    scratch = path.parent / "legacy-scratch" / path.name
    _write(scratch, user_config)
    config, _, _ = prepare(command, scratch)
    shutil.rmtree(scratch.parent)
    return guard_module._dump_config_json(config)


class TestGuardOwnedBackups:
    @pytest.fixture(autouse=True)
    def _quiet_posix(self):
        with patch(f"{_G}.IS_WINDOWS", False), patch(f"{_G}.rich"):
            yield

    @staticmethod
    def _seed(case: str, tmp_path: Path) -> Path:
        if case == _CODEX_TOML_CASE:
            path = tmp_path / "requirements.toml"
            path.write_text(_CODEX_ADMIN_POLICY, encoding="utf-8")
            return path
        return TestInstallBackupWithoutGuard._seed(case, tmp_path)

    @staticmethod
    def _install(case: str, path: Path, push_key: str = "pk-first") -> None:
        if case == _CODEX_TOML_CASE:
            content, _ = _prepare_codex_managed_config(_with_push_key(CODEX_AGENT_SCAN_CMD, push_key), path)
            _write_client_config("codex", path, None, content, 0)
        else:
            TestInstallBackupWithoutGuard._install(case, path, push_key)

    @staticmethod
    def _uninstall(case: str, path: Path) -> None:
        if case == _CODEX_TOML_CASE:
            guard_module._uninstall_codex_managed(path)
        else:
            _uninstall_test_client(case, path)

    @pytest.mark.parametrize("case", _BACKUP_ALL_CASES)
    def test_install_writes_the_guard_named_backup(self, tmp_path, case):
        path = self._seed(case, tmp_path)
        original = path.read_bytes()

        self._install(case, path)

        assert _guard_backup(path).read_bytes() == original
        assert guard_module._guard_backup_path(path) == _guard_backup(path)

    @pytest.mark.parametrize("case", _BACKUP_ALL_CASES)
    def test_foreign_plain_backup_survives_install_reinstall_and_uninstall(self, tmp_path, case):
        path = self._seed(case, tmp_path)
        foreign = Path(f"{path}.backup")
        foreign.write_bytes(_FOREIGN_BACKUP)

        self._install(case, path, "pk-first")
        self._install(case, path, "pk-second")
        assert foreign.read_bytes() == _FOREIGN_BACKUP
        self._uninstall(case, path)

        assert foreign.read_bytes() == _FOREIGN_BACKUP

    @pytest.mark.parametrize("case", _BACKUP_ALL_CASES)
    def test_uninstall_removes_guard_backup(self, tmp_path, case):
        path = self._seed(case, tmp_path)
        self._install(case, path)
        assert _guard_backup(path).exists()

        with patch(f"{_G}.rich") as mock_rich:
            self._uninstall(case, path)

        assert not _guard_backup(path).exists()
        assert not _is_agent_scan_command(path.read_text(encoding="utf-8"))
        printed = " ".join(str(c.args[0]) for c in mock_rich.print.call_args_list)
        assert f"[dim]Removed Agent Guard backup {_guard_backup(path)}[/dim]" in printed

    @pytest.mark.parametrize("case", _BACKUP_ALL_CASES)
    def test_uninstall_finishes_and_warns_when_backup_cannot_be_deleted(self, tmp_path, case):
        path = self._seed(case, tmp_path)
        self._install(case, path)
        backup = _guard_backup(path)
        real_unlink = Path.unlink

        def unlink(self, *args, **kwargs):
            if self == backup:
                raise PermissionError("denied")
            return real_unlink(self, *args, **kwargs)

        with patch.object(Path, "unlink", unlink), patch(f"{_G}.rich") as mock_rich:
            self._uninstall(case, path)

        assert not _is_agent_scan_command(path.read_text(encoding="utf-8"))
        printed = " ".join(str(c.args[0]) for c in mock_rich.print.call_args_list)
        assert f"Could not remove {backup} (denied); delete it manually." in printed

    @pytest.mark.parametrize("case", _BACKUP_ALL_CASES)
    def test_uninstall_without_guard_hooks_removes_leftover_guard_backup(self, tmp_path, case):
        path = self._seed(case, tmp_path)
        before = path.read_bytes()
        _guard_backup(path).write_bytes(before)

        self._uninstall(case, path)

        assert not _guard_backup(path).exists()
        assert path.read_bytes() == before

    @pytest.mark.parametrize("case", _BACKUP_ALL_CASES)
    def test_uninstall_with_missing_config_removes_leftover_guard_backup(self, tmp_path, case):
        path = self._seed(case, tmp_path)
        _guard_backup(path).write_bytes(path.read_bytes())
        path.unlink()

        self._uninstall(case, path)

        assert not _guard_backup(path).exists()

    @pytest.mark.parametrize("case", _BACKUP_ALL_CASES)
    def test_legacy_backup_with_guard_command_removed_on_install(self, tmp_path, case):
        path = self._seed(case, tmp_path)
        legacy = Path(f"{path}.backup")
        legacy.write_text(_legacy_guard_backup_text(case, path), encoding="utf-8")
        assert "PUSH_KEY" in legacy.read_text(encoding="utf-8")

        with patch(f"{_G}.rich") as mock_rich:
            self._install(case, path)

        assert not legacy.exists()
        printed = " ".join(str(c.args[0]) for c in mock_rich.print.call_args_list)
        assert f"Removed old Agent Guard backup {legacy}" in printed

    @pytest.mark.parametrize("case", _BACKUP_ALL_CASES)
    def test_legacy_backup_with_guard_command_removed_on_up_to_date_install(self, tmp_path, case):
        path = self._seed(case, tmp_path)
        self._install(case, path)
        legacy = Path(f"{path}.backup")
        legacy.write_text(_legacy_guard_backup_text(case, path), encoding="utf-8")

        self._install(case, path)

        assert not legacy.exists()

    @pytest.mark.parametrize("case", _BACKUP_ALL_CASES)
    def test_legacy_backup_with_guard_command_removed_on_uninstall(self, tmp_path, case):
        path = self._seed(case, tmp_path)
        self._install(case, path)
        legacy = Path(f"{path}.backup")
        legacy.write_text(_legacy_guard_backup_text(case, path), encoding="utf-8")

        self._uninstall(case, path)

        assert not legacy.exists()
        assert not _guard_backup(path).exists()

    def test_legacy_backup_with_powershell_command_removed(self, tmp_path):
        path = tmp_path / "settings.json"
        _write(path, {"theme": "dark"})
        # The command shape of Guard versions that passed the values as parameters.
        command = (
            r"powershell -File 'C:\Users\me\.claude\hooks\snyk-agent-guard.ps1' -Client claude-code "
            "-PushKey 'pk-legacy' -RemoteUrl 'https://api.snyk.io'"
        )
        legacy = Path(f"{path}.backup")
        _write(legacy, {"hooks": {"Stop": [_claude_group(command)]}})

        _uninstall_test_client("claude", path)

        assert not legacy.exists()

    @pytest.mark.parametrize("case", _BACKUP_ALL_CASES)
    @pytest.mark.parametrize(
        "content",
        [
            _FOREIGN_BACKUP,
            # Mentions Guard but holds no Guard hook command (no PUSH_KEY).
            b'{"note": "uninstalled snyk-agent-guard last week"}\n',
            # Holds the command but is not UTF-8: cannot be checked, so it stays.
            b"\xff\xfe PUSH_KEY='pk' bash '/h/snyk-agent-guard.sh'\n",
        ],
        ids=["foreign", "mentions-guard", "not-utf8"],
    )
    def test_legacy_backup_without_readable_guard_command_kept(self, tmp_path, case, content):
        path = self._seed(case, tmp_path)
        legacy = Path(f"{path}.backup")
        legacy.write_bytes(content)

        self._install(case, path)
        assert legacy.read_bytes() == content
        self._uninstall(case, path)

        assert legacy.read_bytes() == content

    @pytest.mark.parametrize("client", _BACKUP_JSON_CLIENTS)
    def test_install_uninstall_cycle_leaves_only_the_original_files(self, tmp_path, monkeypatch, client):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        path = TestInstallBackupWithoutGuard._seed(client, tmp_path)
        original_bytes = path.read_bytes()
        original_files = sorted(p for p in tmp_path.rglob("*") if p.is_file())

        with patch(f"{_G}._send_test_event", return_value=_TEST_EVENT_SENT):
            TestReinstallBackupRepro._install(client, path, "machine-1")
            TestReinstallBackupRepro._install(client, path, "machine-2")
            assert _guard_backup(path).exists()
            guard_module._uninstall_single_client(client, SimpleNamespace(file=str(path)), managed=False)

        assert sorted(p for p in tmp_path.rglob("*") if p.is_file()) == original_files
        assert json.loads(path.read_bytes()) == json.loads(original_bytes)

    def test_codex_requirements_install_uninstall_cycle_leaves_only_the_original_files(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        path = tmp_path / "requirements.toml"
        path.write_text(_CODEX_ADMIN_POLICY, encoding="utf-8")
        original_files = sorted(p for p in tmp_path.rglob("*") if p.is_file())

        with patch(f"{_G}._send_test_event", return_value=_TEST_EVENT_SENT):
            TestReinstallBackupRepro._install("codex", path, "machine-1")
            TestReinstallBackupRepro._install("codex", path, "machine-2")
            assert _guard_backup(path).exists()
            guard_module._uninstall_single_client("codex", SimpleNamespace(file=str(path)), managed=True)

        assert sorted(p for p in tmp_path.rglob("*") if p.is_file()) == original_files
        # Guard's managed_dir stays while other hooks remain (see _strip_guard_from_codex_requirements).
        assert path.read_text(encoding="utf-8").startswith(_CODEX_ADMIN_POLICY)


# ===================================================================
# Uninstall leaves no Guard scaffolding behind
# ===================================================================

# client: (config file name, Guard command, user hook entry, event)
_LEFTOVER_JSON_CASES = {
    "claude": ("settings.json", AGENT_SCAN_CMD, _USER_GROUPED_HOOK, "PreToolUse"),
    "cursor": ("hooks.json", CURSOR_AGENT_SCAN_CMD, {"command": "echo user-hook"}, "preToolUse"),
    "codex": ("hooks.json", CODEX_AGENT_SCAN_CMD, _USER_GROUPED_HOOK, "PreToolUse"),
}
_LEFTOVER_JSON_CLIENTS = list(_LEFTOVER_JSON_CASES)


def _guard_entry(client: str) -> dict:
    command = _LEFTOVER_JSON_CASES[client][1]
    return _cursor_entry(command) if client == "cursor" else _claude_group(command)


class TestUninstallRemovesEmptyHooksDir:
    def _install_scripts(self, config: Path) -> Path:
        guard_module._copy_hook_script(guard_module._forwarder_script_path(config))
        guard_module._copy_hook_script(guard_module._discover_script_path(config))
        return guard_module._hooks_dir(config)

    def test_removes_hooks_dir_left_empty(self, tmp_path):
        config = tmp_path / "settings.json"
        hooks_dir = self._install_scripts(config)

        with patch(f"{_G}.rich") as mock_rich:
            guard_module._remove_hook_script("claude", config)

        assert not hooks_dir.exists()
        printed = " ".join(str(c.args[0]) for c in mock_rich.print.call_args_list)
        assert f"Removed empty directory {hooks_dir}" in printed

    def test_keeps_hooks_dir_with_other_files(self, tmp_path):
        config = tmp_path / "settings.json"
        hooks_dir = self._install_scripts(config)
        user_script = hooks_dir / "my-hook.sh"
        user_script.write_bytes(b"#!/bin/sh\necho mine\n")

        guard_module._remove_hook_script("claude", config)

        assert sorted(hooks_dir.iterdir()) == [user_script]
        assert user_script.read_bytes() == b"#!/bin/sh\necho mine\n"

    def test_keeps_hooks_dir_with_other_subdirectory(self, tmp_path):
        config = tmp_path / "settings.json"
        hooks_dir = self._install_scripts(config)
        (hooks_dir / "user").mkdir()

        guard_module._remove_hook_script("claude", config)

        assert sorted(hooks_dir.iterdir()) == [hooks_dir / "user"]


class TestUninstallRemovesGuardOnlyJsonConfig:
    @pytest.mark.parametrize("client", _LEFTOVER_JSON_CLIENTS)
    def test_file_with_only_guard_hooks_is_deleted(self, tmp_path, client):
        name, _, _, event = _LEFTOVER_JSON_CASES[client]
        path = tmp_path / name
        _write(path, {**({"version": 1} if client == "cursor" else {}), "hooks": {event: [_guard_entry(client)]}})

        with patch(f"{_G}.rich") as mock_rich:
            _uninstall_test_client(client, path)

        assert not path.exists()
        printed = " ".join(str(c.args[0]) for c in mock_rich.print.call_args_list)
        assert "Removed 1 Agent Guard hook(s)" in printed
        assert f"Removed {path}" in printed

    @pytest.mark.parametrize("client", _LEFTOVER_JSON_CLIENTS)
    def test_file_with_other_keys_is_kept(self, tmp_path, client):
        name, _, _, event = _LEFTOVER_JSON_CASES[client]
        path = tmp_path / name
        _write(path, {"theme": "dark", "hooks": {event: [_guard_entry(client)]}})

        _uninstall_test_client(client, path)

        expected = {"theme": "dark", "hooks": {}} if client == "cursor" else {"theme": "dark"}
        assert json.loads(path.read_text()) == expected

    @pytest.mark.parametrize("client", _LEFTOVER_JSON_CLIENTS)
    def test_file_with_other_hooks_is_kept(self, tmp_path, client):
        name, _, user_hook, event = _LEFTOVER_JSON_CASES[client]
        path = tmp_path / name
        base = {"version": 1} if client == "cursor" else {}
        _write(path, {**base, "hooks": {event: [user_hook, _guard_entry(client)]}})

        _uninstall_test_client(client, path)

        assert json.loads(path.read_text()) == {**base, "hooks": {event: [user_hook]}}

    @pytest.mark.parametrize("scope_dir", ["hooks", "policy.d"], ids=["user", "managed"])
    def test_github_copilot_config_with_only_guard_hooks_is_deleted(self, tmp_path, scope_dir):
        path = tmp_path / scope_dir / "snyk-agent-guard.json"
        _write(path, {"version": 1, "hooks": {"Stop": [{"type": "command", "command": COPILOT_AGENT_SCAN_CMD}]}})

        _uninstall_test_client("github-copilot", path)

        assert not path.exists()

    def test_github_copilot_config_with_user_hook_is_kept(self, tmp_path):
        path = tmp_path / "hooks" / "snyk-agent-guard.json"
        user_hook = {"type": "command", "bash": "echo user-hook"}
        guard_hook = {"type": "command", "bash": COPILOT_AGENT_SCAN_CMD}
        _write(path, {"version": 1, "hooks": {"Stop": [user_hook, guard_hook]}})

        _uninstall_test_client("github-copilot", path)

        assert json.loads(path.read_text()) == {"version": 1, "hooks": {"Stop": [user_hook]}}

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
    def test_symlinked_config_target_is_stripped(self, tmp_path):
        target = tmp_path / "dotfiles" / "settings.json"
        _write(target, {"hooks": {"Stop": [_guard_entry("claude")]}})
        link = tmp_path / "settings.json"
        link.symlink_to(target)

        _uninstall_test_client("claude", link)

        assert link.is_symlink()
        assert link.resolve() == target.resolve()
        assert json.loads(target.read_text()) == {}


class TestUninstallLeavesNothingBehind:
    @pytest.fixture(autouse=True)
    def _quiet_posix(self, monkeypatch):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        with (
            patch(f"{_G}.IS_WINDOWS", False),
            patch(f"{_G}._send_test_event", return_value=_TEST_EVENT_SENT),
            patch(f"{_G}.rich"),
        ):
            yield

    @staticmethod
    def _cycle(client: str, path: Path, *, managed: bool = False) -> None:
        TestReinstallBackupRepro._install(client, path, "machine-1")
        TestReinstallBackupRepro._install(client, path, "machine-2")
        assert guard_module._forwarder_script_path(path).exists()
        guard_module._uninstall_single_client(client, SimpleNamespace(file=str(path)), managed=managed)

    @pytest.mark.parametrize("client", _LEFTOVER_JSON_CLIENTS)
    def test_cycle_from_no_file_and_no_hooks_dir_leaves_neither(self, tmp_path, client):
        path = tmp_path / _LEFTOVER_JSON_CASES[client][0]

        self._cycle(client, path)

        assert list(tmp_path.iterdir()) == []

    @pytest.mark.parametrize("client", _LEFTOVER_JSON_CLIENTS)
    def test_cycle_keeps_user_files_in_hooks_dir(self, tmp_path, client):
        path = tmp_path / _LEFTOVER_JSON_CASES[client][0]
        user_script = tmp_path / "hooks" / "my-hook.sh"
        user_script.parent.mkdir()
        user_script.write_bytes(b"echo mine\n")

        self._cycle(client, path)

        assert sorted(p for p in tmp_path.rglob("*")) == [user_script.parent, user_script]
        assert user_script.read_bytes() == b"echo mine\n"

    @pytest.mark.parametrize("scope_dir", ["hooks", "policy.d"], ids=["user", "managed"])
    def test_github_copilot_cycle_leaves_nothing_behind(self, tmp_path, scope_dir):
        path = tmp_path / scope_dir / "snyk-agent-guard.json"

        self._cycle("github-copilot", path, managed=scope_dir == "policy.d")

        # User scope: the config sits in the hooks dir, which is then empty and removed.
        # Managed scope: the scripts' policy.d/hooks dir goes; policy.d itself is not Guard's.
        expected = [path.parent] if scope_dir == "policy.d" else []
        assert sorted(tmp_path.rglob("*")) == expected

    def test_github_copilot_cycle_keeps_user_files_in_hooks_dir(self, tmp_path):
        path = tmp_path / "hooks" / "snyk-agent-guard.json"
        user_file = path.parent / "my-hooks.json"
        user_file.parent.mkdir()
        user_file.write_bytes(b'{"version": 1}\n')

        self._cycle("github-copilot", path)

        assert sorted(tmp_path.rglob("*")) == [user_file.parent, user_file]
        assert user_file.read_bytes() == b'{"version": 1}\n'


# ===================================================================
# Machine identity (ADS_TOKEN_COMMAND, TENANT_ID, on the Guard URL)
# ===================================================================


_IDENTITY = guard_module._MachineIdentity(
    token_command="/Users/me/.local/bin/ads-installer", tenant_id="tenant", base_url="https://api.eu.snyk.io"
)
# Guard runs only an absolute token command; abspath adds the drive on Windows.
_TOKEN_COMMAND = os.path.abspath("/bin/ads-installer")
_FETCH_IDENTITY = _IDENTITY._replace(token_command=os.path.abspath(_IDENTITY.token_command))


def _fake_token_command(tmp_path: Path, body: str = "echo machine-token-123") -> Path:
    """A stand-in for the installer's `<command> token --base-url <url>`; records each run's arguments."""
    command = tmp_path / "ads-installer"
    command.write_text(
        "#!/bin/bash\n"
        f'echo "$*" >> {_shell_quote(str(tmp_path / "token-runs"))}\n'
        '[ "$1" = token ] && [ "$2" = --base-url ] || exit 2\n'
        f"{body}\n"
    )
    command.chmod(0o755)
    return command


_MACHINE_IDENTITY_CONFIG = {
    "ADS_TOKEN_COMMAND": "/Users/me/.local/bin/ads-installer",
    "REMOTE_HOOKS_BASE_URL": "https://api.eu.snyk.io",
    "TENANT_ID": "tenant",
    "MACHINE_ID": "machine",
}
# What a hostile or stale agent environment might hold; a hook with a configuration file uses none of it.
_STRAY_AGENT_ENV = {
    "PUSH_KEY": "stray-pk",
    "PUSHKEY": "stray-pk",
    "ADS_TOKEN_COMMAND": "/stray/token-command",
    "TENANT_ID": "stray-tenant",
    "REMOTE_HOOKS_BASE_URL": "http://stray.invalid",
    "MACHINE_ID": "stray-machine",
    "ADS_BASE_URL": "http://ads-base-url.invalid",
}


class TestMachineIdentityConfig:
    """Machine identity lives in the guard configuration file; the hook commands carry no values."""

    @staticmethod
    def _install(path: Path, values: dict[str, str]) -> str:
        with patch(f"{_G}.IS_WINDOWS", False):
            command = _build_hook_command(guard_module._forwarder_script_path(path), "claude-code")
        _setup_claude_hooks(command, path)
        config = guard_module._guard_config_path(path)
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_bytes(guard_module._render_guard_config(values))
        return command

    def test_config_holds_the_identity_and_no_push_key(self, tmp_path):
        path = tmp_path / "settings.json"
        command = self._install(path, _MACHINE_IDENTITY_CONFIG)

        assert "ads-installer" not in command and "tenant" not in command
        assert _is_agent_scan_command(command)
        info = _parse_command_info(command, ["Stop"], path)
        assert info["auth_type"] == "machine"
        assert info["auth_value"] == ""
        assert info["tenant_id"] == "tenant"
        assert info["host"] == "api.eu.snyk.io"

    @pytest.mark.parametrize(
        "script, legacy",
        [
            (
                "snyk-agent-guard.ps1",
                {"PushKey", "TokenCommand", "RemoteUrl", "TenantId", "MachineId", "MachineSerial"},
            ),
            (
                "snyk-agent-guard-discover.ps1",
                {"PushKey", "TokenCommand", "RemoteUrl", "TenantId", "MachineId", "MachineSerial", "AgentScanCommand"},
            ),
        ],
    )
    def test_powershell_scripts_accept_the_parameters_earlier_commands_pass(self, script, legacy):
        """PowerShell refuses to run a script with a parameter it does not declare, so a hook
        command written before the configuration file must keep running until install rewrites it."""
        declared = set(re.findall(r"\[string\]\$([A-Za-z]+)", _get_script_path(script).read_text()))
        assert legacy <= declared

    def test_push_key_in_the_config_wins(self, tmp_path):
        path = tmp_path / "settings.json"
        command = self._install(path, {**_MACHINE_IDENTITY_CONFIG, "PUSH_KEY": "pk-1"})

        info = _parse_command_info(command, ["Stop"], path)
        assert (info["auth_type"], info["auth_value"]) == ("pushkey", "pk-1")

    def test_status_shows_machine_identity(self, tmp_path):
        path = tmp_path / "settings.json"
        self._install(path, _MACHINE_IDENTITY_CONFIG)
        info = _detect_claude_install(path)
        assert info is not None and info["auth_type"] == "machine"
        with patch(f"{_G}.rich") as mock_rich:
            _print_client_status("Claude Code", path, info)
        printed = " ".join(str(c) for c in mock_rich.print.call_args_list)
        assert "Machine identity" in printed
        assert "Push Key" not in printed

    def test_uninstall_removes_machine_hooks_without_revoking(self, tmp_path, monkeypatch):
        path = tmp_path / "settings.json"
        self._install(path, _MACHINE_IDENTITY_CONFIG)
        _write(path, {**json.loads(path.read_text()), "other": 1})
        monkeypatch.setenv("SNYK_TOKEN", "snyk-tok")
        with patch(f"{_G}.revoke_push_key") as revoke, patch(f"{_G}.rich") as mock_rich:
            _run_uninstall(SimpleNamespace(client="claude", file=str(path), managed=False))
        revoke.assert_not_called()
        assert json.loads(path.read_text()) == {"other": 1}
        assert not guard_module._guard_config_path(path).exists()
        printed = " ".join(str(c) for c in mock_rich.print.call_args_list)
        assert "Push key was not revoked" not in printed


class TestMachineIdentityFromEnv:
    @pytest.fixture(autouse=True)
    def _clean_env(self, monkeypatch):
        for name in ("ADS_TOKEN_COMMAND", "ADS_BASE_URL"):
            monkeypatch.delenv(name, raising=False)

    def test_token_command_and_tenant_make_machine_mode_on_the_guard_url(self, monkeypatch):
        monkeypatch.setenv("ADS_TOKEN_COMMAND", " /bin/ads-installer ")
        # ADS_BASE_URL is not used: the base URL is the Guard URL.
        monkeypatch.setenv("ADS_BASE_URL", "https://api.us.snyk.io")
        identity = guard_module._machine_identity_from_env(" tenant ", "https://api.eu.snyk.io")
        assert identity == guard_module._MachineIdentity(
            token_command="/bin/ads-installer", tenant_id="tenant", base_url="https://api.eu.snyk.io"
        )

    @pytest.mark.parametrize("tenant", ["", "tenant"])
    def test_no_token_command_is_push_key_mode(self, monkeypatch, tenant):
        """TENANT_ID alone belongs to the push-key flow, and ADS_BASE_URL alone changes nothing."""
        monkeypatch.setenv("ADS_BASE_URL", "https://api.snyk.io")
        assert guard_module._machine_identity_from_env(tenant, "https://api.snyk.io") is None

    def test_token_command_without_a_tenant_warns_and_uses_the_push_key(self, monkeypatch, capsys):
        monkeypatch.setenv("ADS_TOKEN_COMMAND", "/bin/ads")
        assert guard_module._machine_identity_from_env("  ", "https://api.snyk.io") is None
        # rich wraps the warning at the terminal width.
        assert "TENANT_ID is not set, so Guard uses the push key" in " ".join(capsys.readouterr().out.split())

    def test_fetch_machine_auth_passes_the_base_url(self):
        with patch(f"{_G}.fetch_access_token", return_value="tok") as fetch:
            auth = guard_module._fetch_machine_auth(_FETCH_IDENTITY)
        fetch.assert_called_once_with(_FETCH_IDENTITY.token_command, "https://api.eu.snyk.io", timeout=90)
        assert auth.tenant_path("/agent-monitor/hooks/cursor") == (
            "https://api.eu.snyk.io/hidden/tenants/tenant/agent-monitor/hooks/cursor"
        )

    def test_fetch_machine_auth_refuses_a_relative_token_command(self):
        identity = guard_module._MachineIdentity("ads-installer", "tenant", "https://api.eu.snyk.io")
        with (
            patch(f"{_G}.fetch_access_token") as fetch,
            pytest.raises(guard_module.MachineAuthError, match="must be an absolute path"),
        ):
            guard_module._fetch_machine_auth(identity)
        fetch.assert_not_called()

    @pytest.mark.parametrize("token", ['to"k', "to\\k", "to\x01k", "to\x7fk"])
    def test_fetch_machine_auth_refuses_a_token_the_hook_scripts_cannot_send(self, token):
        with (
            patch(f"{_G}.fetch_access_token", return_value=token),
            pytest.raises(guard_module.MachineAuthError, match="quotes, backslashes or control characters"),
        ):
            guard_module._fetch_machine_auth(_FETCH_IDENTITY)


class TestRunInstallMachineIdentity:
    @pytest.fixture(autouse=True)
    def _env(self, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "installer-pk")  # the installer passes it for older Guard versions
        monkeypatch.setenv("ADS_TOKEN_COMMAND", _TOKEN_COMMAND)
        # Older installers still pass ADS_BASE_URL; Guard ignores it and uses --url.
        monkeypatch.setenv("ADS_BASE_URL", "https://api.us.snyk.io")
        monkeypatch.delenv("MACHINE_SERIAL", raising=False)

    @staticmethod
    def _args(tmp_path, *, managed=False, tenant_id="tid-1", url="https://api.eu.snyk.io"):
        return SimpleNamespace(
            client="claude",
            url=url,
            tenant_id=tenant_id,
            file=str(tmp_path / "config.json"),
            managed=managed,
            machine_id="machine-42",
        )

    def test_checks_the_token_before_install_and_hands_the_identity_on(self, tmp_path):
        with (
            patch(f"{_G}.fetch_access_token", return_value="tok") as fetch,
            patch(f"{_G}.mint_push_key") as mint,
            patch(f"{_G}._install_hooks") as install,
            patch(f"{_G}._send_servers_discovered_event", return_value=True) as send,
        ):
            _run_install(self._args(tmp_path))

        assert fetch.call_args_list[0] == mock_call(_TOKEN_COMMAND, "https://api.eu.snyk.io", timeout=90)
        mint.assert_not_called()
        assert install.call_args.args[2] == ""  # never the installer's push key
        assert install.call_args.kwargs["machine_identity"] == guard_module._MachineIdentity(
            token_command=_TOKEN_COMMAND, tenant_id="tid-1", base_url="https://api.eu.snyk.io"
        )
        assert "machine_auth" not in install.call_args.kwargs
        assert send.call_args.args[0] == ""
        auth = send.call_args.kwargs["machine_auth"]
        assert (auth.tenant_id, auth.base_url, auth.access_token) == ("tid-1", "https://api.eu.snyk.io", "tok")
        # Once as the install-time check, once more for the discovery event sent after every client.
        assert fetch.call_count == 2

    def test_discovery_event_is_skipped_when_the_late_token_fetch_fails(self, tmp_path):
        with (
            patch(
                f"{_G}.fetch_access_token",
                side_effect=["tok", guard_module.MachineAuthError("The token command exited with 1.")],
            ),
            patch(f"{_G}._install_hooks"),
            patch(f"{_G}._send_servers_discovered_event") as send,
            patch(f"{_G}.rich"),
        ):
            _run_install(self._args(tmp_path))
        send.assert_not_called()

    @pytest.mark.parametrize("base_url", ['https://api.snyk.io/"x', "https://api.snyk.io\\", "https://api .snyk.io"])
    def test_base_url_that_needs_quoting_fails_the_install(self, tmp_path, base_url):
        with (
            patch(f"{_G}.fetch_access_token") as fetch,
            patch(f"{_G}._install_hooks") as install,
            patch(f"{_G}.rich"),
            pytest.raises(SystemExit) as excinfo,
        ):
            _run_install(self._args(tmp_path, url=base_url))
        assert excinfo.value.code == 1
        fetch.assert_not_called()
        install.assert_not_called()

    def test_failed_token_check_fails_the_install_without_the_push_key(self, tmp_path):
        with (
            patch(
                f"{_G}.fetch_access_token",
                side_effect=guard_module.MachineAuthError("The token command exited with 1."),
            ),
            patch(f"{_G}._install_hooks") as install,
            patch(f"{_G}._send_servers_discovered_event") as send,
            patch(f"{_G}.rich") as mock_rich,
            pytest.raises(SystemExit) as excinfo,
        ):
            _run_install(self._args(tmp_path))

        assert excinfo.value.code == 1
        install.assert_not_called()
        send.assert_not_called()
        printed = " ".join(str(c) for c in mock_rich.print.call_args_list)
        assert "Machine identity check failed: The token command exited with 1." in printed
        assert not (tmp_path / "config.json").exists()

    def test_managed_install_with_machine_values_fails(self, tmp_path):
        with (
            patch(f"{_G}.fetch_access_token") as fetch,
            patch(f"{_G}._install_hooks") as install,
            patch(f"{_G}.rich") as mock_rich,
            pytest.raises(SystemExit) as excinfo,
        ):
            _run_install(self._args(tmp_path, managed=True))

        assert excinfo.value.code == 1
        fetch.assert_not_called()
        install.assert_not_called()
        assert "Managed installs use a push key" in str(mock_rich.print.call_args_list)

    def test_token_command_without_a_tenant_installs_with_the_push_key(self, tmp_path, monkeypatch):
        monkeypatch.delenv("TENANT_ID", raising=False)
        args = self._args(tmp_path, tenant_id="")
        args.guard_command = "install"
        with (
            patch(f"{_G}.fetch_access_token") as fetch,
            patch(f"{_G}._install_hooks") as install,
            patch(f"{_G}._send_servers_discovered_event", return_value=True),
            patch(f"{_G}.rich") as mock_rich,
        ):
            guard_module.run_guard(args)

        fetch.assert_not_called()
        install.assert_called_once()
        assert install.call_args.args[2] == "installer-pk"
        assert install.call_args.kwargs["machine_identity"] is None
        assert "so Guard uses the push key" in str(mock_rich.print.call_args_list)

    def test_tenant_id_that_needs_escaping_fails_the_install(self, tmp_path):
        with (
            patch(f"{_G}.fetch_access_token") as fetch,
            patch(f"{_G}.rich"),
            pytest.raises(SystemExit),
        ):
            _run_install(self._args(tmp_path, tenant_id="../other"))
        fetch.assert_not_called()


@pytest.mark.skipif(IS_WINDOWS, reason="bash forwarder")
class TestBashHookScriptMachineIdentity:
    """Integration: the real .sh script in machine identity mode against a local HTTP server.

    The values are in the configuration file next to the script. The agent's environment holds
    different ones, which the script must ignore.
    """

    @pytest.fixture(autouse=True)
    def _skip_no_bash(self):
        if not shutil.which("bash"):
            pytest.skip("bash not available")

    @staticmethod
    def _recording_curl(tmp_path: Path) -> tuple[Path, Path]:
        """A curl on PATH that records its argv, then runs the real one."""
        real = shutil.which("curl")
        assert real
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        log = tmp_path / "curl-argv"
        wrapper = bin_dir / "curl"
        wrapper.write_text(f'#!/bin/bash\nprintf "%s\\n" "$@" >> {_shell_quote(str(log))}\nexec {real} "$@"\n')
        wrapper.chmod(0o755)
        return bin_dir, log

    def _run(self, server, tmp_path, script=None, client="claude-code", path=None, **config_overrides):
        """Run the script with a configuration file built from the defaults and *config_overrides*
        (None leaves a key out)."""
        if script is None:
            script = tmp_path / "snyk-agent-guard.sh"
            shutil.copyfile(_get_script_path("snyk-agent-guard.sh"), script)
        # As guard install writes it: every key, PUSH_KEY empty.
        config = dict.fromkeys(guard_module._GUARD_CONFIG_KEYS, "")
        config.update({"REMOTE_HOOKS_BASE_URL": server + "/", "MACHINE_ID": "machine-42", "TENANT_ID": "tenant-1"})
        if "ADS_TOKEN_COMMAND" not in config_overrides:
            config["ADS_TOKEN_COMMAND"] = str(_fake_token_command(tmp_path))
        config.update(config_overrides)
        (script.parent / guard_module.GUARD_CONFIG_NAME).write_text(
            "".join(f"{k}={v}\n" for k, v in config.items() if v is not None)
        )
        env = {"PATH": path or "/usr/bin:/bin:/usr/local/bin", **_STRAY_AGENT_ENV}
        return subprocess.run(
            ["bash", str(script), "--client", client],
            input='{"hook_event_name":"PreToolUse","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=20,
            env=env,
        )

    @pytest.mark.parametrize("client", ["claude-code", "cursor", "codex", "github-copilot"])
    def test_sends_to_the_tenant_route_with_a_bearer_token(self, hook_server, tmp_path, client):
        bin_dir, curl_log = self._recording_curl(tmp_path)
        result = self._run(hook_server, tmp_path, client=client, path=f"{bin_dir}:/usr/bin:/bin:/usr/local/bin")

        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {"ok": True}
        req = _HookHandler.last_request
        assert req["path"] == f"/hidden/tenants/tenant-1/agent-monitor/hooks/{client}?version=2025-11-11"
        assert req["headers"]["Authorization"] == "Bearer machine-token-123"
        assert "X-Client-Id" not in req["headers"]
        assert json.loads(req["headers"]["X-User"])["identifier"] == "machine-42"
        assert req["body"].startswith("base64:")
        base_url = hook_server + "/"
        assert (tmp_path / "token-runs").read_text() == f"token --base-url {base_url}\n"
        # The token reaches curl through a config pipe, never its argv, and is never printed.
        argv = curl_log.read_text()
        assert "machine-token-123" not in argv
        assert "stray-pk" not in argv
        assert "machine-token-123" not in result.stderr + result.stdout

    def test_push_key_wins_over_a_token_command(self, hook_server, tmp_path):
        # No trailing slash here: the push-key route does not strip one, and http.server would
        # hide the resulting "//" by collapsing it.
        result = self._run(hook_server, tmp_path, PUSH_KEY="pk-1234", REMOTE_HOOKS_BASE_URL=hook_server)
        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert req["path"] == "/hidden/agent-monitor/hooks/claude-code?version=2025-11-11"
        assert req["headers"]["X-Client-Id"] == "pk-1234"
        assert "Authorization" not in req["headers"]
        assert not (tmp_path / "token-runs").exists()

    def test_token_written_in_pieces_is_one_token(self, hook_server, tmp_path):
        token_command = _fake_token_command(tmp_path, "printf machine-; sleep 0.2; printf 'token-123\\n'")
        result = self._run(hook_server, tmp_path, ADS_TOKEN_COMMAND=str(token_command))
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["Authorization"] == "Bearer machine-token-123"

    def test_runs_the_token_command_on_every_invocation(self, hook_server, tmp_path):
        self._run(hook_server, tmp_path)
        self._run(hook_server, tmp_path)
        assert len((tmp_path / "token-runs").read_text().splitlines()) == 2

    @pytest.mark.parametrize(
        "body, reason",
        [
            ("echo partial-token; exit 3", "token command failed (exit 3)"),
            ("echo 'two words'", "no single access token"),
            ("echo one; echo two", "no single access token"),
            ("printf ''", "no single access token"),
            ("echo 'quote\"d'", "no single access token"),
        ],
    )
    def test_failed_token_command_fails_open_without_the_push_key(self, hook_server, tmp_path, body, reason):
        _fake_token_command(tmp_path, body)
        result = self._run(hook_server, tmp_path, ADS_TOKEN_COMMAND=str(tmp_path / "ads-installer"))

        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request is None  # no request at all, so never the push key
        assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
        assert len(result.stderr.strip().splitlines()) == 1
        assert reason in result.stderr
        assert "failing open" in result.stderr
        assert "partial-token" not in result.stderr

    def test_missing_token_command_fails_open(self, hook_server, tmp_path):
        result = self._run(hook_server, tmp_path, client="cursor", ADS_TOKEN_COMMAND=str(tmp_path / "missing"))

        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request is None
        assert result.stdout == ""  # Cursor gets nothing on stdout
        assert "token command failed" in result.stderr

    def test_relative_token_command_is_refused(self, hook_server, tmp_path):
        _fake_token_command(tmp_path)
        result = self._run(hook_server, tmp_path, client="cursor", ADS_TOKEN_COMMAND="ads-installer")

        _assert_generic_fail_open(result)
        assert _HookHandler.last_request is None
        assert not (tmp_path / "token-runs").exists()

    def test_hung_token_command_fails_open_within_the_budget(self, hook_server, tmp_path):
        script = _forwarder_with_budget(tmp_path, "snyk-agent-guard.sh", 1)
        # A child still holding stdout must not hold the hook either.
        _fake_token_command(tmp_path, "sleep 30 & sleep 30")

        started = time.monotonic()
        result = self._run(hook_server, tmp_path, script=script, ADS_TOKEN_COMMAND=str(tmp_path / "ads-installer"))

        assert time.monotonic() - started < 10
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request is None
        assert "token command did not finish in time" in result.stderr

    @pytest.mark.parametrize("missing", ["TENANT_ID", "REMOTE_HOOKS_BASE_URL"])
    def test_partial_machine_identity_fails_open(self, hook_server, tmp_path, missing):
        """The environment's value does not fill in one the file leaves empty."""
        result = self._run(hook_server, tmp_path, **{missing: ""})

        _assert_generic_fail_open(result)
        assert _HookHandler.last_request is None
        assert not (tmp_path / "token-runs").exists()

    def test_tenant_id_that_needs_escaping_fails_open(self, hook_server, tmp_path):
        result = self._run(hook_server, tmp_path, TENANT_ID="../other")

        _assert_generic_fail_open(result)
        assert not (tmp_path / "token-runs").exists()

    def test_http_error_on_the_tenant_route_fails_open(self, error_hook_server, tmp_path):
        result = self._run(error_hook_server, tmp_path)

        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
        assert "HTTP 500" in result.stderr

    @pytest.mark.parametrize("direct", [False, True], ids=["saved-command", "install-test"])
    def test_installed_command_and_install_test_event_use_the_token(self, hook_server, tmp_path, direct, monkeypatch):
        monkeypatch.setenv("PUSH_KEY", "installer-pk")
        script = tmp_path / "hooks" / "snyk-agent-guard.sh"
        script.parent.mkdir()
        shutil.copyfile(_get_script_path("snyk-agent-guard.sh"), script)
        (script.parent / guard_module.GUARD_CONFIG_NAME).write_bytes(
            guard_module._render_guard_config(
                {
                    "ADS_TOKEN_COMMAND": str(_fake_token_command(tmp_path)),
                    "REMOTE_HOOKS_BASE_URL": hook_server,
                    "TENANT_ID": "tenant-1",
                    "MACHINE_ID": "machine-42",
                }
            )
        )
        payload = '{"hook_event_name":"test","session_id":"s1"}'
        with patch(f"{_G}.IS_WINDOWS", False):
            if direct:
                ok, detail = guard_module._invoke_hook_script(script, "cursor", payload)
                assert ok, detail
            else:
                command = _build_hook_command(script, "cursor")
                result = subprocess.run(
                    ["bash", "-c", command], input=payload, capture_output=True, text=True, timeout=10
                )
                assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert req["path"] == "/hidden/tenants/tenant-1/agent-monitor/hooks/cursor?version=2025-11-11"
        assert req["headers"]["Authorization"] == "Bearer machine-token-123"
        assert "X-Client-Id" not in req["headers"]


@pytest.mark.skipif(IS_WINDOWS, reason="bash forwarder")
class TestInstallSwitchesAuthModes:
    """Re-running guard install in the other mode rewrites the configuration file; the hook
    commands, which carry no values, stay the same."""

    @pytest.fixture(autouse=True)
    def _env(self, monkeypatch, tmp_path):
        if not shutil.which("bash"):
            pytest.skip("bash not available")
        for name in ("ADS_TOKEN_COMMAND", "ADS_BASE_URL", "PUSH_KEY", "MACHINE_SERIAL", "TENANT_ID"):
            monkeypatch.delenv(name, raising=False)
        agent_scan = tmp_path / "bin" / "snyk-agent-scan"
        agent_scan.parent.mkdir()
        agent_scan.write_text("#!/bin/sh\n")
        agent_scan.chmod(0o755)
        monkeypatch.setenv("AGENT_SCAN_COMMAND", str(agent_scan))

    def _install(self, tmp_path, server, *, machine: bool, monkeypatch):
        if machine:
            monkeypatch.setenv("ADS_TOKEN_COMMAND", str(_fake_token_command(tmp_path)))
            monkeypatch.setenv("PUSH_KEY", "installer-pk")
        else:
            monkeypatch.delenv("ADS_TOKEN_COMMAND", raising=False)
            monkeypatch.setenv("PUSH_KEY", "pk-1234")
        args = SimpleNamespace(
            client="claude",
            url=server,
            tenant_id="tenant-1",
            file=str(tmp_path / "settings.json"),
            managed=False,
            machine_id="machine-42",
        )
        with (
            patch(f"{_G}.IS_WINDOWS", False),
            patch(f"{_G}._send_servers_discovered_event", return_value=True),
            patch(f"{_G}._has_success_payload", return_value=True),
        ):
            _run_install(args)
        return _HookHandler.last_request

    def _commands(self, tmp_path) -> list[str]:
        hooks = json.loads((tmp_path / "settings.json").read_text())["hooks"]
        return [h["command"] for groups in hooks.values() for g in groups for h in g["hooks"]]

    def _config(self, tmp_path) -> dict[str, str]:
        return guard_module._read_guard_config(guard_module._guard_config_path(tmp_path / "settings.json"))

    def test_push_key_to_machine_and_back(self, tmp_path, hook_server, monkeypatch):
        self._install(tmp_path, hook_server, machine=False, monkeypatch=monkeypatch)
        push_commands = self._commands(tmp_path)
        push_config = self._config(tmp_path)
        assert push_config["PUSH_KEY"] == "pk-1234"
        assert push_config["ADS_TOKEN_COMMAND"] == ""  # written empty, so the environment can't add one

        test_event = self._install(tmp_path, hook_server, machine=True, monkeypatch=monkeypatch)
        assert test_event["path"] == "/hidden/tenants/tenant-1/agent-monitor/hooks/claude-code?version=2025-11-11"
        assert test_event["headers"]["Authorization"] == "Bearer machine-token-123"
        assert "X-Client-Id" not in test_event["headers"]
        assert self._commands(tmp_path) == push_commands
        machine_config = self._config(tmp_path)
        assert machine_config["PUSH_KEY"] == ""  # written empty, so the agent's PUSH_KEY can't win
        assert machine_config["ADS_TOKEN_COMMAND"] == str(tmp_path / "ads-installer")
        assert machine_config["TENANT_ID"] == "tenant-1"
        assert machine_config["REMOTE_HOOKS_BASE_URL"] == hook_server
        assert "installer-pk" not in guard_module._guard_config_path(tmp_path / "settings.json").read_text()

        self._install(tmp_path, hook_server, machine=False, monkeypatch=monkeypatch)
        assert self._commands(tmp_path) == push_commands
        assert self._config(tmp_path) == push_config

    def test_rejected_tenant_route_test_event_fails_the_install(self, tmp_path, hook_server, monkeypatch):
        """The test server answers without "success": true, as agent-monitor does for a rejected credential."""
        monkeypatch.setenv("ADS_TOKEN_COMMAND", str(_fake_token_command(tmp_path)))
        args = SimpleNamespace(
            client="claude",
            url=hook_server,
            tenant_id="tenant-1",
            file=str(tmp_path / "settings.json"),
            managed=False,
            machine_id="machine-42",
        )
        with (
            patch(f"{_G}.IS_WINDOWS", False),
            patch(f"{_G}._send_servers_discovered_event", return_value=True),
            pytest.raises(SystemExit) as excinfo,
        ):
            _run_install(args)
        assert excinfo.value.code == 1
        assert not (tmp_path / "settings.json").exists()
        # A first install leaves no configuration file behind either.
        assert not guard_module._guard_config_path(tmp_path / "settings.json").exists()
        assert _HookHandler.last_request["headers"]["Authorization"] == "Bearer machine-token-123"

    def test_no_config_file_is_refused_with_machine_identity(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ADS_TOKEN_COMMAND", str(_fake_token_command(tmp_path)))
        args = SimpleNamespace(
            client="claude",
            url="https://api.snyk.io",
            tenant_id="tenant-1",
            file=str(tmp_path / "settings.json"),
            managed=False,
            machine_id="machine-42",
            no_config_file=True,
            env_placeholder=["PUSH_KEY=SNYK_PUSH_KEY"],
        )
        with patch(f"{_G}.rich") as mock_rich, pytest.raises(SystemExit):
            _run_install(args)
        assert "--no-config-file is only for push-key installs" in str(mock_rich.print.call_args)
        assert not (tmp_path / "token-runs").exists()
        assert not (tmp_path / "settings.json").exists()


def _fake_ps_token_command(tmp_path: Path, lines: tuple[str, ...] = ("machine-token-123",), exit_code: int = 0) -> Path:
    """A stand-in for `<command> token --base-url <url>` that the .ps1 scripts can start.

    A .cmd on Windows, a bash script elsewhere (pwsh). Each run appends its arguments to
    ``token-runs``; it exits 2 unless called as ``token --base-url <url>``.
    """
    runs = tmp_path / "token-runs"
    if IS_WINDOWS:
        command = tmp_path / "ads-installer.cmd"
        body = [
            "@echo off",
            f'echo %*>> "{runs}"',
            'if not "%~1"=="token" exit /b 2',
            'if not "%~2"=="--base-url" exit /b 2',
            *(f"echo {line}" for line in lines),
            f"exit /b {exit_code}",
        ]
        command.write_text("\r\n".join(body) + "\r\n")
    else:
        command = tmp_path / "ads-installer"
        body = [
            "#!/bin/bash",
            f'echo "$*" >> {_shell_quote(str(runs))}',
            '[ "$1" = token ] && [ "$2" = --base-url ] || exit 2',
            *(f"echo {_shell_quote(line)}" for line in lines),
            f"exit {exit_code}",
        ]
        command.write_text("\n".join(body) + "\n")
        command.chmod(0o755)
    return command


class TestPowerShellHookScriptMachineIdentity:
    """Integration: the real .ps1 forwarder in machine identity mode against a local HTTP server.

    Mirrors TestBashHookScriptMachineIdentity. The values come from snyk-agent-guard.conf next to
    the script, as guard install writes it; the agent's environment is ignored.
    """

    @pytest.fixture(autouse=True)
    def _skip_no_powershell(self):
        if not shutil.which("powershell") and not shutil.which("pwsh"):
            pytest.skip("powershell not available")

    @staticmethod
    def _ps_cmd():
        return "powershell" if shutil.which("powershell") else "pwsh"

    @staticmethod
    def _env(**overrides: str | None) -> dict[str, str]:
        names = ("PUSH_KEY", "PUSHKEY", "ADS_TOKEN_COMMAND", "TENANT_ID", "REMOTE_HOOKS_BASE_URL", "MACHINE_ID")
        env = {k: v for k, v in os.environ.items() if k not in names}
        env.update({k: v for k, v in overrides.items() if v is not None})
        return env

    def _run(self, tmp_path: Path, config: dict[str, str], client: str = "claude-code", env: dict | None = None):
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir(exist_ok=True)
        script = hooks_dir / "snyk-agent-guard.ps1"
        shutil.copyfile(_get_script_path("snyk-agent-guard.ps1"), script)
        (hooks_dir / guard_module.GUARD_CONFIG_NAME).write_bytes(guard_module._render_guard_config(config))
        return subprocess.run(
            [self._ps_cmd(), "-NoProfile", "-File", str(script), "-Client", client],
            input='{"hook_event_name":"PreToolUse","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=30,
            env=env if env is not None else self._env(),
        )

    @staticmethod
    def _machine_config(server: str, token_command: Path | str, **overrides: str | None) -> dict[str, str]:
        config: dict[str, str | None] = {
            "ADS_TOKEN_COMMAND": str(token_command),
            "REMOTE_HOOKS_BASE_URL": server + "/",
            "TENANT_ID": "tenant-1",
            "MACHINE_ID": "machine-42",
        }
        config.update(overrides)
        return {k: v for k, v in config.items() if v is not None}

    @pytest.mark.parametrize("client", ["claude-code", "cursor", "codex", "github-copilot"])
    def test_sends_to_the_tenant_route_with_a_bearer_token(self, hook_server, tmp_path, client):
        result = self._run(tmp_path, self._machine_config(hook_server, _fake_ps_token_command(tmp_path)), client)

        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {"ok": True}
        req = _HookHandler.last_request
        assert req["path"] == f"/hidden/tenants/tenant-1/agent-monitor/hooks/{client}?version=2025-11-11"
        assert req["headers"]["Authorization"] == "Bearer machine-token-123"
        assert "X-Client-Id" not in req["headers"]
        assert json.loads(req["headers"]["X-User"])["identifier"] == "machine-42"
        assert req["body"].startswith("base64:")
        runs = (tmp_path / "token-runs").read_text().splitlines()
        assert len(runs) == 1
        assert runs[0].startswith("token --base-url ")
        assert hook_server in runs[0]
        assert "machine-token-123" not in result.stderr + result.stdout

    def test_a_machine_identity_in_the_environment_is_ignored(self, hook_server, tmp_path):
        """With a push key in the configuration file, the agent's ADS_TOKEN_COMMAND changes nothing."""
        env = self._env(ADS_TOKEN_COMMAND=str(_fake_ps_token_command(tmp_path)), TENANT_ID="tenant-1")
        config = {"PUSH_KEY": "pk-1234", "REMOTE_HOOKS_BASE_URL": hook_server, "MACHINE_ID": "machine-42"}
        result = self._run(tmp_path, config, env=env)

        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-1234"
        assert not (tmp_path / "token-runs").exists()

    def test_push_key_in_the_config_wins_over_a_token_command(self, hook_server, tmp_path):
        config = self._machine_config(
            hook_server, _fake_ps_token_command(tmp_path), PUSH_KEY="pk-1234", REMOTE_HOOKS_BASE_URL=hook_server
        )
        result = self._run(tmp_path, config)

        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert req["path"] == "/hidden/agent-monitor/hooks/claude-code?version=2025-11-11"
        assert req["headers"]["X-Client-Id"] == "pk-1234"
        assert "Authorization" not in req["headers"]
        assert not (tmp_path / "token-runs").exists()

    def test_a_push_key_in_the_environment_is_ignored(self, hook_server, tmp_path):
        """A PUSH_KEY in the agent's environment cannot change a machine identity hook."""
        env = self._env(PUSH_KEY="stray-pk", PUSHKEY="stray-pk")
        result = self._run(tmp_path, self._machine_config(hook_server, _fake_ps_token_command(tmp_path)), env=env)

        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert req["headers"]["Authorization"] == "Bearer machine-token-123"
        assert "X-Client-Id" not in req["headers"]
        assert "stray-pk" not in json.dumps(req["headers"])

    def test_runs_the_token_command_on_every_invocation(self, hook_server, tmp_path):
        config = self._machine_config(hook_server, _fake_ps_token_command(tmp_path))
        self._run(tmp_path, config)
        self._run(tmp_path, config)
        assert len((tmp_path / "token-runs").read_text().splitlines()) == 2

    @pytest.mark.parametrize(
        "lines, exit_code, reason",
        [
            (("partial-token",), 3, "token command failed (exit 3)"),
            (("two words",), 0, "no single access token"),
            (("one", "two"), 0, "no single access token"),
            ((), 0, "no single access token"),
        ],
    )
    def test_failed_token_command_fails_open(self, hook_server, tmp_path, lines, exit_code, reason):
        token_command = _fake_ps_token_command(tmp_path, lines, exit_code)
        result = self._run(tmp_path, self._machine_config(hook_server, token_command))

        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request is None
        assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
        assert reason in result.stderr
        assert "failing open" in result.stderr
        assert "partial-token" not in result.stderr

    def test_missing_token_command_fails_open(self, hook_server, tmp_path):
        result = self._run(tmp_path, self._machine_config(hook_server, tmp_path / "missing"), client="cursor")

        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request is None
        assert result.stdout == ""  # Cursor gets nothing on stdout
        assert "token command could not run" in result.stderr

    def test_relative_token_command_is_refused(self, hook_server, tmp_path):
        _fake_ps_token_command(tmp_path)
        result = self._run(tmp_path, self._machine_config(hook_server, "ads-installer"), client="cursor")

        _assert_generic_fail_open(result)
        assert _HookHandler.last_request is None
        assert not (tmp_path / "token-runs").exists()

    @pytest.mark.parametrize("missing", ["TENANT_ID", "REMOTE_HOOKS_BASE_URL"])
    def test_partial_machine_identity_fails_open(self, hook_server, tmp_path, missing):
        config = self._machine_config(hook_server, _fake_ps_token_command(tmp_path), **{missing: None})
        result = self._run(tmp_path, config)

        _assert_generic_fail_open(result)
        assert _HookHandler.last_request is None
        assert not (tmp_path / "token-runs").exists()

    def test_tenant_id_that_needs_escaping_fails_open(self, hook_server, tmp_path):
        config = self._machine_config(hook_server, _fake_ps_token_command(tmp_path), TENANT_ID="../other")
        result = self._run(tmp_path, config)

        _assert_generic_fail_open(result)
        assert _HookHandler.last_request is None
        assert not (tmp_path / "token-runs").exists()

    def test_http_error_on_the_tenant_route_fails_open(self, error_hook_server, tmp_path):
        result = self._run(tmp_path, self._machine_config(error_hook_server, _fake_ps_token_command(tmp_path)))

        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
        assert "boom" not in result.stdout
        assert "failing open" in result.stderr


class TestPowerShellDiscoveryHookScriptMachineIdentity:
    """The discover .ps1 hands the machine identity from its configuration file to `guard discover`."""

    @pytest.fixture(autouse=True)
    def _skip_no_powershell(self):
        if not shutil.which("powershell") and not shutil.which("pwsh"):
            pytest.skip("powershell not available")

    @staticmethod
    def _ps_cmd():
        return "powershell" if shutil.which("powershell") else "pwsh"

    @staticmethod
    def _env_recording_stub(tmp_path: Path) -> tuple[Path, Path]:
        """A `snyk-agent-scan` stub that writes the auth environment it sees as JSON."""
        record = tmp_path / "seen-env.json"
        helper = tmp_path / "record_env.py"
        names = ["PUSH_KEY", "PUSHKEY", "ADS_TOKEN_COMMAND", "TENANT_ID", "REMOTE_HOOKS_BASE_URL", "MACHINE_ID"]
        helper.write_text(
            "import json, os\n"
            f"with open({str(record)!r}, 'w') as fh:\n"
            f"    json.dump({{n: os.environ.get(n) for n in {names!r}}}, fh)\n"
        )
        if IS_WINDOWS:
            stub = tmp_path / "snyk-agent-scan.cmd"
            stub.write_text(f'@echo off\r\n"{sys.executable}" "{helper}" %*\r\n')
        else:
            stub = tmp_path / "snyk-agent-scan"
            stub.write_text(f'#!/bin/sh\nexec {_shell_quote(sys.executable)} {_shell_quote(str(helper))} "$@"\n')
            stub.chmod(0o755)
        return stub, record

    def _run(self, tmp_path: Path, config: dict[str, str], env: dict[str, str]):
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir(exist_ok=True)
        script = hooks_dir / "snyk-agent-guard-discover.ps1"
        shutil.copyfile(_get_script_path("snyk-agent-guard-discover.ps1"), script)
        (hooks_dir / guard_module.GUARD_CONFIG_NAME).write_bytes(guard_module._render_guard_config(config))
        return subprocess.run(
            [self._ps_cmd(), "-NoProfile", "-File", str(script), "-Client", "cursor"],
            input="{}",
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )

    def test_machine_identity_reaches_guard_discover_without_an_ambient_push_key(self, tmp_path):
        stub, record = self._env_recording_stub(tmp_path)
        config = {
            "ADS_TOKEN_COMMAND": "/opt/ads/ads-installer",
            "TENANT_ID": "tenant-1",
            "REMOTE_HOOKS_BASE_URL": "https://api.eu.snyk.io",
            "MACHINE_ID": "machine-42",
            "AGENT_SCAN_COMMAND": str(stub),
        }
        result = self._run(tmp_path, config, {**os.environ, "PUSH_KEY": "stray-pk", "PUSHKEY": "stray-pk"})

        assert result.returncode == 0, result.stderr
        seen = json.loads(record.read_text())
        assert seen["ADS_TOKEN_COMMAND"] == "/opt/ads/ads-installer"
        assert seen["TENANT_ID"] == "tenant-1"
        assert seen["REMOTE_HOOKS_BASE_URL"] == "https://api.eu.snyk.io"
        assert seen["MACHINE_ID"] == "machine-42"
        # `guard discover` lets a push key win, so the agent's one must not reach it. (It reads
        # only PUSH_KEY, so an inherited PUSHKEY changes nothing.)
        assert not seen["PUSH_KEY"]

    def test_push_key_hook_keeps_its_push_key(self, tmp_path):
        stub, record = self._env_recording_stub(tmp_path)
        config = {
            "PUSH_KEY": "pk-1234",
            "REMOTE_HOOKS_BASE_URL": "https://api.eu.snyk.io",
            "MACHINE_ID": "machine-42",
            "AGENT_SCAN_COMMAND": str(stub),
        }
        env = {k: v for k, v in os.environ.items() if k != "ADS_TOKEN_COMMAND"}
        result = self._run(tmp_path, config, {**env, "ADS_TOKEN_COMMAND": "/stray/ads-installer"})

        assert result.returncode == 0, result.stderr
        seen = json.loads(record.read_text())
        assert seen["PUSH_KEY"] == "pk-1234"
        assert not seen["ADS_TOKEN_COMMAND"]


class TestRunDiscoverMachineIdentity:
    @pytest.fixture(autouse=True)
    def _env(self, monkeypatch):
        monkeypatch.setenv("MACHINE_ID", "machine-42")
        monkeypatch.setenv("PUSH_KEY", "")  # the machine identity hook command clears it
        monkeypatch.setenv("ADS_TOKEN_COMMAND", _TOKEN_COMMAND)
        monkeypatch.setenv("TENANT_ID", "tenant-1")
        monkeypatch.setenv("REMOTE_HOOKS_BASE_URL", "https://api.eu.snyk.io")
        monkeypatch.setenv("ADS_BASE_URL", "https://api.us.snyk.io")  # ignored

    @staticmethod
    def _args():
        return SimpleNamespace(guard_command="discover", url=None, client="claude-code", scope="servers")

    def test_token_authenticates_the_event_and_the_push_key_is_never_sent(self):
        with (
            patch(f"{_G}.fetch_access_token", return_value="tok") as fetch,
            patch(f"{_G}._discover_servers_payload", return_value=[]),
            patch(f"{_G}.send_hook_event", return_value=(True, "")) as send,
            patch(f"{_G}.rich"),
        ):
            assert guard_module.run_guard(self._args()) == 0

        # The hook budget also covers discovery, so the token gets less than the scan default.
        fetch.assert_called_once_with(_TOKEN_COMMAND, "https://api.eu.snyk.io", timeout=10.0)
        assert send.call_args.args[2] == ""
        auth = send.call_args.kwargs["machine_auth"]
        assert (auth.tenant_id, auth.base_url, auth.access_token) == ("tenant-1", "https://api.eu.snyk.io", "tok")

    def test_failed_token_command_sends_nothing(self):
        with (
            patch(
                f"{_G}.fetch_access_token",
                side_effect=guard_module.MachineAuthError("The token command exited with 1."),
            ),
            patch(f"{_G}._discover_servers_payload") as discover,
            patch(f"{_G}.send_hook_event") as send,
            patch(f"{_G}.rich"),
        ):
            assert guard_module.run_guard(self._args()) == 1
        discover.assert_not_called()
        send.assert_not_called()

    def test_push_key_wins_over_ambient_machine_values(self, monkeypatch):
        """A push-key hook's discovery keeps the push key when ADS_TOKEN_COMMAND leaks in from the agent."""
        monkeypatch.setenv("PUSH_KEY", "pk-1234")
        monkeypatch.delenv("TENANT_ID")
        with (
            patch(f"{_G}.fetch_access_token") as fetch,
            patch(f"{_G}._discover_servers_payload", return_value=[]),
            patch(f"{_G}.send_hook_event", return_value=(True, "")) as send,
            patch(f"{_G}.rich"),
        ):
            assert guard_module.run_guard(self._args()) == 0
        fetch.assert_not_called()
        assert send.call_args.args[2] == "pk-1234"
        assert send.call_args.kwargs["machine_auth"] is None

    def test_token_command_without_a_tenant_needs_a_push_key(self, monkeypatch):
        """Without TENANT_ID it is push-key mode, so discovery with no push key fails as before."""
        monkeypatch.delenv("TENANT_ID")
        monkeypatch.delenv("PUSH_KEY", raising=False)
        with (
            patch(f"{_G}.fetch_access_token") as fetch,
            patch(f"{_G}.send_hook_event") as send,
            patch(f"{_G}.rich") as mock_rich,
        ):
            assert guard_module.run_guard(self._args()) == 1
        fetch.assert_not_called()
        send.assert_not_called()
        assert "PUSH_KEY is required" in str(mock_rich.print.call_args_list)


# ===================================================================


class TestHookConfigFile:
    def test_render_writes_every_key_in_a_fixed_order(self):
        """An unset key is written empty: a key the file lacks would come from the environment."""
        content = guard_module._render_guard_config(
            {"MACHINE_ID": "m", "PUSH_KEY": "pk", "TENANT_ID": "", "REMOTE_HOOKS_BASE_URL": "https://x/?a=b"}
        )
        lines = content.decode().splitlines()
        assert lines[0].startswith("#")
        assert lines[1:] == [
            "PUSH_KEY=pk",
            "ADS_TOKEN_COMMAND=",
            "REMOTE_HOOKS_BASE_URL=https://x/?a=b",
            "TENANT_ID=",
            "MACHINE_ID=m",
            "MACHINE_SERIAL=",
            "AGENT_SCAN_COMMAND=",
            "INSTALL_SOURCE=",
            "INSTALL_MODE=",
            "OS=",
            "ARCH=",
        ]

    @pytest.mark.parametrize("bad", ["a\nPUSH_KEY=evil", "a\rb", "a\0b"])
    def test_render_rejects_line_breaks_and_nul(self, bad):
        with pytest.raises(ValueError, match="MACHINE_ID"):
            guard_module._render_guard_config({"PUSH_KEY": "pk", "MACHINE_ID": bad})

    def test_parse_matches_the_scripts(self):
        text = "# comment=ignored\nPUSH_KEY=pk=with=equals\nUNKNOWN=x\nno equals sign\nMACHINE_ID=\n"
        assert guard_module._parse_guard_config(text) == {"PUSH_KEY": "pk=with=equals", "MACHINE_ID": ""}

    def test_read_missing_file_is_empty(self, tmp_path):
        assert guard_module._read_guard_config(tmp_path / "missing.conf") == {}

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX modes")
    @pytest.mark.parametrize(
        "mode, umask, expected",
        [
            (0o600, 0o022, 0o600),  # user install
            (0o640, 0o022, 0o640),  # managed, next to a 0640 agent config
            (None, 0o022, 0o644),  # fresh managed install
            (None, 0o077, 0o600),  # fresh managed install under a restrictive umask
            (None, 0o000, 0o644),  # never wider than 0644, even with no umask
        ],
    )
    def test_write_creates_the_directory_and_sets_the_mode(self, tmp_path, mode, umask, expected):
        path = tmp_path / "hooks" / guard_module.GUARD_CONFIG_NAME
        old_umask = os.umask(umask)
        try:
            with patch(f"{_G}.rich"):
                assert guard_module._write_guard_config(path, b"PUSH_KEY=pk\n", mode=mode) is True
        finally:
            os.umask(old_umask)
        assert path.read_bytes() == b"PUSH_KEY=pk\n"
        assert stat.S_IMODE(path.stat().st_mode) == expected
        assert [p.name for p in path.parent.iterdir()] == [path.name]

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX modes")
    def test_umask_mode_does_not_widen_an_existing_narrower_file(self, tmp_path):
        path = tmp_path / guard_module.GUARD_CONFIG_NAME
        path.write_bytes(b"PUSH_KEY=old\n")
        path.chmod(0o666)
        old_umask = os.umask(0o077)
        try:
            with patch(f"{_G}.rich"):
                assert guard_module._write_guard_config(path, b"PUSH_KEY=pk\n", mode=None) is True
        finally:
            os.umask(old_umask)
        # The existing file's mode is not copied: the new one is created 0644 less the umask.
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    def test_atomic_write_refuses_mode_and_create_mode_together(self, tmp_path):
        with pytest.raises(AssertionError):
            guard_module._atomic_write_text(tmp_path / "f", "x", mode=0o600, create_mode=0o644)

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX modes")
    def test_write_leaves_an_unchanged_file_alone(self, tmp_path):
        path = tmp_path / guard_module.GUARD_CONFIG_NAME
        path.write_bytes(b"PUSH_KEY=pk\n")
        path.chmod(0o600)
        assert guard_module._write_guard_config(path, b"PUSH_KEY=pk\n", mode=0o600) is False
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX modes")
    def test_write_fixes_the_mode_of_unchanged_content(self, tmp_path):
        path = tmp_path / guard_module.GUARD_CONFIG_NAME
        path.write_bytes(b"PUSH_KEY=pk\n")
        path.chmod(0o644)
        with patch(f"{_G}.rich"):
            assert guard_module._write_guard_config(path, b"PUSH_KEY=pk\n", mode=0o600) is True
        assert path.read_bytes() == b"PUSH_KEY=pk\n"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX ownership")
    def test_write_gives_the_file_to_its_owner_before_moving_it_into_place(self, tmp_path):
        path = tmp_path / guard_module.GUARD_CONFIG_NAME
        events: list[tuple] = []
        real_replace = os.replace

        def fchown(fd, uid, gid):
            events.append(("fchown", type(fd), uid, gid))

        def replace(src, dst):
            events.append(("replace", Path(dst).name))
            real_replace(src, dst)

        with (
            patch(f"{_G}.os.fchown", side_effect=fchown),
            patch(f"{_G}.os.replace", side_effect=replace),
            patch(f"{_G}.os.chown") as chown,
            patch(f"{_G}.os.chmod") as chmod,
            patch(f"{_G}.rich"),
        ):
            assert guard_module._write_guard_config(path, b"PUSH_KEY=pk\n", mode=0o600, owner=(501, 20)) is True
        # The temp file is handed over first, so the target never exists with another owner, and
        # through its open descriptor: a path could be swapped for a symlink in a user's directory.
        assert events == [("fchown", int, 501, 20), ("replace", path.name)]
        chown.assert_not_called()
        chmod.assert_not_called()
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX modes")
    def test_a_symlink_swapped_in_for_the_temp_file_is_not_chmodded(self, tmp_path):
        """The mode goes to the file that was created, not to whatever its name points to later."""
        victim = tmp_path / "victim"
        victim.write_text("x")
        victim.chmod(0o640)
        path = tmp_path / guard_module.GUARD_CONFIG_NAME
        real_create = guard_module._create_sibling_temp_file

        def create_then_swap(target, mode):
            fd, tmp = real_create(target, mode)
            # What another user who can write the directory could do right after creation.
            tmp.unlink()
            tmp.symlink_to(victim)
            return fd, tmp

        with patch(f"{_G}._create_sibling_temp_file", side_effect=create_then_swap), patch(f"{_G}.rich"):
            guard_module._write_guard_config(path, b"PUSH_KEY=pk\n", mode=0o600)
        assert stat.S_IMODE(victim.stat().st_mode) == 0o640
        assert victim.read_text() == "x"

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX ownership")
    def test_write_hands_over_an_unchanged_file_with_another_owner(self, tmp_path):
        path = tmp_path / guard_module.GUARD_CONFIG_NAME
        path.write_bytes(b"PUSH_KEY=pk\n")
        path.chmod(0o600)
        st = path.stat()
        assert (
            guard_module._write_guard_config(path, b"PUSH_KEY=pk\n", mode=0o600, owner=(st.st_uid, st.st_gid)) is False
        )
        with patch(f"{_G}.os.fchown") as fchown, patch(f"{_G}.rich"):
            assert (
                guard_module._write_guard_config(path, b"PUSH_KEY=pk\n", mode=0o600, owner=(st.st_uid + 1, st.st_gid))
                is True
            )
        assert fchown.call_args.args[1:] == (st.st_uid + 1, st.st_gid)


class TestInstallMetadataRead:
    def test_reads_only_install_metadata(self, tmp_path):
        config = tmp_path / guard_module.GUARD_CONFIG_NAME
        config.write_text("ARCH=arm64\nPUSH_KEY=secret\nINSTALL_MODE=managed\n")
        assert guard_module._read_install_metadata(config) == {"arch": "arm64", "install_mode": "managed"}

    def test_ignores_overlong_config(self, tmp_path):
        config = tmp_path / guard_module.GUARD_CONFIG_NAME
        config.write_text("ARCH=arm64\n" + "#" * (64 * 1024))
        assert guard_module._read_install_metadata(config) == {}


class TestGuardConfigAccess:
    """_guard_config_access: the mode and owner the guard configuration file is written with."""

    def test_user_install_is_private_to_the_hook_account(self, tmp_path):
        with patch(f"{_G}._hook_account", return_value=(501, 20)) as hook_account:
            assert guard_module._guard_config_access(tmp_path / "settings.json", managed=False) == (0o600, (501, 20))
        hook_account.assert_called_once_with(tmp_path / "settings.json")

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX modes")
    @pytest.mark.parametrize(
        "config_mode, expected", [(0o644, 0o644), (0o640, 0o640), (0o600, 0o600), (0o755, 0o644), (0o666, 0o644)]
    )
    def test_managed_copies_the_agent_config_read_access(self, tmp_path, config_mode, expected):
        config = tmp_path / "managed-settings.json"
        config.write_text("{}")
        config.chmod(config_mode)
        with patch(f"{_G}.os.geteuid", return_value=1000):
            assert guard_module._guard_config_access(config, managed=True) == (expected, None)

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX ownership")
    def test_managed_as_root_also_takes_the_agent_config_group(self, tmp_path):
        config = tmp_path / "managed-settings.json"
        config.write_text("{}")
        config.chmod(0o640)
        gid = config.stat().st_gid
        with patch(f"{_G}.os.geteuid", return_value=0):
            assert guard_module._guard_config_access(config, managed=True) == (0o640, (0, gid))

    @pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
    def test_managed_config_symlinked_into_another_directory_is_refused(self, tmp_path):
        private = tmp_path / "private"
        private.mkdir()
        (private / "managed-settings.json").write_text("{}")
        link = tmp_path / "managed-settings.json"
        link.symlink_to(private / "managed-settings.json")
        with pytest.raises(guard_module.GuardConfigBoundaryError, match=str(private)):
            guard_module._check_install_not_redirected(link, managed=True)

    @staticmethod
    def _managed_dir(tmp_path):
        managed = tmp_path / "managed"
        managed.mkdir()
        (managed / "managed-settings.json").write_text("{}")
        outside = tmp_path / "outside"
        outside.mkdir()
        return managed / "managed-settings.json", outside

    @pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
    def test_managed_hooks_directory_symlinked_elsewhere_is_refused(self, tmp_path):
        config, outside = self._managed_dir(tmp_path)
        (config.parent / "hooks").symlink_to(outside, target_is_directory=True)
        with pytest.raises(guard_module.GuardConfigBoundaryError, match=str(outside)):
            guard_module._check_install_not_redirected(config, managed=True)

    @pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
    @pytest.mark.parametrize(
        "name", [guard_module.GUARD_CONFIG_NAME, "snyk-agent-guard.sh", "snyk-agent-guard-discover.sh"]
    )
    def test_managed_hooks_file_symlinked_elsewhere_is_refused(self, tmp_path, name):
        config, outside = self._managed_dir(tmp_path)
        (config.parent / "hooks").mkdir()
        (config.parent / "hooks" / name).symlink_to(outside / name)
        with pytest.raises(guard_module.GuardConfigBoundaryError, match=str(outside / name)):
            guard_module._check_install_not_redirected(config, managed=True)

    @pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
    def test_managed_hooks_directory_symlinked_inside_the_directory_is_allowed(self, tmp_path):
        config, _ = self._managed_dir(tmp_path)
        (config.parent / "real-hooks").mkdir()
        (config.parent / "hooks").symlink_to(config.parent / "real-hooks", target_is_directory=True)
        guard_module._check_install_not_redirected(config, managed=True)

    @staticmethod
    def _user_home(tmp_path):
        """A hook account's home with ~/.claude/settings.json, and a directory outside it."""
        home = tmp_path / "home"
        (home / ".claude").mkdir(parents=True)
        (home / ".claude" / "settings.json").write_text("{}")
        outside = tmp_path / "outside"
        outside.mkdir()
        return home, home / ".claude" / "settings.json", outside

    @pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
    def test_user_hooks_directory_symlinked_elsewhere_is_refused(self, tmp_path):
        """A root-run user install would write the push key wherever the user's link points."""
        home, config, outside = self._user_home(tmp_path)
        (config.parent / "hooks").symlink_to(outside, target_is_directory=True)
        with (
            _root_run_for_hook_account(home),
            pytest.raises(guard_module.GuardConfigBoundaryError, match="Running as root"),
        ):
            guard_module._check_install_not_redirected(config, managed=False)

    @pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
    def test_user_agent_config_directory_symlinked_elsewhere_is_refused(self, tmp_path):
        """~/.claude itself is the user's link: everything resolves into its target, which must not
        become the boundary (root would create a user-owned .conf in, say, /etc/ld.so.conf.d)."""
        home, _, outside = self._user_home(tmp_path)
        (outside / "settings.json").write_text("{}")
        shutil.rmtree(home / ".claude")
        (home / ".claude").symlink_to(outside, target_is_directory=True)
        with (
            _root_run_for_hook_account(home),
            pytest.raises(guard_module.GuardConfigBoundaryError, match="outside u's home directory"),
        ):
            guard_module._check_install_not_redirected(home / ".claude" / "settings.json", managed=False)

    @pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
    def test_copilot_hooks_directory_symlinked_elsewhere_is_refused(self, tmp_path):
        """Copilot's config lives in ~/.copilot/hooks, which is then also the hooks directory."""
        home, _, outside = self._user_home(tmp_path)
        (home / ".copilot").mkdir()
        (home / ".copilot" / "hooks").symlink_to(outside, target_is_directory=True)
        config = home / ".copilot" / "hooks" / "snyk-agent-guard.json"
        with (
            _root_run_for_hook_account(home),
            pytest.raises(guard_module.GuardConfigBoundaryError, match=str(outside)),
        ):
            guard_module._check_install_not_redirected(config, managed=False)
        assert list(outside.iterdir()) == []

    @pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
    def test_user_guard_config_symlinked_to_a_root_file_is_refused(self, tmp_path):
        """Root would replace the file the link points to and hand it to the user."""
        home, config, outside = self._user_home(tmp_path)
        (config.parent / "hooks").mkdir()
        (config.parent / "hooks" / guard_module.GUARD_CONFIG_NAME).symlink_to(outside / "sudoers")
        with (
            _root_run_for_hook_account(home),
            pytest.raises(guard_module.GuardConfigBoundaryError, match=str(outside / "sudoers")),
        ):
            guard_module._check_install_not_redirected(config, managed=False)

    @pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
    def test_user_agent_config_symlinked_inside_the_home_is_allowed(self, tmp_path):
        """Dotfiles often link the agent config; the hooks directory sits next to the link."""
        home, config, _ = self._user_home(tmp_path)
        (home / "dotfiles").mkdir()
        (home / "dotfiles" / "settings.json").write_text("{}")
        config.unlink()
        config.symlink_to(home / "dotfiles" / "settings.json")
        (home / "real-hooks").mkdir()
        (config.parent / "hooks").symlink_to(home / "real-hooks", target_is_directory=True)
        with _root_run_for_hook_account(home):
            guard_module._check_install_not_redirected(config, managed=False)

    @pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
    def test_user_agent_config_symlinked_outside_the_home_is_refused(self, tmp_path):
        """Root would rewrite the file the link points to."""
        home, config, outside = self._user_home(tmp_path)
        (outside / "settings.json").write_text("{}")
        config.unlink()
        config.symlink_to(outside / "settings.json")
        with (
            _root_run_for_hook_account(home),
            pytest.raises(guard_module.GuardConfigBoundaryError, match=str(outside / "settings.json")),
        ):
            guard_module._check_install_not_redirected(config, managed=False)

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX accounts")
    def test_file_outside_the_hook_account_home_is_refused(self, tmp_path):
        home, _, outside = self._user_home(tmp_path)
        with (
            _root_run_for_hook_account(home),
            pytest.raises(guard_module.GuardConfigBoundaryError, match="Run install as that user"),
        ):
            guard_module._check_install_not_redirected(outside / ".claude" / "settings.json", managed=False)

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX accounts")
    @pytest.mark.parametrize("pw_dir", ["", "/"])
    def test_hook_account_without_a_home_directory_is_refused(self, tmp_path, pw_dir):
        """A home of / would put every path in bounds."""
        _, config, _ = self._user_home(tmp_path)
        with (
            _root_run_for_hook_account(pw_dir),
            pytest.raises(guard_module.GuardConfigBoundaryError, match="has no home directory"),
        ):
            guard_module._check_install_not_redirected(config, managed=False)

    @pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
    def test_user_install_without_a_hook_account_is_not_checked(self, tmp_path):
        """Not root, or everything is root's (root in a container): no other account controls the path."""
        _, config, outside = self._user_home(tmp_path)
        (config.parent / "hooks").symlink_to(outside, target_is_directory=True)
        with patch(f"{_G}._hook_account", return_value=None):
            guard_module._check_install_not_redirected(config, managed=False)

    def test_fresh_managed_install_passes_the_redirect_check(self, tmp_path):
        guard_module._check_install_not_redirected(tmp_path / "missing" / "managed-settings.json", managed=True)

    @pytest.mark.skipif(IS_WINDOWS, reason="symlinks need privileges on Windows")
    def test_managed_config_in_a_symlinked_directory_is_allowed(self, tmp_path):
        """The hooks directory then resolves into the same directory as the config."""
        real = tmp_path / "real"
        real.mkdir()
        (real / "managed-settings.json").write_text("{}")
        (real / "managed-settings.json").chmod(0o640)
        (tmp_path / "linked").symlink_to(real, target_is_directory=True)
        config = tmp_path / "linked" / "managed-settings.json"
        guard_module._check_install_not_redirected(config, managed=True)
        with patch(f"{_G}.os.geteuid", return_value=1000):
            mode, _ = guard_module._guard_config_access(config, managed=True)
        assert mode == 0o640

    def test_fresh_managed_install_uses_the_umask(self, tmp_path):
        assert guard_module._guard_config_access(tmp_path / "missing.json", managed=True) == (None, None)

    def test_managed_on_windows_sets_no_mode(self, tmp_path):
        config = tmp_path / "managed-settings.json"
        config.write_text("{}")
        with patch(f"{_G}.IS_WINDOWS", True):
            assert guard_module._guard_config_access(config, managed=True) == (None, None)


class TestHookAccount:
    """_hook_account: who a root-run user install gives the private guard configuration to."""

    @staticmethod
    @contextlib.contextmanager
    def _owners(owners: dict[Path, int], primary_gids: dict[int, int] | None = None):
        """Patch Path.stat so each path in *owners* reports that uid (gid uid + 1000); others are
        missing. pwd knows every uid (primary gid uid + 1000), or only those in *primary_gids*."""

        def fake_stat(self, *args, **kwargs):
            if self in owners:
                return SimpleNamespace(st_uid=owners[self], st_gid=owners[self] + 1000)
            raise FileNotFoundError(self)

        def fake_getpwuid(uid):
            if primary_gids is None:
                return SimpleNamespace(pw_gid=uid + 1000)
            if uid in primary_gids:
                return SimpleNamespace(pw_gid=primary_gids[uid])
            raise KeyError(uid)

        with patch.object(Path, "stat", fake_stat), patch("pwd.getpwuid", side_effect=fake_getpwuid):
            yield

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX ownership")
    def test_an_account_without_a_passwd_entry_stops_the_install(self, tmp_path):
        """Its group would be a guess, and root must not run the test from a directory that uid
        may control, so install stops before writing anything."""
        config = tmp_path / "settings.json"
        with (
            patch(f"{_G}.os.geteuid", return_value=0),
            self._owners({config: 501, tmp_path: 502}, primary_gids={}),
            patch.object(Path, "home", return_value=Path("/home/u")),
            pytest.raises(guard_module.GuardConfigBoundaryError, match="uid 501"),
        ):
            guard_module._hook_account(config)

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX ownership")
    def test_everything_owned_by_root_is_no_hook_account(self, tmp_path):
        config = tmp_path / "settings.json"
        home = Path("/home/u")
        with (
            patch(f"{_G}.os.geteuid", return_value=0),
            self._owners({config: 0, tmp_path: 0, home: 0}, primary_gids={}),
            patch.object(Path, "home", return_value=home),
        ):
            assert guard_module._hook_account(config) is None

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX ownership")
    def test_the_account_primary_group_not_the_path_group(self, tmp_path):
        config = tmp_path / "settings.json"
        with (
            patch(f"{_G}.os.geteuid", return_value=0),
            self._owners({config: 501}, primary_gids={501: 20}),
            patch.object(Path, "home", return_value=Path("/home/u")),
        ):
            assert guard_module._hook_account(config) == (501, 20)

    def test_none_when_not_running_as_root(self, tmp_path):
        with patch(f"{_G}.os.geteuid", return_value=1000, create=True):
            assert guard_module._hook_account(tmp_path / "settings.json") is None

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX ownership")
    def test_the_agent_config_owner_first(self, tmp_path):
        config = tmp_path / "settings.json"
        with (
            patch(f"{_G}.os.geteuid", return_value=0),
            self._owners({config: 501, tmp_path: 502}),
            patch.object(Path, "home", return_value=Path("/home/u")),
        ):
            assert guard_module._hook_account(config) == (501, 1501)

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX ownership")
    def test_walks_up_past_directories_a_first_install_has_not_created_yet(self):
        """`--file ~x/.copilot/hooks/snyk-agent-guard.json` as root with root's HOME: neither the
        file nor hooks/ exists yet, so the owner comes from ~x/.copilot."""
        user_home = Path("/Users/x")
        config = user_home / ".copilot" / "hooks" / "snyk-agent-guard.json"
        with (
            patch(f"{_G}.os.geteuid", return_value=0),
            self._owners({user_home / ".copilot": 501, user_home: 501, Path("/Users"): 0, Path("/"): 0}),
            patch.object(Path, "home", return_value=Path("/var/root")),
        ):
            assert guard_module._hook_account(config) == (501, 1501)

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX ownership")
    def test_skips_root_owned_and_missing_paths_down_to_the_home_directory(self, tmp_path):
        config, home = tmp_path / "settings.json", Path("/home/u")
        with (
            patch(f"{_G}.os.geteuid", return_value=0),
            self._owners({tmp_path: 0, home: 501}),
            patch.object(Path, "home", return_value=home),
        ):
            assert guard_module._hook_account(config) == (501, 1501)

    @pytest.mark.skipif(IS_WINDOWS, reason="POSIX ownership")
    def test_none_when_everything_is_root_owned(self, tmp_path):
        config, home = tmp_path / "settings.json", Path("/root")
        with (
            patch(f"{_G}.os.geteuid", return_value=0),
            self._owners({config: 0, tmp_path: 0, home: 0}),
            patch.object(Path, "home", return_value=home),
        ):
            assert guard_module._hook_account(config) is None

    def test_none_on_windows(self, tmp_path):
        with patch(f"{_G}.IS_WINDOWS", True):
            assert guard_module._hook_account(tmp_path / "settings.json") is None


class _SuccessHookHandler(_HookHandler):
    """Answers like agent-monitor accepting the event, as the install handshake requires."""

    requests: ClassVar[list] = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode()
        _SuccessHookHandler.requests.append({"path": self.path, "body": body, "headers": dict(self.headers)})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"success": true}')


@pytest.fixture()
def success_hook_server():
    server = HTTPServer(("127.0.0.1", 0), _SuccessHookHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    _SuccessHookHandler.requests = []
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def _hooks_configured_payload(request: dict) -> dict:
    return json.loads(base64.b64decode(request["body"].removeprefix("base64:")))


@pytest.mark.skipif(IS_WINDOWS, reason="bash script; skipped on Windows")
class TestHookConfigEndToEnd:
    """Real _install_hooks / uninstall runs: real scripts, real files, a local server."""

    @pytest.fixture(autouse=True)
    def _env(self, monkeypatch):
        if not shutil.which("bash"):
            pytest.skip("bash not available")
        monkeypatch.setenv("AGENT_SCAN_COMMAND", "/usr/local/bin/snyk-agent-scan")
        # Values in the installer's environment must not reach the hooks.
        monkeypatch.setenv("PUSH_KEY", "pk-from-environment")
        monkeypatch.setenv("MACHINE_ID", "machine-from-environment")
        with patch(f"{_G}.IS_WINDOWS", False), patch(f"{_G}.rich"):
            yield

    @staticmethod
    def _install(config: Path, url: str, push_key: str = "pk-1", scope: str = "user") -> None:
        _install_hooks(
            "claude",
            "claude-code",
            push_key,
            url,
            config,
            scope,
            "Claude Code",
            False,
            "tid-1",
            "",
            "machine-42",
            machine_serial="",
        )

    @staticmethod
    def _guard_commands(config: Path) -> list[str]:
        hooks = json.loads(config.read_text())["hooks"]
        return [h["command"] for groups in hooks.values() for g in groups for h in g["hooks"]]

    def test_install_writes_values_only_to_the_guard_config(self, tmp_path, success_hook_server):
        config = tmp_path / "settings.json"
        self._install(config, success_hook_server)

        for command in self._guard_commands(config):
            assert _is_agent_scan_command(command)
            assert "pk-1" not in command and "machine-42" not in command and success_hook_server not in command

        guard_config = guard_module._guard_config_path(config)
        expected = {
            "PUSH_KEY": "pk-1",
            "REMOTE_HOOKS_BASE_URL": success_hook_server,
            "TENANT_ID": "tid-1",
            "MACHINE_ID": "machine-42",
            "AGENT_SCAN_COMMAND": "/usr/local/bin/snyk-agent-scan",
            "ADS_TOKEN_COMMAND": "",
            "MACHINE_SERIAL": "",
            "INSTALL_SOURCE": "manual",
            "INSTALL_MODE": "user",
        }
        assert guard_module._read_guard_config(guard_config).items() >= expected.items()
        assert stat.S_IMODE(guard_config.stat().st_mode) == 0o600
        for name in ("snyk-agent-guard.sh", "snyk-agent-guard-discover.sh"):
            assert (guard_config.parent / name).read_bytes() == _get_script_path(name).read_bytes()

        # The handshake ran the installed script, which took its values from the file.
        (request,) = _SuccessHookHandler.requests
        assert request["headers"]["X-Client-Id"] == "pk-1"
        assert json.loads(request["headers"]["X-User"])["identifier"] == "machine-42"

        info = guard_module._detect_existing_install("claude", config)
        assert (info["auth_value"], info["tenant_id"], info["url"]) == ("pk-1", "tid-1", success_hook_server)

    @staticmethod
    def _make_v0_7_0_install(config: Path, url: str) -> None:
        """Turn an install into what v0.7.0 left behind: values on the commands (the serial
        always, even when empty), no guard config file, older scripts."""
        data = json.loads(config.read_text())
        prefix = f"PUSH_KEY='pk-1' REMOTE_HOOKS_BASE_URL='{url}' TENANT_ID='tid-1' MACHINE_ID='machine-42' MACHINE_SERIAL='' "
        for groups in data["hooks"].values():
            for group in groups:
                for hook in group["hooks"]:
                    extra = (
                        "AGENT_SCAN_COMMAND='/usr/local/bin/snyk-agent-scan' " if "discover" in hook["command"] else ""
                    )
                    hook["command"] = prefix + extra + hook["command"]
        config.write_text(json.dumps(data))
        guard_module._guard_config_path(config).unlink()
        guard_module._forwarder_script_path(config).write_text("#!/usr/bin/env bash\n# old version\n")
        guard_module._discover_script_path(config).write_text("#!/usr/bin/env bash\n# old discover version\n")

    def test_upgrade_from_legacy_commands_reports_no_change(self, tmp_path, success_hook_server):
        config = tmp_path / "settings.json"
        self._install(config, success_hook_server)
        self._make_v0_7_0_install(config, success_hook_server)
        _SuccessHookHandler.requests = []

        self._install(config, success_hook_server)

        payload = _hooks_configured_payload(_SuccessHookHandler.requests[0])
        assert payload["first_install"] is False
        assert payload["push_key_changed"] is False
        assert payload["config_changed"] is False
        assert (payload["added"], payload["modified"], payload["removed"]) == ({}, {}, {})
        assert all("PUSH_KEY" not in c for c in self._guard_commands(config))

    def test_guard_config_is_in_place_before_any_script_and_the_agent_config_comes_last(
        self, tmp_path, success_hook_server
    ):
        """A script that finds no configuration refuses to run, so the file must land first."""
        config = tmp_path / "settings.json"
        events: list[str] = []
        real = {
            name: getattr(guard_module, name)
            for name in ("_write_guard_config", "_copy_hook_script", "_write_json_if_changed")
        }

        def recording(name):
            def call(path, *args, **kwargs):
                events.append(Path(path).name)
                return real[name](path, *args, **kwargs)

            return call

        with contextlib.ExitStack() as stack:
            for name in real:
                stack.enter_context(patch(f"{_G}.{name}", side_effect=recording(name)))
            self._install(config, success_hook_server)

        assert events[0] == guard_module.GUARD_CONFIG_NAME
        assert events.index("snyk-agent-guard.sh") < events.index("settings.json")
        assert events[-1] == "settings.json"

    def test_uninstall_of_an_install_without_guard_config_revokes_the_key_from_its_command(self, tmp_path, monkeypatch):
        config = tmp_path / "settings.json"
        _setup_claude_hooks(AGENT_SCAN_CMD, config)  # values on the command, no guard config file
        monkeypatch.setenv("SNYK_TOKEN", "token")
        args = argparse.Namespace(file=str(config))

        with patch(f"{_G}.rich"), patch(f"{_G}.revoke_push_key") as revoke:
            guard_module._uninstall_single_client("claude", args, managed=False)

        revoke.assert_called_once_with("https://api.snyk.io", "tid-1", "token", "pk-1234")

    def test_uninstall_without_any_push_key_says_the_key_was_not_revoked(self, tmp_path, monkeypatch):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.delenv("PUSHKEY", raising=False)
        config = tmp_path / "settings.json"
        _setup_claude_hooks("bash '/home/u/.claude/hooks/snyk-agent-guard.sh' --client claude-code", config)
        monkeypatch.setenv("SNYK_TOKEN", "token")
        args = argparse.Namespace(file=str(config))

        with patch(f"{_G}.rich") as mock_rich, patch(f"{_G}.revoke_push_key") as revoke:
            guard_module._uninstall_single_client("claude", args, managed=False)

        revoke.assert_not_called()
        printed = " ".join(str(c.args[0]) for c in mock_rich.print.call_args_list if c.args)
        assert "no push key was found for this install" in printed

    def test_upgrade_from_an_earlier_version_reports_a_rotated_push_key(self, tmp_path, success_hook_server):
        old_key, new_key = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
        config = tmp_path / "settings.json"
        self._install(config, success_hook_server)
        self._make_v0_7_0_install(config, success_hook_server)
        config.write_text(config.read_text().replace("PUSH_KEY='pk-1'", f"PUSH_KEY='{old_key}'"))
        _SuccessHookHandler.requests = []

        self._install(config, success_hook_server, push_key=new_key)

        payload = _hooks_configured_payload(_SuccessHookHandler.requests[0])
        assert payload["push_key_changed"] is True
        assert payload["config_changed"] is False

    @pytest.mark.parametrize("failing_step", ["_prepare_client_config", "_write_client_config"])
    def test_reinstall_that_raises_puts_everything_back(self, tmp_path, success_hook_server, failing_step):
        """A failure other than a rejected test event, after the guard config file was written,
        must not leave hooks that are already installed reading the new (revoked) push key."""
        config = tmp_path / "settings.json"
        self._install(config, success_hook_server)
        script = guard_module._forwarder_script_path(config)
        script.write_text("#!/usr/bin/env bash\n# previous version\n")
        files = (config, guard_module._guard_config_path(config), script)
        before = tuple(f.read_bytes() for f in files)

        with patch(f"{_G}.{failing_step}", side_effect=OSError("disk full")), pytest.raises(OSError):
            self._install(config, success_hook_server, push_key="pk-2")

        assert tuple(f.read_bytes() for f in files) == before

    def test_a_failed_guard_config_restore_still_restores_the_scripts(self, tmp_path, success_hook_server):
        """Each rollback step runs on its own: a restore that fails neither skips the scripts nor
        replaces the error that stopped the install."""
        config = tmp_path / "settings.json"
        self._install(config, success_hook_server)
        script = guard_module._forwarder_script_path(config)
        script.write_text("#!/usr/bin/env bash\n# previous version\n")
        before = (config.read_bytes(), script.read_bytes())
        real_write = guard_module._write_guard_config
        calls = []

        def write_guard_config(*args, **kwargs):
            calls.append(args)
            if len(calls) > 1:  # the rollback's restore
                raise OSError("restore failed")
            return real_write(*args, **kwargs)

        with (
            patch(f"{_G}._write_guard_config", side_effect=write_guard_config),
            patch(f"{_G}._write_client_config", side_effect=OSError("disk full")),
            pytest.raises(OSError, match="disk full"),
        ):
            self._install(config, success_hook_server, push_key="pk-2")

        assert len(calls) == 2
        assert (config.read_bytes(), script.read_bytes()) == before

    def test_failed_script_copy_during_an_upgrade_restores_the_earlier_scripts(self, tmp_path, success_hook_server):
        """_copy_hook_script fails after writing the new script (here: its chmod), so the install
        has no record of it; the copy undoes itself, or the earlier version's commands would be
        left with a script that refuses to run without the removed guard config file."""
        config = tmp_path / "settings.json"
        self._install(config, success_hook_server)
        self._make_v0_7_0_install(config, success_hook_server)
        forwarder = guard_module._forwarder_script_path(config)
        before = (config.read_bytes(), forwarder.read_bytes())
        real_chmod = Path.chmod

        def chmod(self, *args, **kwargs):
            if self == forwarder:
                raise PermissionError("chmod refused")
            return real_chmod(self, *args, **kwargs)

        with patch.object(Path, "chmod", chmod), pytest.raises(PermissionError):
            self._install(config, success_hook_server, push_key="pk-2")

        assert (config.read_bytes(), forwarder.read_bytes()) == before
        assert not guard_module._guard_config_path(config).exists()

    def test_first_install_that_raises_leaves_nothing_behind(self, tmp_path, success_hook_server):
        config = tmp_path / "settings.json"
        with patch(f"{_G}._write_client_config", side_effect=OSError("disk full")), pytest.raises(OSError):
            self._install(config, success_hook_server)
        assert not config.exists()
        assert list((tmp_path / "hooks").iterdir()) == []

    # hook_server answers without "success": true, a persistent rejection (an invalid push key),
    # so the install aborts at once. An HTTP 5xx would be retried as an outage and then let
    # the install continue unconfirmed.
    def test_failed_reinstall_restores_guard_config(self, tmp_path, success_hook_server, hook_server):
        config = tmp_path / "settings.json"
        self._install(config, success_hook_server)
        script = guard_module._forwarder_script_path(config)
        script.write_text("#!/usr/bin/env bash\n# previous version\necho '{\"success\": true}'\n")
        guard_config = guard_module._guard_config_path(config)
        before = (config.read_bytes(), guard_config.read_bytes())

        with pytest.raises(SystemExit):
            self._install(config, hook_server, push_key="pk-2")

        # The installed hooks keep working with the previous values and scripts.
        assert (config.read_bytes(), guard_config.read_bytes()) == before
        assert script.read_text().startswith("#!/usr/bin/env bash\n# previous version\n")

    def test_failed_upgrade_from_an_earlier_version_restores_its_scripts(
        self, tmp_path, success_hook_server, hook_server
    ):
        """The earlier version's commands need its scripts: the new ones refuse to run without
        a guard config file, which a rejected install must not leave behind."""
        config = tmp_path / "settings.json"
        self._install(config, success_hook_server)
        self._make_v0_7_0_install(config, success_hook_server)
        scripts = (guard_module._forwarder_script_path(config), guard_module._discover_script_path(config))
        before = (config.read_bytes(), *(s.read_bytes() for s in scripts))

        with pytest.raises(SystemExit):
            self._install(config, hook_server, push_key="pk-2")

        assert (config.read_bytes(), *(s.read_bytes() for s in scripts)) == before
        assert not guard_module._guard_config_path(config).exists()

    def test_failed_first_install_leaves_nothing_behind(self, tmp_path, hook_server):
        config = tmp_path / "settings.json"
        with pytest.raises(SystemExit):
            self._install(config, hook_server)
        assert not config.exists()
        assert list((tmp_path / "hooks").iterdir()) == []

    def test_uninstall_revokes_with_the_guard_config_and_removes_it(self, tmp_path, success_hook_server, monkeypatch):
        config = tmp_path / "settings.json"
        self._install(config, success_hook_server)
        monkeypatch.setenv("SNYK_TOKEN", "snyk-token")
        monkeypatch.delenv("TENANT_ID", raising=False)

        with patch(f"{_G}.revoke_push_key") as revoke:
            _run_uninstall(SimpleNamespace(client="claude", file=str(config), managed=False))

        revoke.assert_called_once_with(success_hook_server, "tid-1", "snyk-token", "pk-1")
        # The configuration file goes with the scripts, so the hooks directory is left empty and
        # removed, and so is the agent config, which held nothing but Guard's hooks.
        assert not (tmp_path / "hooks").exists()
        assert not config.exists()


@contextlib.contextmanager
def _unreadable(path: Path):
    """Make *path* unreadable for this user for the duration of the block."""
    if IS_WINDOWS:
        if not shutil.which("icacls"):
            pytest.skip("icacls not available")
        user = os.environ["USERNAME"]
        # Read data only: denying (R) would also deny reading the ACL, and the restore below
        # could then not remove the entry again.
        subprocess.run(["icacls", str(path), "/deny", f"{user}:(RD)"], check=True, capture_output=True)
        try:
            yield
        finally:
            if path.exists():  # the code under test may have deleted it
                subprocess.run(["icacls", str(path), "/remove:d", user], check=True, capture_output=True)
    else:
        if os.geteuid() == 0:
            pytest.skip("root can read a file without read permission")
        path.chmod(0)
        try:
            yield
        finally:
            if path.exists():  # the code under test may have deleted it
                path.chmod(0o600)


def _assert_generic_fail_open(result: subprocess.CompletedProcess) -> None:
    """A configuration that can't be used fails open with only the generic sentence: the user
    may not know Guard is installed, so the problem is not spelled out to them."""
    assert result.returncode == 0, result.stderr
    assert result.stderr.strip() == f"snyk-agent-guard: {FAIL_OPEN_MESSAGE} (failing open)"


def _assert_failed_open_for_missing_config(result: subprocess.CompletedProcess, client: str) -> None:
    assert result.returncode == 0, result.stderr
    # The user may not know Guard is installed: only the generic sentence, no path or command.
    assert result.stderr.strip() == f"snyk-agent-guard: {FAIL_OPEN_MESSAGE} (failing open)"
    if client in SYSTEM_MESSAGE_CLIENTS:
        assert json.loads(result.stdout) == {"systemMessage": FAIL_OPEN_MESSAGE}
    else:
        assert result.stdout == ""
    assert _HookHandler.last_request is None


@pytest.mark.skipif(IS_WINDOWS, reason="bash script; skipped on Windows")
class TestHookScriptsReadOnlyTheHookConfig:
    """The scripts take no values from the environment or the command line."""

    @pytest.fixture(autouse=True)
    def _skip_no_bash(self):
        if not shutil.which("bash"):
            pytest.skip("bash not available")

    @staticmethod
    def _install(tmp_path: Path, name: str, config: str | None) -> Path:
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir(exist_ok=True)
        script = hooks_dir / name
        shutil.copyfile(_get_script_path(name), script)
        if config is not None:
            (hooks_dir / guard_module.GUARD_CONFIG_NAME).write_text(config)
        return script

    def _run(self, command: list[str], env: dict, payload: str = '{"hook_event_name":"test","session_id":"s1"}'):
        return subprocess.run(command, input=payload, capture_output=True, text=True, timeout=10, env=env)

    def test_environment_values_are_ignored(self, tmp_path, hook_server):
        script = self._install(
            tmp_path,
            "snyk-agent-guard.sh",
            f"PUSH_KEY=pk-file\nREMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=machine-file\n",
        )
        result = self._run(
            ["bash", str(script), "--client", "claude-code"],
            {
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "PUSH_KEY": "pk-env",
                "PUSHKEY": "pk-env",
                "REMOTE_HOOKS_BASE_URL": _closed_port_url(),
                "MACHINE_ID": "machine-env",
            },
        )
        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert req["headers"]["X-Client-Id"] == "pk-file"
        assert json.loads(req["headers"]["X-User"])["identifier"] == "machine-file"

    def test_legacy_command_runs_with_the_guard_config_values(self, tmp_path, hook_server):
        script = self._install(
            tmp_path,
            "snyk-agent-guard.sh",
            f"PUSH_KEY=pk-file\nREMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=machine-file\n",
        )
        legacy = (
            f"PUSH_KEY='pk-old' REMOTE_HOOKS_BASE_URL='{_closed_port_url()}' TENANT_ID='t' MACHINE_ID='m-old' "
            f"bash {_shell_quote(str(script))} --client claude-code"
        )
        result = self._run(["bash", "-c", legacy], {"PATH": "/usr/bin:/bin:/usr/local/bin"})
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-file"

    @pytest.mark.parametrize("client", SYSTEM_MESSAGE_CLIENTS + NO_STDOUT_CLIENTS)
    def test_missing_guard_config_and_no_values_fails_open(self, tmp_path, hook_server, client):
        """A lost file with nothing in the environment must not block the agent (Copilot denies
        on exit 1)."""
        script = self._install(tmp_path, "snyk-agent-guard.sh", None)
        result = self._run(["bash", str(script), "--client", client], {"PATH": "/usr/bin:/bin:/usr/local/bin"})
        _assert_failed_open_for_missing_config(result, client)

    def test_unreadable_guard_config_fails_open_without_the_environment(self, tmp_path, hook_server):
        """The file's values can't be known, so nothing falls back to the environment."""
        script = self._install(
            tmp_path,
            "snyk-agent-guard.sh",
            f"PUSH_KEY=pk-file\nREMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=machine-file\n",
        )
        env = {
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "PUSH_KEY": "pk-env",
            "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
            "MACHINE_ID": "machine-env",
        }
        with _unreadable(script.parent / guard_module.GUARD_CONFIG_NAME):
            result = self._run(["bash", str(script), "--client", "claude-code"], env)
        _assert_failed_open_for_missing_config(result, "claude-code")

    def test_guard_config_that_is_a_directory_fails_open(self, tmp_path, hook_server):
        script = self._install(tmp_path, "snyk-agent-guard.sh", None)
        (script.parent / guard_module.GUARD_CONFIG_NAME).mkdir()
        result = self._run(["bash", str(script), "--client", "codex"], {"PATH": "/usr/bin:/bin:/usr/local/bin"})
        _assert_failed_open_for_missing_config(result, "codex")

    def test_values_are_never_evaluated(self, tmp_path, hook_server):
        marker = tmp_path / "pwned"
        machine_id = f"$(touch {marker})`touch {marker}`"
        script = self._install(
            tmp_path,
            "snyk-agent-guard.sh",
            f"PUSH_KEY=pk-file\nREMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID={machine_id}\n",
        )
        result = self._run(["bash", str(script), "--client", "claude-code"], {"PATH": "/usr/bin:/bin:/usr/local/bin"})
        assert result.returncode == 0, result.stderr
        assert not marker.exists()
        assert json.loads(_HookHandler.last_request["headers"]["X-User"])["identifier"] == machine_id

    def test_discover_hands_the_guard_config_values_to_guard_discover(self, tmp_path):
        record = tmp_path / "record"
        stub = tmp_path / "snyk-agent-scan"
        stub.write_text(
            '#!/bin/sh\nprintf "%s|%s|%s|%s\\n" "$PUSH_KEY" "$REMOTE_HOOKS_BASE_URL" "$MACHINE_ID" "$*" > "$RECORD"\n'
        )
        stub.chmod(0o755)
        script = self._install(
            tmp_path,
            "snyk-agent-guard-discover.sh",
            f"PUSH_KEY=pk-file\nREMOTE_HOOKS_BASE_URL=https://file.example\nMACHINE_ID=machine-file\nAGENT_SCAN_COMMAND={stub}\n",
        )
        hijack = tmp_path / "hijack"
        result = self._run(
            ["bash", str(script), "--client", "claude-code", "--scope", "servers"],
            {
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "RECORD": str(record),
                "PUSH_KEY": "pk-env",
                "REMOTE_HOOKS_BASE_URL": "https://env.example",
                "MACHINE_ID": "machine-env",
                "AGENT_SCAN_COMMAND": f"touch {hijack};",
            },
            payload="{}",
        )
        assert result.returncode == 0, result.stderr
        assert record.read_text() == (
            "pk-file|https://file.example|machine-file|guard discover --client claude-code --scope servers\n"
        )
        assert not hijack.exists()

    @pytest.mark.parametrize(
        "config_auth, expected_auth",
        [
            # As guard install writes it: PUSH_KEY empty, so the agent's PUSH_KEY can't win.
            (
                "PUSH_KEY=\nADS_TOKEN_COMMAND=/opt/ads/ads-installer\nTENANT_ID=tenant-file\n",
                "|/opt/ads/ads-installer|tenant-file",
            ),
            # Push-key mode: the environment's machine identity never reaches guard discover.
            ("PUSH_KEY=pk-file\n", "pk-file||"),
        ],
        ids=["machine-identity", "push-key"],
    )
    def test_discover_hands_only_the_guard_config_auth_to_guard_discover(self, tmp_path, config_auth, expected_auth):
        """`guard discover` lets a push key win, so a PUSH_KEY inherited from the agent must not
        reach it from a machine identity install, nor an ADS_TOKEN_COMMAND from a push-key one."""
        record = tmp_path / "record"
        stub = tmp_path / "snyk-agent-scan"
        stub.write_text('#!/bin/sh\nprintf "%s|%s|%s\\n" "$PUSH_KEY" "$ADS_TOKEN_COMMAND" "$TENANT_ID" > "$RECORD"\n')
        stub.chmod(0o755)
        script = self._install(
            tmp_path,
            "snyk-agent-guard-discover.sh",
            f"{config_auth}REMOTE_HOOKS_BASE_URL=https://file.example\nMACHINE_ID=machine-file\nAGENT_SCAN_COMMAND={stub}\n",
        )
        result = self._run(
            ["bash", str(script), "--client", "claude-code", "--scope", "servers"],
            {
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "RECORD": str(record),
                "PUSH_KEY": "pk-env",
                "ADS_TOKEN_COMMAND": "/env/token-command",
                "TENANT_ID": "tenant-env",
            },
            payload="{}",
        )
        assert result.returncode == 0, result.stderr
        assert record.read_text() == expected_auth + "\n"

    @pytest.mark.parametrize(
        "extra",
        [
            ["--url", "https://attacker.example"],
            ["--url=https://attacker.example"],
            ["--scope", "--url"],
            ["--client"],
        ],
    )
    def test_discover_refuses_arguments_other_than_client_and_scope(self, tmp_path, extra):
        marker = tmp_path / "invoked"
        stub = tmp_path / "snyk-agent-scan"
        stub.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        stub.chmod(0o755)
        script = self._install(
            tmp_path,
            "snyk-agent-guard-discover.sh",
            f"PUSH_KEY=pk-file\nREMOTE_HOOKS_BASE_URL=https://file.example\nMACHINE_ID=machine-file\nAGENT_SCAN_COMMAND={stub}\n",
        )
        result = self._run(
            ["bash", str(script), "--client", "claude-code", *extra],
            {"PATH": "/usr/bin:/bin:/usr/local/bin"},
            payload="{}",
        )
        assert result.returncode == 0, result.stderr
        assert not marker.exists()

    def test_discover_without_guard_config_does_nothing(self, tmp_path):
        marker = tmp_path / "invoked"
        script = self._install(tmp_path, "snyk-agent-guard-discover.sh", None)
        result = self._run(
            ["bash", str(script), "--client", "claude-code"],
            {
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "MACHINE_ID": "machine-env",
                "AGENT_SCAN_COMMAND": f"touch {marker};",
            },
            payload="{}",
        )
        assert result.returncode == 0
        assert not marker.exists()


# ===================================================================
# Fallback: a key the guard config file lacks (or every key, without one) comes from the environment
# ===================================================================

_ENV_PATH = "/usr/bin:/bin:/usr/local/bin"


def _bash_env_url_re() -> str:
    script = _get_script_path("snyk-agent-guard.sh").read_text()
    m = re.search(r"^ENV_URL_RE='(.*)'$", script, re.MULTILINE)
    assert m is not None, "snyk-agent-guard.sh defines no ENV_URL_RE"
    return m[1]


# The shipped scripts and the installer accept only https Snyk hosts from the environment. Tests
# that run env mode against the local test server use copies that also accept http://127.0.0.1,
# rewritten here; nothing shipped allows it.
_SHIPPED_ENV_URL_RE = r"^https://([A-Za-z0-9-]+\.)*snyk\.io(:[0-9]+)?(/.*)?$"
_TEST_ENV_URL_RE = r"^(https://([A-Za-z0-9-]+\.)*snyk\.io|http://127\.0\.0\.1)(:[0-9]+)?(/.*)?$"


def _with_local_env_urls(content: bytes) -> bytes:
    assert content.count(_SHIPPED_ENV_URL_RE.encode()) == 1, "the script's env URL rule changed"
    return content.replace(_SHIPPED_ENV_URL_RE.encode(), _TEST_ENV_URL_RE.encode())


@pytest.fixture
def local_env_mode(monkeypatch):
    """Let env mode reach the local test server: the installer accepts http://127.0.0.1 for
    --no-config-file, and the scripts it copies accept it from their environment."""
    real_files = guard_module.importlib_resources.files

    class _Source:
        def __init__(self, path):
            self._path = path

        def read_bytes(self) -> bytes:
            return _with_local_env_urls(self._path.read_bytes())

    class _Package:
        def __init__(self, package):
            self._package = real_files(package)

        def joinpath(self, name):
            return _Source(self._package.joinpath(name))

    monkeypatch.setattr(guard_module.importlib_resources, "files", _Package)
    monkeypatch.setattr(guard_module, "_ENV_MODE_URL_RE", re.compile(_TEST_ENV_URL_RE[1:-1]))


@pytest.mark.skipif(IS_WINDOWS, reason="bash script; skipped on Windows")
class TestHookScriptsEnvMode:
    """A key the guard config file lacks, or every key without one, comes from the environment;
    such an endpoint must be a Snyk host."""

    @pytest.fixture(autouse=True)
    def _skip_no_bash(self):
        if not shutil.which("bash"):
            pytest.skip("bash not available")

    @staticmethod
    def _install(tmp_path: Path, name: str, config: str | None) -> Path:
        """Like TestHookScriptsReadOnlyTheHookConfig._install, with a copy that also accepts the
        local test server from the environment (see _with_local_env_urls)."""
        script = TestHookScriptsReadOnlyTheHookConfig._install(tmp_path, name, config)
        script.write_bytes(_with_local_env_urls(script.read_bytes()))
        return script

    @staticmethod
    def _run(command: list[str], env: dict, payload: str = '{"hook_event_name":"test","session_id":"s1"}'):
        return subprocess.run(command, input=payload, capture_output=True, text=True, timeout=10, env=env)

    @pytest.mark.parametrize("name", ["snyk-agent-guard.sh", "snyk-agent-guard-discover.sh"])
    @pytest.mark.parametrize("url", ["http://127.0.0.1:1", "http://localhost:1", "https://localhost"])
    def test_the_shipped_scripts_refuse_a_local_endpoint_from_the_environment(self, tmp_path, name, url):
        """A local endpoint needs the configuration file; the environment may only name Snyk."""
        marker = tmp_path / "invoked"
        stub = tmp_path / "snyk-agent-scan"
        stub.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        stub.chmod(0o755)
        script = TestHookScriptsReadOnlyTheHookConfig._install(tmp_path, name, None)
        env = {
            "PATH": _ENV_PATH,
            "PUSH_KEY": "pk",
            "REMOTE_HOOKS_BASE_URL": url,
            "MACHINE_ID": "m",
            "AGENT_SCAN_COMMAND": str(stub),
        }
        args = ["--client", "claude-code"]
        result = self._run(["bash", str(script), *args], env, payload="{}")
        if name == "snyk-agent-guard.sh":
            _assert_generic_fail_open(result)
        else:
            assert result.returncode == 0
            assert not marker.exists()

    def test_machine_identity_comes_from_the_environment_without_a_config_file(self, tmp_path, hook_server):
        """main's machine identity command, run by the new script with no configuration file: its
        empty PUSH_KEY pins out an ambient one, and the token command comes from the command."""
        token_command = _fake_token_command(tmp_path)
        script = self._install(tmp_path, "snyk-agent-guard.sh", None)
        command = (
            f"PUSH_KEY= PUSHKEY= ADS_TOKEN_COMMAND={_shell_quote(str(token_command))} "
            f"REMOTE_HOOKS_BASE_URL={_shell_quote(hook_server + '/')} TENANT_ID='tenant-1' MACHINE_ID='m' "
            f"bash {_shell_quote(str(script))} --client cursor"
        )
        env = {"PATH": _ENV_PATH, "PUSH_KEY": "pk-ambient"}
        result = self._run(["bash", "-c", command], env)
        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert req["path"] == "/hidden/tenants/tenant-1/agent-monitor/hooks/cursor?version=2025-11-11"
        assert req["headers"]["Authorization"] == "Bearer machine-token-123"
        assert "X-Client-Id" not in req["headers"]

    def test_an_installed_config_file_pins_the_push_key_over_an_env_token_command(self, tmp_path, hook_server):
        """guard install writes every key, ADS_TOKEN_COMMAND empty, so the environment adds nothing."""
        token_command = _fake_token_command(tmp_path)
        config = guard_module._render_guard_config(
            {"PUSH_KEY": "pk-file", "REMOTE_HOOKS_BASE_URL": hook_server, "MACHINE_ID": "m"}
        ).decode()
        script = self._install(tmp_path, "snyk-agent-guard.sh", config)
        env = {"PATH": _ENV_PATH, "ADS_TOKEN_COMMAND": str(token_command), "TENANT_ID": "tenant-1"}
        result = self._run(["bash", str(script), "--client", "claude-code"], env)
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-file"
        assert not (tmp_path / "token-runs").exists()

    def test_a_push_key_from_the_environment_wins_over_its_token_command(self, tmp_path, hook_server):
        token_command = _fake_token_command(tmp_path)
        script = self._install(tmp_path, "snyk-agent-guard.sh", None)
        env = {
            "PATH": _ENV_PATH,
            "PUSH_KEY": "pk-env",
            "ADS_TOKEN_COMMAND": str(token_command),
            "TENANT_ID": "tenant-1",
            "REMOTE_HOOKS_BASE_URL": hook_server,
            "MACHINE_ID": "m",
        }
        result = self._run(["bash", str(script), "--client", "claude-code"], env)
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-env"
        assert not (tmp_path / "token-runs").exists()

    @pytest.mark.parametrize("kind", ["relative", "missing", "not-executable", "directory"])
    def test_an_env_token_command_must_be_an_executable_file(self, tmp_path, hook_server, kind):
        """The hook runs the token command on every call, so one from the environment must be the
        absolute path of an executable file; anything else fails open without running it."""
        token_command = _fake_token_command(tmp_path)
        value = {
            "relative": "ads-installer",
            "missing": str(tmp_path / "no-such-installer"),
            "not-executable": str(token_command),
            "directory": str(tmp_path),
        }[kind]
        if kind == "not-executable":
            token_command.chmod(0o644)
        script = self._install(tmp_path, "snyk-agent-guard.sh", None)
        env = {
            # The relative name would resolve here.
            "PATH": f"{tmp_path}:{_ENV_PATH}",
            "ADS_TOKEN_COMMAND": value,
            "TENANT_ID": "tenant-1",
            "REMOTE_HOOKS_BASE_URL": hook_server,
            "MACHINE_ID": "m",
        }
        result = self._run(["bash", str(script), "--client", "claude-code"], env)
        _assert_generic_fail_open(result)
        assert _HookHandler.last_request is None
        assert not (tmp_path / "token-runs").exists()

    def test_a_token_command_in_the_config_file_is_trusted(self, tmp_path, hook_server):
        """Only the existing absolute-path check applies to the file's own value."""
        token_command = _fake_token_command(tmp_path)
        config = guard_module._render_guard_config(
            {
                "ADS_TOKEN_COMMAND": str(token_command),
                "TENANT_ID": "tenant-1",
                "REMOTE_HOOKS_BASE_URL": hook_server + "/",
                "MACHINE_ID": "m",
            }
        ).decode()
        script = self._install(tmp_path, "snyk-agent-guard.sh", config)
        result = self._run(["bash", str(script), "--client", "claude-code"], {"PATH": _ENV_PATH})
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["Authorization"] == "Bearer machine-token-123"

    def test_machine_identity_from_the_environment_needs_a_snyk_endpoint(self, tmp_path, hook_server):
        token_command = _fake_token_command(tmp_path)
        script = TestHookScriptsReadOnlyTheHookConfig._install(tmp_path, "snyk-agent-guard.sh", None)
        env = {
            "PATH": _ENV_PATH,
            "ADS_TOKEN_COMMAND": str(token_command),
            "TENANT_ID": "tenant-1",
            "REMOTE_HOOKS_BASE_URL": hook_server,
            "MACHINE_ID": "m",
        }
        result = self._run(["bash", str(script), "--client", "claude-code"], env)
        _assert_generic_fail_open(result)
        assert not (tmp_path / "token-runs").exists()

    @staticmethod
    def _auth_recording_stub(tmp_path: Path) -> tuple[Path, Path]:
        record = tmp_path / "record"
        stub = tmp_path / "snyk-agent-scan"
        stub.write_text('#!/bin/sh\nprintf "%s|%s|%s\\n" "$PUSH_KEY" "$ADS_TOKEN_COMMAND" "$TENANT_ID" > "$RECORD"\n')
        stub.chmod(0o755)
        return stub, record

    def test_discover_hands_a_machine_identity_from_the_environment_to_guard_discover(self, tmp_path):
        stub, record = self._auth_recording_stub(tmp_path)
        token_command = _fake_token_command(tmp_path)
        script = self._install(tmp_path, "snyk-agent-guard-discover.sh", None)
        env = {
            "PATH": _ENV_PATH,
            "RECORD": str(record),
            "ADS_TOKEN_COMMAND": str(token_command),
            "TENANT_ID": "tenant-1",
            "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
            "MACHINE_ID": "m",
            "AGENT_SCAN_COMMAND": str(stub),
        }
        args = ["--client", "cursor", "--scope", "servers"]
        result = self._run(["bash", str(script), *args], env, payload="{}")
        assert result.returncode == 0, result.stderr
        assert record.read_text() == f"|{token_command}|tenant-1\n"

        # A push key wins, so guard discover gets no machine identity to prefer.
        record.unlink()
        result = self._run(["bash", str(script), *args], {**env, "PUSH_KEY": "pk-env"}, payload="{}")
        assert result.returncode == 0, result.stderr
        assert record.read_text() == "pk-env||\n"

        # A token command from the environment that isn't an executable file ends discovery.
        record.unlink()
        token_command.chmod(0o644)
        result = self._run(["bash", str(script), *args], env, payload="{}")
        assert result.returncode == 0
        assert not record.exists()
        assert not (tmp_path / "token-runs").exists()

    def test_a_config_file_may_name_a_local_endpoint(self, tmp_path, hook_server):
        """The local developer setup: the configuration file is trusted and not checked."""
        script = TestHookScriptsReadOnlyTheHookConfig._install(
            tmp_path, "snyk-agent-guard.sh", f"PUSH_KEY=pk-file\nREMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=m\n"
        )
        result = self._run(["bash", str(script), "--client", "claude-code"], {"PATH": _ENV_PATH})
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-file"

    @pytest.mark.parametrize("name", ["snyk-agent-guard.sh", "snyk-agent-guard-discover.sh"])
    def test_an_empty_push_key_placeholder_does_not_fall_back_to_pushkey(self, tmp_path, hook_server, name):
        """PUSHKEY stands in only for an unset PUSH_KEY, not for a placeholder that expanded to nothing."""
        marker = tmp_path / "invoked"
        stub = tmp_path / "snyk-agent-scan"
        stub.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        stub.chmod(0o755)
        script = self._install(tmp_path, name, None)
        args = "--client cursor" + (" --scope servers" if "discover" in name else "")
        command = f'PUSH_KEY="$UNSET_PUSH_KEY" bash {_shell_quote(str(script))} {args}'
        env = {
            "PATH": _ENV_PATH,
            "PUSHKEY": "pk-inherited",
            "REMOTE_HOOKS_BASE_URL": hook_server,
            "MACHINE_ID": "m",
            "AGENT_SCAN_COMMAND": str(stub),
        }
        result = self._run(["bash", "-c", command], env, payload="{}")
        assert _HookHandler.last_request is None
        if "discover" in name:
            assert result.returncode == 0
            assert not marker.exists()
        else:
            # No file and no push key: what a lost file looks like, so it fails open.
            _assert_failed_open_for_missing_config(result, "cursor")

    @pytest.mark.parametrize("key_variable", ["PUSH_KEY", "PUSHKEY"])
    def test_values_come_from_the_environment(self, tmp_path, hook_server, key_variable):
        script = self._install(tmp_path, "snyk-agent-guard.sh", None)
        env = {
            "PATH": _ENV_PATH,
            key_variable: "pk-env",
            "REMOTE_HOOKS_BASE_URL": hook_server,
            "MACHINE_ID": "machine-env",
            "MACHINE_SERIAL": "serial-env",
        }
        result = self._run(["bash", str(script), "--client", "claude-code"], env)
        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert req["headers"]["X-Client-Id"] == "pk-env"
        x_user = json.loads(req["headers"]["X-User"])
        assert (x_user["identifier"], x_user["machine_serial"]) == ("machine-env", "serial-env")

    def test_placeholder_command_like_the_cursor_cloud_agent_setup(self, tmp_path, hook_server):
        script = self._install(tmp_path, "snyk-agent-guard.sh", None)
        command = (
            'PUSH_KEY="$SNYK_ADS_PUSH_KEY" REMOTE_HOOKS_BASE_URL="$SNYK_API" MACHINE_ID="$SNYK_ADS_MACHINE_ID" '
            f"bash {_shell_quote(str(script))} --client cursor"
        )
        env = {
            "PATH": _ENV_PATH,
            "SNYK_ADS_PUSH_KEY": "pk-secret",
            "SNYK_API": hook_server,
            "SNYK_ADS_MACHINE_ID": "machine-1",
        }
        result = self._run(["bash", "-c", command], env)
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-secret"

    def test_the_guard_config_wins_over_the_environment(self, tmp_path, hook_server):
        script = self._install(
            tmp_path,
            "snyk-agent-guard.sh",
            f"PUSH_KEY=pk-file\nREMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=machine-file\n",
        )
        env = {
            "PATH": _ENV_PATH,
            "PUSH_KEY": "pk-env",
            "REMOTE_HOOKS_BASE_URL": _closed_port_url(),
            "MACHINE_ID": "machine-env",
        }
        result = self._run(["bash", str(script), "--client", "claude-code"], env)
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-file"

    def test_a_key_the_guard_config_lacks_comes_from_the_environment(self, tmp_path, hook_server):
        script = self._install(
            tmp_path, "snyk-agent-guard.sh", f"REMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=m-file\n"
        )
        env = {
            "PATH": _ENV_PATH,
            "PUSH_KEY": "pk-env",
            "REMOTE_HOOKS_BASE_URL": _closed_port_url(),
            "MACHINE_ID": "m-env",
        }
        result = self._run(["bash", str(script), "--client", "claude-code"], env)
        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert req["headers"]["X-Client-Id"] == "pk-env"
        assert json.loads(req["headers"]["X-User"])["identifier"] == "m-file"

    def test_a_command_from_an_earlier_version_works_without_a_guard_config(self, tmp_path, hook_server):
        """Earlier versions put the values on the command; with no file, the script falls back to them."""
        script = self._install(tmp_path, "snyk-agent-guard.sh", None)
        legacy = (
            f"PUSH_KEY='pk-old' REMOTE_HOOKS_BASE_URL={_shell_quote(hook_server)} TENANT_ID='t' MACHINE_ID='m-old' "
            f"bash {_shell_quote(str(script))} --client claude-code"
        )
        result = self._run(["bash", "-c", legacy], {"PATH": _ENV_PATH})
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-old"

    def test_a_machine_identity_file_without_a_push_key_line_takes_the_agents_push_key(self, tmp_path, hook_server):
        """Why guard install writes `PUSH_KEY=`: a key the file lacks comes from the environment,
        and a push key wins over the machine identity."""
        script = self._install(
            tmp_path,
            "snyk-agent-guard.sh",
            f"ADS_TOKEN_COMMAND=/opt/ads/x\nTENANT_ID=t\nREMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=m\n",
        )
        result = self._run(
            ["bash", str(script), "--client", "claude-code"], {"PATH": _ENV_PATH, "PUSH_KEY": "pk-agent"}
        )
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-agent"

    def test_an_empty_key_in_the_guard_config_is_not_taken_from_the_environment(self, tmp_path, hook_server):
        """`PUSH_KEY=` pins the push key as unset, so a readable file without one fails open."""
        script = self._install(
            tmp_path, "snyk-agent-guard.sh", f"PUSH_KEY=\nREMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=m\n"
        )
        result = self._run(["bash", str(script), "--client", "claude-code"], {"PATH": _ENV_PATH, "PUSH_KEY": "pk-env"})
        _assert_generic_fail_open(result)
        assert _HookHandler.last_request is None

    def test_discover_does_nothing_with_an_empty_endpoint_in_the_guard_config(self, tmp_path):
        """`REMOTE_HOOKS_BASE_URL=` pins the URL as unset, and `guard discover` would fall back to its
        default API, so it ends discovery, as the forwarder fails open."""
        stub, record = self._discover_stub(tmp_path)
        env = {"PATH": _ENV_PATH, "RECORD": str(record), "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io"}
        args = ["--client", "claude-code", "--scope", "servers"]
        for url in ("https://api.eu.snyk.io", ""):
            config = f"PUSH_KEY=pk\nREMOTE_HOOKS_BASE_URL={url}\nMACHINE_ID=m\nAGENT_SCAN_COMMAND={stub}\n"
            script = self._install(tmp_path, "snyk-agent-guard-discover.sh", config)
            result = self._run(["bash", str(script), *args], env, payload="{}")
            assert result.returncode == 0, result.stderr
            # The control (a URL in the file) runs guard discover; the empty one never does.
            assert record.exists() == bool(url)
            record.unlink(missing_ok=True)

    @pytest.mark.parametrize("url", [None, ""])
    def test_discover_does_nothing_without_an_endpoint(self, tmp_path, url):
        """`guard discover` would fall back to its default API, so a missing URL ends discovery."""
        stub, record = self._discover_stub(tmp_path)
        script = self._install(tmp_path, "snyk-agent-guard-discover.sh", None)
        env = {
            "PATH": _ENV_PATH,
            "RECORD": str(record),
            "PUSH_KEY": "pk",
            "MACHINE_ID": "m",
            "AGENT_SCAN_COMMAND": str(stub),
        }
        if url is not None:
            env["REMOTE_HOOKS_BASE_URL"] = url
        result = self._run(["bash", str(script), "--client", "claude-code", "--scope", "servers"], env, payload="{}")
        assert result.returncode == 0
        assert not record.exists()

    def test_a_missing_value_without_a_file_fails_open_with_the_generic_message(self, tmp_path, hook_server):
        script = self._install(tmp_path, "snyk-agent-guard.sh", None)
        env = {"PATH": _ENV_PATH, "REMOTE_HOOKS_BASE_URL": hook_server, "MACHINE_ID": "m"}
        result = self._run(["bash", str(script), "--client", "claude-code"], env)
        # No file: what a lost file looks like, so it fails open without naming what is missing.
        _assert_failed_open_for_missing_config(result, "claude-code")
        assert _HookHandler.last_request is None

    @pytest.mark.parametrize(
        "url",
        [
            "https://attacker.example",
            "http://api.snyk.io",
            "https://api.snyk.io.attacker.example",
            "https://snyk.io@x.example",
        ],
    )
    def test_an_endpoint_other_than_snyk_is_refused(self, tmp_path, hook_server, url):
        script = self._install(tmp_path, "snyk-agent-guard.sh", None)
        env = {"PATH": _ENV_PATH, "PUSH_KEY": "pk", "REMOTE_HOOKS_BASE_URL": url, "MACHINE_ID": "m"}
        result = self._run(["bash", str(script), "--client", "claude-code"], env)
        _assert_generic_fail_open(result)
        assert _HookHandler.last_request is None

    @pytest.mark.parametrize(
        "url",
        [
            "https://api.snyk.io",
            "https://api.eu.snyk.io/",
            "https://snyk.io:8443/x",
            "http://localhost:1",
            "https://127.0.0.1",
            "http://api.snyk.io",
            "https://evilsnyk.io",
            "https://api.snyk.io.evil.example",
            "https://api.snyk.io#@evil.example",
            "https://snyk.io@evil.example",
            "https://API.SNYK.IO",
        ],
    )
    def test_the_installer_accepts_the_same_endpoints_as_the_scripts(self, url):
        in_bash = (
            subprocess.run(
                ["bash", "-c", '[[ "$1" =~ $2 ]]', "_", url, _bash_env_url_re()], capture_output=True
            ).returncode
            == 0
        )
        assert (guard_module._ENV_MODE_URL_RE.fullmatch(url) is not None) is in_bash

    def _discover_stub(self, tmp_path: Path) -> tuple[Path, Path]:
        record = tmp_path / "record"
        stub = tmp_path / "snyk-agent-scan"
        stub.write_text(
            '#!/bin/sh\nprintf "%s|%s|%s|%s\\n" "$PUSH_KEY" "$REMOTE_HOOKS_BASE_URL" "$MACHINE_ID" "$*" > "$RECORD"\n'
        )
        stub.chmod(0o755)
        return stub, record

    def test_discover_takes_the_environment(self, tmp_path):
        stub, record = self._discover_stub(tmp_path)
        script = self._install(tmp_path, "snyk-agent-guard-discover.sh", None)
        env = {
            "PATH": _ENV_PATH,
            "RECORD": str(record),
            "PUSHKEY": "pk-env",
            "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
            "MACHINE_ID": "machine-env",
            "AGENT_SCAN_COMMAND": str(stub),
        }
        result = self._run(["bash", str(script), "--client", "claude-code", "--scope", "servers"], env, payload="{}")
        assert result.returncode == 0, result.stderr
        assert record.read_text() == (
            "pk-env|https://api.snyk.io|machine-env|guard discover --client claude-code --scope servers\n"
        )

    @pytest.mark.parametrize(
        ("url", "command"),
        [
            ("https://api.snyk.io", "touch {hijack};"),  # a shell string is never evaluated
            ("https://attacker.example", "{stub}"),  # an endpoint other than Snyk
        ],
    )
    def test_discover_refuses_a_command_string_or_a_foreign_endpoint(self, tmp_path, url, command):
        stub, record = self._discover_stub(tmp_path)
        hijack = tmp_path / "hijack"
        script = self._install(tmp_path, "snyk-agent-guard-discover.sh", None)
        env = {
            "PATH": _ENV_PATH,
            "RECORD": str(record),
            "PUSH_KEY": "pk",
            "REMOTE_HOOKS_BASE_URL": url,
            "MACHINE_ID": "m",
            "AGENT_SCAN_COMMAND": command.format(hijack=hijack, stub=stub),
        }
        result = self._run(["bash", str(script), "--client", "claude-code", "--scope", "servers"], env, payload="{}")
        assert result.returncode == 0
        assert not hijack.exists()
        assert not record.exists()

    def test_discover_takes_a_key_the_guard_config_lacks_from_the_environment(self, tmp_path):
        stub, record = self._discover_stub(tmp_path)
        script = self._install(
            tmp_path,
            "snyk-agent-guard-discover.sh",
            f"REMOTE_HOOKS_BASE_URL=https://api.snyk.io\nAGENT_SCAN_COMMAND={stub}\n",
        )
        env = {"PATH": _ENV_PATH, "RECORD": str(record), "PUSH_KEY": "pk-env", "MACHINE_ID": "m-env"}
        result = self._run(["bash", str(script), "--client", "claude-code", "--scope", "servers"], env, payload="{}")
        assert result.returncode == 0, result.stderr
        assert (
            record.read_text()
            == "pk-env|https://api.snyk.io|m-env|guard discover --client claude-code --scope servers\n"
        )


class TestEnvModeInstallOptions:
    def test_placeholders_are_parsed(self):
        assert guard_module._parse_env_placeholders(
            ["PUSH_KEY=SNYK_ADS_PUSH_KEY", "REMOTE_HOOKS_BASE_URL=SNYK_API"]
        ) == {
            "PUSH_KEY": "SNYK_ADS_PUSH_KEY",
            "REMOTE_HOOKS_BASE_URL": "SNYK_API",
        }

    @pytest.mark.parametrize(
        "item", ["PUSH_KEY", "TENANT_ID=X", "OTHER=X", "PUSH_KEY=1X", "PUSH_KEY=$X", "PUSH_KEY=a b"]
    )
    def test_invalid_placeholders_are_rejected(self, item):
        with pytest.raises(ValueError):
            guard_module._parse_env_placeholders([item])

    _VALUES: ClassVar[dict[str, str]] = {
        "PUSH_KEY": "pk",
        "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
        "MACHINE_ID": "m",
    }

    def test_the_push_key_must_be_a_placeholder(self):
        with pytest.raises(ValueError, match="PUSH_KEY"):
            guard_module._check_env_mode(self._VALUES, {"MACHINE_ID": "M"})

    def test_the_url_must_be_a_snyk_endpoint(self):
        with pytest.raises(ValueError, match="Snyk"):
            guard_module._check_env_mode(
                {**self._VALUES, "REMOTE_HOOKS_BASE_URL": "https://x.example"}, {"PUSH_KEY": "P"}
            )

    @pytest.mark.parametrize(
        "placeholders",
        [
            {"PUSH_KEY": "SNYK_PUSH_KEY", "REMOTE_HOOKS_BASE_URL": "REMOTE_HOOKS_BASE_URL", "MACHINE_ID": "MACHINE_ID"},
            {"PUSH_KEY": "PUSH_KEY", "MACHINE_ID": "MACHINE_ID"},  # URL has no placeholder
        ],
    )
    def test_windows_needs_every_value_under_its_own_name(self, placeholders):
        with patch(f"{_G}.IS_WINDOWS", True), pytest.raises(ValueError, match="Windows"):
            guard_module._check_env_mode(self._VALUES, placeholders)

    def test_windows_accepts_values_under_their_own_names(self):
        with patch(f"{_G}.IS_WINDOWS", True):
            guard_module._check_env_mode(self._VALUES, {k: k for k in self._VALUES})

    def test_commands_reproduce_the_cursor_cloud_agent_setup(self):
        values = {
            **self._VALUES,
            "MACHINE_SERIAL": "",
            "AGENT_SCAN_COMMAND": "/usr/local/bin/snyk-agent-scan",
        }
        placeholders = {
            "PUSH_KEY": "SNYK_ADS_PUSH_KEY",
            "REMOTE_HOOKS_BASE_URL": "SNYK_API",
            "MACHINE_ID": "SNYK_ADS_MACHINE_ID",
        }
        with patch(f"{_G}.IS_WINDOWS", False):
            command = _build_hook_command(
                Path("/etc/cursor/hooks/snyk-agent-guard.sh"),
                "cursor",
                prefix=guard_module._env_mode_prefix(values, placeholders, guard_module._ENV_MODE_FORWARDER_KEYS),
            )
            discover = guard_module._build_discover_hook_command(
                Path("/etc/cursor/hooks/snyk-agent-guard-discover.sh"),
                "cursor",
                prefix=guard_module._env_mode_prefix(values, placeholders, guard_module._ENV_MODE_KEYS),
            )
        assert command == (
            'PUSH_KEY="$SNYK_ADS_PUSH_KEY" REMOTE_HOOKS_BASE_URL="$SNYK_API" MACHINE_ID="$SNYK_ADS_MACHINE_ID" '
            "MACHINE_SERIAL='' bash '/etc/cursor/hooks/snyk-agent-guard.sh' --client cursor"
        )
        assert discover == (
            'PUSH_KEY="$SNYK_ADS_PUSH_KEY" REMOTE_HOOKS_BASE_URL="$SNYK_API" MACHINE_ID="$SNYK_ADS_MACHINE_ID" '
            "MACHINE_SERIAL='' AGENT_SCAN_COMMAND='/usr/local/bin/snyk-agent-scan' "
            "bash '/etc/cursor/hooks/snyk-agent-guard-discover.sh' --client 'cursor' --scope servers"
        )
        assert _is_agent_scan_command(command) and _is_agent_scan_command(discover)

    @pytest.mark.parametrize("serial", [None, ""])
    def test_an_empty_serial_is_pinned_so_a_later_one_cannot_supply_it(self, serial):
        """As in main and the configuration file: the serial is an install-time snapshot."""
        values = {k: v for k, v in {**self._VALUES, "MACHINE_SERIAL": serial}.items() if v is not None}
        with patch(f"{_G}.IS_WINDOWS", False):
            prefix = guard_module._env_mode_prefix(values, {}, guard_module._ENV_MODE_FORWARDER_KEYS)
        assert "MACHINE_SERIAL=''" in prefix

    def test_a_serial_placeholder_still_reads_the_environment(self):
        with patch(f"{_G}.IS_WINDOWS", False):
            prefix = guard_module._env_mode_prefix(
                {"MACHINE_SERIAL": ""}, {"MACHINE_SERIAL": "SNYK_ADS_MACHINE_SERIAL"}, ("MACHINE_SERIAL",)
            )
        assert prefix == ('MACHINE_SERIAL="$SNYK_ADS_MACHINE_SERIAL"',)

    def test_windows_commands_carry_no_values(self):
        with patch(f"{_G}.IS_WINDOWS", True):
            command = _build_hook_command(Path("C:/h/snyk-agent-guard.ps1"), "codex", prefix=())
        assert command.endswith("-Client codex")

    @staticmethod
    def _args(**kwargs):
        return SimpleNamespace(**{"no_config_file": False, "env_placeholder": [], **kwargs})

    def test_placeholder_without_no_config_file_exits(self):
        with patch(f"{_G}.rich"), pytest.raises(SystemExit):
            guard_module._env_placeholders_from_args(
                self._args(env_placeholder=["PUSH_KEY=X"]), True, "pk", "https://api.snyk.io", "m", ""
            )

    def test_no_config_file_without_a_push_key_exits(self):
        with patch(f"{_G}.rich"), pytest.raises(SystemExit):
            guard_module._env_placeholders_from_args(
                self._args(no_config_file=True, env_placeholder=["PUSH_KEY=X"]),
                False,
                "",
                "https://api.snyk.io",
                "m",
                "",
            )

    _OWN_NAME_PLACEHOLDERS: ClassVar[list[str]] = [
        "PUSH_KEY=PUSH_KEY",
        "REMOTE_HOOKS_BASE_URL=REMOTE_HOOKS_BASE_URL",
        "MACHINE_ID=MACHINE_ID",
    ]

    def test_windows_does_not_require_an_inferred_agent_scan_command(self, monkeypatch):
        """The frozen binary always infers its own path; on Windows it can't reach the hooks, so it
        is dropped rather than demanded as a placeholder the admin never set."""
        monkeypatch.delenv("AGENT_SCAN_COMMAND", raising=False)
        with (
            patch(f"{_G}.IS_WINDOWS", True),
            patch(f"{_G}._agent_scan_command", return_value="C:/x/snyk-agent-scan.exe"),
            patch(f"{_G}.rich"),
        ):
            placeholders = guard_module._env_placeholders_from_args(
                self._args(no_config_file=True, env_placeholder=self._OWN_NAME_PLACEHOLDERS),
                True,
                "pk",
                "https://api.snyk.io",
                "m",
                "",
            )
        assert placeholders == {
            "PUSH_KEY": "PUSH_KEY",
            "REMOTE_HOOKS_BASE_URL": "REMOTE_HOOKS_BASE_URL",
            "MACHINE_ID": "MACHINE_ID",
        }

    def test_windows_still_requires_a_set_agent_scan_command_as_a_placeholder(self, monkeypatch):
        monkeypatch.setenv("AGENT_SCAN_COMMAND", "C:/x/snyk-agent-scan.exe")
        with (
            patch(f"{_G}.IS_WINDOWS", True),
            patch(f"{_G}.rich") as rich_mock,
            pytest.raises(SystemExit),
        ):
            guard_module._env_placeholders_from_args(
                self._args(no_config_file=True, env_placeholder=self._OWN_NAME_PLACEHOLDERS),
                True,
                "pk",
                "https://api.snyk.io",
                "m",
                "",
            )
        assert "missing: AGENT_SCAN_COMMAND" in str(rich_mock.print.call_args)

    def test_config_file_install_has_no_placeholders(self):
        assert (
            guard_module._env_placeholders_from_args(self._args(), True, "pk", "https://api.snyk.io", "m", "") is None
        )

    def test_uninstall_resolves_a_placeholder_from_its_environment(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SNYK_ADS_PUSH_KEY", "pk-from-env")
        monkeypatch.setenv("SNYK_API", "https://api.eu.snyk.io")
        cmd = 'PUSH_KEY="$SNYK_ADS_PUSH_KEY" REMOTE_HOOKS_BASE_URL="$SNYK_API" bash \'/x/snyk-agent-guard.sh\' --client cursor'
        info = _parse_command_info(cmd, [], tmp_path / "hooks.json")
        assert (info["auth_value"], info["host"]) == ("pk-from-env", "api.eu.snyk.io")

    @pytest.mark.parametrize(
        "cmd",
        [
            "powershell -File 'C:\\h\\snyk-agent-guard.ps1' -Client codex",
            "bash '/x/snyk-agent-guard.sh' --client cursor",
        ],
        ids=["windows", "posix-inherited"],
    )
    @pytest.mark.parametrize("key_variable", ["PUSH_KEY", "PUSHKEY"])
    def test_uninstall_reads_an_env_mode_command_without_assignments_from_its_environment(
        self, tmp_path, monkeypatch, cmd, key_variable
    ):
        monkeypatch.delenv("PUSH_KEY", raising=False)
        monkeypatch.delenv("PUSHKEY", raising=False)
        monkeypatch.setenv(key_variable, "pk-from-env")
        monkeypatch.setenv("REMOTE_HOOKS_BASE_URL", "https://api.eu.snyk.io")
        info = _parse_command_info(cmd, [], tmp_path / "hooks.json")
        assert (info["auth_value"], info["host"]) == ("pk-from-env", "api.eu.snyk.io")

    def test_with_a_config_file_the_environment_is_never_read(self, tmp_path, monkeypatch):
        """guard install writes every key, so the hook takes none from the environment."""
        monkeypatch.setenv("PUSH_KEY", "pk-from-env")
        path = tmp_path / "hooks.json"
        config = guard_module._guard_config_path(path)
        config.parent.mkdir(parents=True)
        config.write_bytes(guard_module._render_guard_config({"REMOTE_HOOKS_BASE_URL": "https://api.snyk.io"}))
        info = _parse_command_info("bash '/x/snyk-agent-guard.sh' --client cursor", [], path)
        assert (info["auth_value"], info["shared_push_key"]) == ("", False)

    @pytest.mark.parametrize("unreadable", ["no-permission", "directory"])
    def test_an_unreadable_config_file_is_not_filled_in_from_elsewhere(self, tmp_path, monkeypatch, unreadable):
        """The scripts fail open on a file they can't read and take nothing from the command or
        the environment, so uninstall must not either: not a stale literal, not a shared key."""
        monkeypatch.setenv("PUSH_KEY", "pk-shared")
        monkeypatch.setenv("SNYK_TOKEN", "snyk-tok")
        path = tmp_path / "hooks.json"
        cmd = "PUSH_KEY='pk-stale' TENANT_ID='tid-1' bash '/x/snyk-agent-guard.sh' --client cursor"
        with patch(f"{_G}.IS_WINDOWS", False):
            _setup_cursor_hooks(cmd, path)
        config = guard_module._guard_config_path(path)
        config.parent.mkdir(parents=True, exist_ok=True)
        if unreadable == "directory":
            config.mkdir()
            context = contextlib.nullcontext()
        else:
            config.write_bytes(guard_module._render_guard_config({"PUSH_KEY": "pk-file", "TENANT_ID": "tid-1"}))
            context = _unreadable(config)
        with context:
            info = _parse_command_info(cmd, [], path)
            assert (info["auth_value"], info["config_unreadable"], info["shared_push_key"]) == ("", True, False)
            with patch(f"{_G}.revoke_push_key") as revoke, patch(f"{_G}.rich") as mock_rich:
                _run_uninstall(SimpleNamespace(client="cursor", file=str(path), managed=False))
        revoke.assert_not_called()
        printed = " ".join(str(c) for c in mock_rich.print.call_args_list)
        assert f"{guard_module.GUARD_CONFIG_NAME} could not be read" in printed
        # A file is removed with the scripts; a directory in its place isn't Guard's to delete.
        assert config.is_dir() if unreadable == "directory" else not config.exists()

    def test_uninstall_still_revokes_a_literal_push_key_from_an_earlier_version(self, tmp_path):
        """Earlier versions wrote the minted key onto the command; that one is install's to revoke."""
        cmd = "PUSH_KEY='pk-own' TENANT_ID='tid-1' bash '/x/snyk-agent-guard.sh' --client cursor"
        info = _parse_command_info(cmd, [], tmp_path / "hooks.json")
        assert (info["auth_value"], info["tenant_id"], info["shared_push_key"]) == ("pk-own", "tid-1", False)

    def test_an_unset_placeholder_is_no_push_key(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SNYK_ADS_PUSH_KEY", raising=False)
        # The command assigns PUSH_KEY, so the hook never sees this one.
        monkeypatch.setenv("PUSH_KEY", "pk-not-used")
        cmd = "PUSH_KEY=\"$SNYK_ADS_PUSH_KEY\" bash '/x/snyk-agent-guard.sh' --client cursor"
        assert _parse_command_info(cmd, [], tmp_path / "hooks.json")["auth_value"] == ""

    def test_a_token_command_parameter_outranks_a_push_key_from_the_environment(self, tmp_path, monkeypatch):
        """main's PowerShell machine identity command, without a configuration file: as in the
        script, the -TokenCommand parameter wins over a PUSH_KEY in the environment."""
        monkeypatch.setenv("PUSH_KEY", "pk-ambient")
        cmd = (
            "powershell -NoProfile -ExecutionPolicy Bypass -File 'C:/x/snyk-agent-guard.ps1' -Client cursor "
            "-TokenCommand 'C:/ads/ads-installer.exe' -RemoteUrl 'https://api.snyk.io' -TenantId 'tid-1'"
        )
        info = _parse_command_info(cmd, [], tmp_path / "hooks.json")
        assert (info["auth_type"], info["auth_value"], info["tenant_id"]) == ("machine", "", "tid-1")

    def test_an_unset_push_key_placeholder_stays_a_push_key_install(self, tmp_path, monkeypatch):
        """--no-config-file installs are push-key only: an ADS_TOKEN_COMMAND in the uninstaller's
        environment must not make one look like machine identity, which would skip the revoke note."""
        monkeypatch.delenv("SNYK_ADS_PUSH_KEY", raising=False)
        monkeypatch.setenv("ADS_TOKEN_COMMAND", "/opt/ads/ads-installer")
        path = tmp_path / "hooks.json"
        cmd = "PUSH_KEY=\"$SNYK_ADS_PUSH_KEY\" bash '/x/snyk-agent-guard.sh' --client cursor"
        info = _parse_command_info(cmd, [], path)
        assert (info["auth_type"], info["auth_value"]) == ("pushkey", "")

        with patch(f"{_G}.IS_WINDOWS", False):
            _setup_cursor_hooks(cmd, path)
        with patch(f"{_G}.revoke_push_key") as revoke, patch(f"{_G}.rich") as mock_rich:
            _run_uninstall(SimpleNamespace(client="cursor", file=str(path), managed=False))
        revoke.assert_not_called()
        printed = " ".join(str(c) for c in mock_rich.print.call_args_list)
        assert "Push key was not revoked" in printed

    @pytest.mark.parametrize(
        "cmd",
        [
            "PUSH_KEY=\"$SNYK_ADS_PUSH_KEY\" TENANT_ID='tid-1' bash '/x/snyk-agent-guard.sh' --client cursor",
            "bash '/x/snyk-agent-guard.sh' --client cursor",
        ],
        ids=["placeholder", "inherited"],
    )
    def test_uninstall_never_revokes_an_env_mode_push_key(self, tmp_path, monkeypatch, cmd):
        """The key comes from the hooks' environment and is usually shared by every machine;
        install never minted it, so uninstall must not revoke it even with SNYK_TOKEN set."""
        monkeypatch.setenv("SNYK_ADS_PUSH_KEY", "pk-shared")
        monkeypatch.setenv("PUSH_KEY", "pk-shared")
        monkeypatch.setenv("TENANT_ID", "tid-1")
        monkeypatch.setenv("SNYK_TOKEN", "snyk-tok")
        path = tmp_path / "hooks.json"
        info = _parse_command_info(cmd, [], path)
        assert (info["auth_value"], info["shared_push_key"]) == ("pk-shared", True)

        with patch(f"{_G}.IS_WINDOWS", False):
            _setup_cursor_hooks(cmd, path)
        with patch(f"{_G}.revoke_push_key") as revoke, patch(f"{_G}.rich") as mock_rich:
            _run_uninstall(SimpleNamespace(client="cursor", file=str(path), managed=False))
        revoke.assert_not_called()
        printed = " ".join(str(c) for c in mock_rich.print.call_args_list)
        assert "read it from their environment" in printed
        assert not path.exists()  # the file held only Guard's hooks

    def test_uninstall_still_revokes_a_config_file_push_key(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SNYK_TOKEN", "snyk-tok")
        path = tmp_path / "hooks.json"
        with patch(f"{_G}.IS_WINDOWS", False):
            cmd = _build_hook_command(guard_module._forwarder_script_path(path), "cursor")
            _setup_cursor_hooks(cmd, path)
        config = guard_module._guard_config_path(path)
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_bytes(
            guard_module._render_guard_config(
                {"PUSH_KEY": "pk-own", "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io", "TENANT_ID": "tid-1"}
            )
        )
        assert _parse_command_info(cmd, [], path)["shared_push_key"] is False
        with patch(f"{_G}.revoke_push_key") as revoke, patch(f"{_G}.rich"):
            _run_uninstall(SimpleNamespace(client="cursor", file=str(path), managed=False))
        revoke.assert_called_once_with("https://api.snyk.io", "tid-1", "snyk-tok", "pk-own")


@pytest.mark.skipif(IS_WINDOWS, reason="bash script; skipped on Windows")
class TestEnvModeInstallEndToEnd:
    """Real _install_hooks runs with --no-config-file: real scripts, real files, a local server."""

    _PLACEHOLDERS: ClassVar[dict[str, str]] = {"PUSH_KEY": "SNYK_TEST_PUSH_KEY", "MACHINE_ID": "SNYK_TEST_MACHINE_ID"}

    @pytest.fixture(autouse=True)
    def _env(self, monkeypatch, local_env_mode):
        if not shutil.which("bash"):
            pytest.skip("bash not available")
        monkeypatch.setenv("AGENT_SCAN_COMMAND", "/usr/local/bin/snyk-agent-scan")
        # The test event must use the install's values, not ones from the installer's environment.
        monkeypatch.setenv("PUSH_KEY", "pk-from-environment")
        monkeypatch.setenv("REMOTE_HOOKS_BASE_URL", "https://api.snyk.io")
        with patch(f"{_G}.IS_WINDOWS", False), patch(f"{_G}.rich"):
            yield

    def _install(self, config: Path, url: str, **kwargs) -> None:
        _install_hooks(
            "claude",
            "claude-code",
            "pk-1",
            url,
            config,
            "user",
            "Claude Code",
            False,
            "tid-1",
            "",
            "machine-42",
            machine_serial="",
            **{"env_placeholders": self._PLACEHOLDERS, **kwargs},
        )

    def test_install_says_a_config_file_would_win(self, tmp_path, success_hook_server):
        with patch(f"{_G}.rich") as mock_rich:
            self._install(tmp_path / "settings.json", success_hook_server)
        printed = " ".join(str(c) for c in mock_rich.print.call_args_list)
        assert f"a {guard_module.GUARD_CONFIG_NAME} next to the scripts would win over the environment" in printed
        assert "AGENT_SCAN_COMMAND must be the absolute path" not in printed

    def test_install_says_what_an_agent_scan_command_placeholder_must_hold(self, tmp_path, success_hook_server):
        placeholders = {**self._PLACEHOLDERS, "AGENT_SCAN_COMMAND": "SNYK_AGENT_SCAN"}
        with patch(f"{_G}.rich") as mock_rich:
            self._install(tmp_path / "settings.json", success_hook_server, env_placeholders=placeholders)
        printed = " ".join(str(c) for c in mock_rich.print.call_args_list)
        assert "AGENT_SCAN_COMMAND must be the absolute path of an executable file when the hooks run" in printed

    def test_install_writes_no_guard_config_and_placeholder_commands(self, tmp_path, success_hook_server):
        config = tmp_path / "settings.json"
        _SuccessHookHandler.requests = []
        self._install(config, success_hook_server)

        assert not guard_module._guard_config_path(config).exists()
        commands = TestHookConfigEndToEnd._guard_commands(config)
        forwarder = next(c for c in commands if "discover" not in c)
        assert forwarder.startswith(
            f'PUSH_KEY="$SNYK_TEST_PUSH_KEY" REMOTE_HOOKS_BASE_URL={_shell_quote(success_hook_server)} '
            "MACHINE_ID=\"$SNYK_TEST_MACHINE_ID\" MACHINE_SERIAL='' bash "
        )
        assert all(c.endswith(("--client claude-code", "--scope servers")) for c in commands)
        assert all("pk-1" not in c for c in commands)
        # The test event ran the installed script without a configuration file, with the
        # install's values in its environment.
        request = _SuccessHookHandler.requests[0]
        assert request["headers"]["X-Client-Id"] == "pk-1"
        user = json.loads(request["headers"]["X-User"])
        assert user["cli_version"]
        assert {"install_source", "install_mode", "os", "arch"}.isdisjoint(user)

    def test_installed_commands_run_with_the_placeholders_set(self, tmp_path, success_hook_server):
        config = tmp_path / "settings.json"
        self._install(config, success_hook_server)
        forwarder = next(c for c in TestHookConfigEndToEnd._guard_commands(config) if "discover" not in c)
        _SuccessHookHandler.requests = []
        result = subprocess.run(
            ["bash", "-c", forwarder],
            input='{"hook_event_name":"test","session_id":"s1"}',
            capture_output=True,
            text=True,
            timeout=10,
            env={"PATH": _ENV_PATH, "SNYK_TEST_PUSH_KEY": "pk-runtime", "SNYK_TEST_MACHINE_ID": "machine-runtime"},
        )
        assert result.returncode == 0, result.stderr
        headers = _SuccessHookHandler.requests[0]["headers"]
        assert headers["X-Client-Id"] == "pk-runtime"
        assert json.loads(headers["X-User"])["identifier"] == "machine-runtime"

    def test_switching_to_env_mode_removes_the_guard_config(self, tmp_path, success_hook_server):
        config = tmp_path / "settings.json"
        TestHookConfigEndToEnd._install(config, success_hook_server)
        assert guard_module._guard_config_path(config).exists()

        self._install(config, success_hook_server)

        assert not guard_module._guard_config_path(config).exists()

    def test_failed_switch_to_env_mode_restores_the_guard_config(self, tmp_path, success_hook_server, hook_server):
        config = tmp_path / "settings.json"
        TestHookConfigEndToEnd._install(config, success_hook_server)
        guard_config = guard_module._guard_config_path(config)
        before = (config.read_bytes(), guard_config.read_bytes())

        with pytest.raises(SystemExit):
            self._install(config, hook_server)

        assert (config.read_bytes(), guard_config.read_bytes()) == before

    def test_failed_managed_switch_to_env_mode_restores_the_guard_config_mode(
        self, tmp_path, success_hook_server, hook_server
    ):
        """A managed env-mode install writes no file, so has no mode of its own: the rollback
        puts the previous one back as it was, never 0644 less the umask."""
        config = tmp_path / "managed-settings.json"
        TestHookConfigEndToEnd._install(config, success_hook_server, scope="managed")
        guard_config = guard_module._guard_config_path(config)
        guard_config.chmod(0o600)
        before = guard_config.read_bytes()

        with pytest.raises(SystemExit):
            self._install_managed(config, hook_server)

        assert guard_config.read_bytes() == before
        assert stat.S_IMODE(guard_config.stat().st_mode) == 0o600

    def _install_managed(self, config: Path, url: str) -> None:
        _install_hooks(
            "claude",
            "claude-code",
            "pk-1",
            url,
            config,
            "managed",
            "Claude Code",
            False,
            "tid-1",
            "",
            "machine-42",
            machine_serial="",
            env_placeholders=self._PLACEHOLDERS,
        )

    def test_a_foreign_endpoint_is_refused_before_anything_is_written(self, tmp_path):
        config = tmp_path / "settings.json"
        with pytest.raises(ValueError, match="Snyk"):
            self._install(config, "https://attacker.example")
        assert not config.exists()
        assert not (tmp_path / "hooks").exists()


@pytest.mark.skipif(not IS_WINDOWS, reason="PowerShell script; Windows only")
class TestPowerShellScriptsEnvMode:
    """The PowerShell counterpart of TestHookScriptsEnvMode."""

    @pytest.fixture(autouse=True)
    def _skip_no_powershell(self):
        if not shutil.which("powershell") and not shutil.which("pwsh"):
            pytest.skip("powershell not available")

    @staticmethod
    def _run(
        script: str,
        tmp_path: Path,
        args: list[str],
        env: dict,
        config: str | None = None,
        payload: str = "{}",
        *,
        local: bool = True,
    ):
        """Run a copy of *script*; with *local* (the default) one that also accepts the local test
        server from the environment (see _with_local_env_urls)."""
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir(exist_ok=True)
        dest = hooks_dir / script
        content = _get_script_path(script).read_bytes()
        dest.write_bytes(_with_local_env_urls(content) if local else content)
        if config is not None:
            (hooks_dir / guard_module.GUARD_CONFIG_NAME).write_text(config)
        names = (
            "PUSH_KEY",
            "PUSHKEY",
            "ADS_TOKEN_COMMAND",
            "TENANT_ID",
            "REMOTE_HOOKS_BASE_URL",
            "MACHINE_ID",
            "MACHINE_SERIAL",
            "AGENT_SCAN_COMMAND",
        )
        base = {k: v for k, v in os.environ.items() if k not in names}
        exe = "powershell" if shutil.which("powershell") else "pwsh"
        return subprocess.run(
            [exe, "-NoProfile", "-File", str(dest), *args],
            input=payload,
            capture_output=True,
            text=True,
            timeout=30,
            env={**base, **env},
        )

    _EVENT = '{"hook_event_name":"test","session_id":"s1"}'

    def test_values_come_from_the_environment(self, tmp_path, hook_server):
        env = {"PUSHKEY": "pk-env", "REMOTE_HOOKS_BASE_URL": hook_server, "MACHINE_ID": "m-env", "MACHINE_SERIAL": "s"}
        result = self._run("snyk-agent-guard.ps1", tmp_path, ["-Client", "claude-code"], env, payload=self._EVENT)
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-env"
        assert json.loads(_HookHandler.last_request["headers"]["X-User"])["machine_serial"] == "s"

    def test_the_guard_config_wins_over_the_environment(self, tmp_path, hook_server):
        config = f"PUSH_KEY=pk-file\nREMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=m-file\n"
        env = {"PUSH_KEY": "pk-env", "REMOTE_HOOKS_BASE_URL": _closed_port_url(), "MACHINE_ID": "m-env"}
        result = self._run("snyk-agent-guard.ps1", tmp_path, ["-Client", "claude-code"], env, config, self._EVENT)
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-file"

    @pytest.mark.parametrize("client", SYSTEM_MESSAGE_CLIENTS + NO_STDOUT_CLIENTS)
    def test_a_missing_guard_config_and_no_values_fails_open(self, tmp_path, hook_server, client):
        result = self._run("snyk-agent-guard.ps1", tmp_path, ["-Client", client], {}, payload=self._EVENT)
        _assert_failed_open_for_missing_config(result, client)

    def test_a_key_the_guard_config_lacks_comes_from_the_parameter_then_the_environment(self, tmp_path, hook_server):
        config = f"REMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=m-file\n"
        env = {"PUSH_KEY": "pk-env", "MACHINE_ID": "m-env"}
        args = ["-Client", "claude-code", "-PushKey", "pk-param", "-MachineId", "m-param"]
        result = self._run("snyk-agent-guard.ps1", tmp_path, args, env, config, self._EVENT)
        assert result.returncode == 0, result.stderr
        headers = _HookHandler.last_request["headers"]
        assert headers["X-Client-Id"] == "pk-param"
        assert json.loads(headers["X-User"])["identifier"] == "m-file"

        result = self._run("snyk-agent-guard.ps1", tmp_path, ["-Client", "claude-code"], env, config, self._EVENT)
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-env"

    def test_an_empty_key_in_the_guard_config_is_not_taken_from_elsewhere(self, tmp_path, hook_server):
        config = f"PUSH_KEY=\nREMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=m\n"
        args = ["-Client", "claude-code", "-PushKey", "pk-param"]
        result = self._run("snyk-agent-guard.ps1", tmp_path, args, {"PUSH_KEY": "pk-env"}, config, self._EVENT)
        _assert_generic_fail_open(result)
        assert _HookHandler.last_request is None

    def test_unreadable_guard_config_fails_open(self, tmp_path, hook_server):
        config = f"PUSH_KEY=pk-file\nREMOTE_HOOKS_BASE_URL={hook_server}\nMACHINE_ID=m-file\n"
        conf = tmp_path / "hooks" / guard_module.GUARD_CONFIG_NAME
        conf.parent.mkdir()
        conf.write_text(config)
        env = {"PUSH_KEY": "pk-env", "REMOTE_HOOKS_BASE_URL": hook_server, "MACHINE_ID": "m-env"}
        args = ["-Client", "claude-code", "-PushKey", "pk-param"]
        with _unreadable(conf):
            result = self._run("snyk-agent-guard.ps1", tmp_path, args, env, payload=self._EVENT)
        _assert_failed_open_for_missing_config(result, "claude-code")

    def test_an_endpoint_other_than_snyk_is_refused(self, tmp_path):
        env = {"PUSH_KEY": "pk", "REMOTE_HOOKS_BASE_URL": "https://attacker.example", "MACHINE_ID": "m"}
        result = self._run("snyk-agent-guard.ps1", tmp_path, ["-Client", "claude-code"], env, payload=self._EVENT)
        _assert_generic_fail_open(result)

    def test_discover_never_evaluates_a_command_string(self, tmp_path):
        hijack = tmp_path / "hijack"
        env = {
            "PUSH_KEY": "pk",
            "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
            "MACHINE_ID": "m",
            "AGENT_SCAN_COMMAND": f"New-Item -Path '{hijack}';",
        }
        result = self._run("snyk-agent-guard-discover.ps1", tmp_path, ["-Client", "cursor", "-Scope", "servers"], env)
        assert result.returncode == 0
        assert not hijack.exists()

    @pytest.mark.parametrize("url", ["http://127.0.0.1:1", "http://localhost:1"])
    def test_the_shipped_script_refuses_a_local_endpoint_from_the_environment(self, tmp_path, url):
        env = {"PUSH_KEY": "pk", "REMOTE_HOOKS_BASE_URL": url, "MACHINE_ID": "m"}
        result = self._run(
            "snyk-agent-guard.ps1",
            tmp_path,
            ["-Client", "claude-code"],
            env,
            payload=self._EVENT,
            local=False,
        )
        _assert_generic_fail_open(result)

    def test_machine_identity_comes_from_the_environment_without_a_config_file(self, tmp_path, hook_server):
        token_command = _fake_ps_token_command(tmp_path)
        env = {
            "ADS_TOKEN_COMMAND": str(token_command),
            "TENANT_ID": "tenant-1",
            "REMOTE_HOOKS_BASE_URL": hook_server + "/",
            "MACHINE_ID": "m",
        }
        result = self._run("snyk-agent-guard.ps1", tmp_path, ["-Client", "cursor"], env, payload=self._EVENT)
        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert req["path"] == "/hidden/tenants/tenant-1/agent-monitor/hooks/cursor?version=2025-11-11"
        assert req["headers"]["Authorization"] == "Bearer machine-token-123"

    def test_an_earlier_machine_identity_command_works_without_a_config_file(self, tmp_path, hook_server):
        """main's -TokenCommand/-TenantId parameters, which outrank a push key in the environment."""
        token_command = _fake_ps_token_command(tmp_path)
        args = [
            "-Client",
            "cursor",
            "-TokenCommand",
            str(token_command),
            "-RemoteUrl",
            hook_server + "/",
            "-TenantId",
            "tenant-1",
            "-MachineId",
            "m",
        ]
        env = {"PUSH_KEY": "pk-ambient", "TENANT_ID": "tenant-env"}
        result = self._run("snyk-agent-guard.ps1", tmp_path, args, env, payload=self._EVENT)
        assert result.returncode == 0, result.stderr
        req = _HookHandler.last_request
        assert req["path"] == "/hidden/tenants/tenant-1/agent-monitor/hooks/cursor?version=2025-11-11"
        assert req["headers"]["Authorization"] == "Bearer machine-token-123"
        assert "X-Client-Id" not in req["headers"]

    def test_an_installed_config_file_pins_the_push_key_over_an_env_token_command(self, tmp_path, hook_server):
        token_command = _fake_ps_token_command(tmp_path)
        config = guard_module._render_guard_config(
            {"PUSH_KEY": "pk-file", "REMOTE_HOOKS_BASE_URL": hook_server, "MACHINE_ID": "m"}
        ).decode()
        env = {"ADS_TOKEN_COMMAND": str(token_command), "TENANT_ID": "tenant-1"}
        args = ["-Client", "claude-code", "-TokenCommand", str(token_command), "-TenantId", "tenant-1"]
        result = self._run("snyk-agent-guard.ps1", tmp_path, args, env, config, self._EVENT)
        assert result.returncode == 0, result.stderr
        assert _HookHandler.last_request["headers"]["X-Client-Id"] == "pk-file"
        assert not (tmp_path / "token-runs").exists()

    @pytest.mark.parametrize("kind", ["relative", "missing", "directory"])
    def test_an_env_token_command_must_be_an_existing_file(self, tmp_path, hook_server, kind):
        token_command = _fake_ps_token_command(tmp_path)
        value = {
            "relative": token_command.name,
            "missing": str(tmp_path / "no-such-installer"),
            "directory": str(tmp_path),
        }[kind]
        env = {
            "PATH": f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}",
            "ADS_TOKEN_COMMAND": value,
            "TENANT_ID": "tenant-1",
            "REMOTE_HOOKS_BASE_URL": hook_server,
            "MACHINE_ID": "m",
        }
        result = self._run("snyk-agent-guard.ps1", tmp_path, ["-Client", "claude-code"], env, payload=self._EVENT)
        _assert_generic_fail_open(result)
        assert _HookHandler.last_request is None
        assert not (tmp_path / "token-runs").exists()

    def test_machine_identity_from_the_environment_needs_a_snyk_endpoint(self, tmp_path, hook_server):
        token_command = _fake_ps_token_command(tmp_path)
        env = {
            "ADS_TOKEN_COMMAND": str(token_command),
            "TENANT_ID": "tenant-1",
            "REMOTE_HOOKS_BASE_URL": hook_server,
            "MACHINE_ID": "m",
        }
        result = self._run(
            "snyk-agent-guard.ps1", tmp_path, ["-Client", "claude-code"], env, payload=self._EVENT, local=False
        )
        _assert_generic_fail_open(result)
        assert not (tmp_path / "token-runs").exists()

    def test_discover_hands_a_machine_identity_from_the_environment_to_guard_discover(self, tmp_path):
        stub, record = TestPowerShellDiscoveryHookScriptMachineIdentity._env_recording_stub(tmp_path)
        token_command = _fake_ps_token_command(tmp_path)
        env = {
            "ADS_TOKEN_COMMAND": str(token_command),
            "TENANT_ID": "tenant-1",
            "REMOTE_HOOKS_BASE_URL": "https://api.snyk.io",
            "MACHINE_ID": "m",
            "AGENT_SCAN_COMMAND": str(stub),
        }
        args = ["-Client", "cursor", "-Scope", "servers"]
        result = self._run("snyk-agent-guard-discover.ps1", tmp_path, args, env)
        assert result.returncode == 0, result.stderr
        seen = json.loads(record.read_text())
        assert (seen["PUSH_KEY"] or "", seen["ADS_TOKEN_COMMAND"], seen["TENANT_ID"]) == (
            "",
            str(token_command),
            "tenant-1",
        )

        # A push key wins, so guard discover gets no machine identity to prefer.
        record.unlink()
        result = self._run("snyk-agent-guard-discover.ps1", tmp_path, args, {**env, "PUSH_KEY": "pk-env"})
        assert result.returncode == 0, result.stderr
        seen = json.loads(record.read_text())
        assert (seen["PUSH_KEY"], seen["ADS_TOKEN_COMMAND"] or "", seen["TENANT_ID"] or "") == ("pk-env", "", "")

        # A token command from the environment that isn't a fully qualified existing file ends discovery.
        record.unlink()
        result = self._run(
            "snyk-agent-guard-discover.ps1", tmp_path, args, {**env, "ADS_TOKEN_COMMAND": token_command.name}
        )
        assert result.returncode == 0
        assert not record.exists()

    def test_discover_does_nothing_with_an_empty_endpoint_in_the_guard_config(self, tmp_path):
        """`REMOTE_HOOKS_BASE_URL=` pins the URL as unset, and `guard discover` would fall back to its
        default API, so it ends discovery, as the forwarder fails open."""
        stub, record = TestPowerShellDiscoveryHookScriptMachineIdentity._env_recording_stub(tmp_path)
        env = {"REMOTE_HOOKS_BASE_URL": "https://api.snyk.io"}
        args = ["-Client", "cursor", "-Scope", "servers"]
        for url in ("https://api.eu.snyk.io", ""):
            config = f"PUSH_KEY=pk\nREMOTE_HOOKS_BASE_URL={url}\nMACHINE_ID=m\nAGENT_SCAN_COMMAND={stub}\n"
            result = self._run("snyk-agent-guard-discover.ps1", tmp_path, args, env, config)
            assert result.returncode == 0, result.stderr
            # The control (a URL in the file) runs guard discover; the empty one never does.
            assert record.exists() == bool(url)
            record.unlink(missing_ok=True)

    def test_discover_does_nothing_without_an_endpoint(self, tmp_path):
        """`guard discover` would fall back to its default API, so a missing URL ends discovery."""
        marker = tmp_path / "invoked"
        stub = tmp_path / "snyk-agent-scan.cmd"
        stub.write_text(f'@echo off\r\ntype nul > "{marker}"\r\n')
        env = {"PUSH_KEY": "pk", "MACHINE_ID": "m", "AGENT_SCAN_COMMAND": str(stub)}
        result = self._run(
            "snyk-agent-guard-discover.ps1",
            tmp_path,
            ["-Client", "cursor", "-Scope", "servers"],
            env,
        )
        assert result.returncode == 0
        assert not marker.exists()


class TestAgentScanCommandCheck:
    """guard install refuses an AGENT_SCAN_COMMAND the discovery hook would not run."""

    @pytest.fixture
    def executable(self, tmp_path) -> Path:
        path = tmp_path / "bin" / ("snyk-agent-scan.exe" if IS_WINDOWS else "snyk-agent-scan")
        path.parent.mkdir()
        path.write_text("#!/bin/sh\n")
        path.chmod(0o755)
        return path

    @pytest.mark.parametrize(
        "value",
        [
            "uvx snyk-agent-scan@latest",
            "snyk-agent-scan",
            "./bin/snyk-agent-scan",
            "cd /repo; uv run -m src.agent_scan.cli",
        ],
    )
    def test_refuses_anything_but_an_absolute_path(self, value):
        with pytest.raises(ValueError, match="absolute path of an executable file"):
            guard_module._check_agent_scan_command(value)

    def test_refuses_a_missing_file(self, tmp_path):
        with pytest.raises(ValueError, match="absolute path of an executable file"):
            guard_module._check_agent_scan_command(str(tmp_path / "missing"))

    def test_refuses_a_directory(self, tmp_path):
        with pytest.raises(ValueError, match="absolute path of an executable file"):
            guard_module._check_agent_scan_command(str(tmp_path))

    @pytest.mark.skipif(IS_WINDOWS, reason="Windows has no execute bit")
    def test_refuses_a_file_that_is_not_executable(self, executable):
        executable.chmod(0o644)
        with pytest.raises(ValueError, match="absolute path of an executable file"):
            guard_module._check_agent_scan_command(str(executable))

    def test_accepts_an_absolute_executable_and_nothing(self, executable):
        guard_module._check_agent_scan_command(str(executable))
        guard_module._check_agent_scan_command("")

    @staticmethod
    def _args(tmp_path, **extra):
        return SimpleNamespace(
            client="claude",
            url="https://api.snyk.io",
            tenant_id="",
            file=str(tmp_path / "settings.json"),
            managed=False,
            machine_id="machine-42",
            **extra,
        )

    @pytest.mark.parametrize("env_mode", [False, True], ids=["config-file", "env-mode"])
    def test_install_fails_before_anything_is_minted_or_written(self, tmp_path, monkeypatch, capsys, env_mode):
        monkeypatch.setenv("PUSH_KEY", "pk-1234")
        monkeypatch.setenv("AGENT_SCAN_COMMAND", "uvx snyk-agent-scan@latest")
        extra = {"no_config_file": True, "env_placeholder": ["PUSH_KEY=SNYK_PK"]} if env_mode else {}
        with (
            patch(f"{_G}.IS_WINDOWS", False),
            patch(f"{_G}.mint_push_key") as mint,
            patch(f"{_G}._install_hooks") as install,
            pytest.raises(SystemExit) as excinfo,
        ):
            _run_install(self._args(tmp_path, **extra))
        assert excinfo.value.code == 1
        mint.assert_not_called()
        install.assert_not_called()
        assert "AGENT_SCAN_COMMAND must be the absolute path" in capsys.readouterr().out
        assert list(tmp_path.iterdir()) == []

    @pytest.mark.parametrize("env_mode", [False, True], ids=["config-file", "env-mode"])
    def test_install_accepts_an_absolute_executable(self, tmp_path, monkeypatch, executable, env_mode):
        monkeypatch.setenv("PUSH_KEY", "pk-1234")
        monkeypatch.setenv("AGENT_SCAN_COMMAND", str(executable))
        extra = {"no_config_file": True, "env_placeholder": ["PUSH_KEY=SNYK_PK"]} if env_mode else {}
        with (
            patch(f"{_G}.IS_WINDOWS", False),
            patch(f"{_G}._install_hooks") as install,
            patch(f"{_G}._send_servers_discovered_event", return_value=True),
        ):
            _run_install(self._args(tmp_path, **extra))
        install.assert_called_once()

    def test_a_placeholder_is_only_checked_when_the_hook_runs(self, tmp_path, monkeypatch):
        """Install can't see the value a placeholder expands to, so it doesn't refuse one."""
        monkeypatch.setenv("PUSH_KEY", "pk-1234")
        monkeypatch.setenv("AGENT_SCAN_COMMAND", "uvx snyk-agent-scan@latest")
        args = self._args(
            tmp_path, no_config_file=True, env_placeholder=["PUSH_KEY=SNYK_PK", "AGENT_SCAN_COMMAND=SNYK_CMD"]
        )
        with (
            patch(f"{_G}.IS_WINDOWS", False),
            patch(f"{_G}._install_hooks") as install,
            patch(f"{_G}._send_servers_discovered_event", return_value=True),
        ):
            _run_install(args)
        install.assert_called_once()


class TestUninstallKeepsHooksThatOnlyMentionTheScript:
    """A customer hook that references the Guard script by path is not a Guard hook."""

    def test_uninstall_removes_only_the_guard_hook(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        script = tmp_path / "hooks" / "snyk-agent-guard.sh"
        customer = {"type": "command", "command": f"grep -c curl {script}"}
        guard = {"type": "command", "command": f"bash {_shell_quote(str(script))} --client claude-code"}
        settings = tmp_path / "settings.json"
        settings.write_text(
            json.dumps(
                {"hooks": {"PreToolUse": [{"matcher": "", "hooks": [guard]}, {"matcher": "", "hooks": [customer]}]}}
            )
        )

        with patch(f"{_G}.revoke_push_key") as revoke:
            _run_uninstall(SimpleNamespace(client="claude", file=str(settings), managed=False))

        revoke.assert_not_called()
        assert json.loads(settings.read_text())["hooks"] == {"PreToolUse": [{"matcher": "", "hooks": [customer]}]}
