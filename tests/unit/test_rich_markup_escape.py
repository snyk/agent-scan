"""Values printed through Rich markup must be escaped.

Rich parses ``[...]`` in the string given to ``rich.print`` / ``console.print`` as markup. A path,
error message or config value that contains ``[/]`` or ``[/dim]`` makes it raise ``MarkupError``,
which turns a handled error into a traceback (and, in the install rollback, skipped restoring a
hook script). Text like ``\\[cache]`` in a Windows path does not raise but prints wrong.

So every value interpolated into an f-string passed to a Rich ``print`` (``rich.print``,
``console.print``, ...), and every variable passed to one directly, must be wrapped in
``rich.markup.escape`` (or printed with ``markup=False`` or as a ``Text``), unless it is listed in
``_ALLOWED`` below.
"""

import ast
import os
from pathlib import Path
from typing import TypeGuard
from unittest.mock import patch

import pytest

from agent_scan import guard as guard_module
from agent_scan.cli import load_config_file
from agent_scan.models import InspectedPath, InspectedServer, ScanError, StdioServer
from agent_scan.printer import print_inspected_path

_SRC = Path(__file__).resolve().parents[2] / "src" / "agent_scan"

# (file relative to src/agent_scan, enclosing function, interpolated expression). Only values our
# own code fully controls: markup fragments we build, numbers, and fixed internal words.
_ALLOWED: dict[tuple[str, str, str], str] = {
    # Fixed CLI flag names.
    ("cli.py", "_warn_deprecated_flag", "flag_name"): "fixed flag name",
    ("cli.py", "_warn_deprecated_flag", "replacement"): "fixed flag name",
    ("cli.py", "warn_partial_machine_auth", "missing[0]"): "fixed flag name",
    ("cli.py", "main", "version_info"): "package version",
    # Exit codes and fixed reason strings.
    ("cli.py", "_exit_with", "code"): "exit code",
    ("cli.py", "_handle_ci_exit", "code"): "exit code",
    ("cli.py", "_handle_ci_exit", "'; '.join(reasons)"): "fixed reasons and known failure codes",
    # Markup fragments built by our code; their data parts are already escaped.
    ("verify_api.py", "_warn_async_results_not_shown", "message"): "constant text",
    ("verify_api.py", "_print_scan_sent_success", "details"): "parts are escaped",
    ("guard.py", "_write_config", "_preserved_note(preserved)"): "markup fragment",
    ("guard.py", "_uninstall_hooks", "_preserved_note(total_after)"): "markup fragment",
    ("guard.py", "_print_client_status", "auth_label"): "markup fragment; the masked key in it is escaped",
    ("guard.py", "_print_client_status", "hooks_suffix"): "fixed hook event names",
    # Client labels and install scope come from fixed tables, not from input.
    ("guard.py", "_run_install", "label"): "fixed client labels",
    ("guard.py", "_run_install", "scope"): "user or managed",
    ("guard.py", "_run_install", "_client_label(c)"): "fixed client label",
    ("guard.py", "_run_install", "names"): "fixed client labels",
    ("guard.py", "_install_hooks", "scope.title()"): "user or managed",
    ("guard.py", "_install_hooks", "scope"): "user or managed",
    ("guard.py", "_install_hooks", "label"): "fixed client label",
    ("guard.py", "_uninstall_single_client", "scope"): "user or managed",
    ("guard.py", "_uninstall_single_client", "label"): "fixed client label",
    ("guard.py", "_print_client_status", "label"): "fixed client label",
    ("guard.py", "_fresh_machine_auth", "event"): "fixed event name",
    # Counts, durations and internal status labels.
    ("guard.py", "_warn_test_event_unconfirmed", "result.attempts"): "count",
    ("guard.py", "_warn_test_event_unconfirmed", "'s' if result.attempts != 1 else ''"): "plural suffix",
    ("guard.py", "_warn_test_event_unconfirmed", "result.elapsed"): "duration",
    ("guard.py", "_warn_test_event_unconfirmed", "result.error"): "internal failure label",
    ("guard.py", "_warn_test_event_unconfirmed", "_describe_error(result.error)"): "fixed description",
    ("guard.py", "_send_test_event", "attempts"): "count",
    ("guard.py", "_send_test_event", "failure.label"): "internal failure label",
    ("guard.py", "_send_test_event", "delay"): "duration",
    ("guard.py", "_uninstall_codex_managed", "removed"): "count text",
    ("guard.py", "_uninstall_hooks", "removed"): "count",
    ("guard.py", "_send_servers_discovered_event", "server_count"): "count",
    ("guard.py", "_send_servers_discovered_event", "noun"): "fixed word",
    ("consent.py", "collect_consent", "idx"): "count",
    ("consent.py", "collect_consent", "allowed_count"): "count",
    ("consent.py", "collect_consent", "total_count"): "count",
    ("consent.py", "collect_consent", "len(declined)"): "count",
    ("traffic_capture.py", "_print_server_line", "color"): "colour from a fixed palette",
    # Printed objects and markup our code builds, not strings with data in them.
    ("cli.py", "_print_dangerous_warning", "message"): "constant markup",
    ("printer.py", "print_inspected_path", "tree"): "Tree object",
    ("printer.py", "_print_scan_path_response", "tree"): "Tree object",
    ("printer.py", "print_inspected_path", "_format_inspected_path_line(path.path, message, path.error)"): (
        "returns Text, which Rich does not parse as markup"
    ),
    (
        "printer.py",
        "_print_scan_path_response",
        "_format_scan_path_line(os.path.expanduser(path.path), _scan_path_message(path, report_skills), path.error)",
    ): "returns Text, which Rich does not parse as markup",
}


def _enclosing_functions(tree: ast.AST) -> dict[int, str]:
    names: dict[int, str] = {}

    def visit(node: ast.AST, name: str) -> None:
        for child in ast.iter_child_nodes(node):
            child_name = child.name if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef) else name
            names[id(child)] = child_name
            visit(child, child_name)

    visit(tree, "<module>")
    return names


def _is_rich_print(node: ast.AST) -> TypeGuard[ast.Call]:
    # Any ``<expr>.print(...)``: in src/agent_scan the only such methods are Rich's (``rich``,
    # ``console``, ``_stderr_console``, ``target``, ``rich.console.Console()``). The builtin
    # ``print(...)`` is not an attribute call, so it is not matched.
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "print"


def _markup_disabled(call: ast.Call) -> bool:
    return any(
        k.arg == "markup" and isinstance(k.value, ast.Constant) and k.value.value is False for k in call.keywords
    )


def _is_escape(node: ast.expr) -> bool:
    # escape(...) makes text literal; a Text(...) object is never parsed as markup.
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("escape", "Text")


def _unescaped_values(call: ast.Call) -> list[ast.expr]:
    """Values in *call*'s positional arguments that Rich would parse as markup unescaped: each
    f-string interpolation, and an argument that is itself a variable, attribute, item or call."""
    values: list[ast.expr] = []
    for arg in call.args:
        if isinstance(arg, ast.Name | ast.Attribute | ast.Subscript | ast.Call):
            if not _is_escape(arg):
                values.append(arg)
            continue
        for node in ast.walk(arg):
            if isinstance(node, ast.JoinedStr):
                values.extend(
                    v.value for v in node.values if isinstance(v, ast.FormattedValue) and not _is_escape(v.value)
                )
    return values


def _unescaped_interpolations() -> list[tuple[str, int, str, str]]:
    found = []
    for path in sorted(_SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        functions = _enclosing_functions(tree)
        rel = path.relative_to(_SRC).as_posix()
        for call in ast.walk(tree):
            if not _is_rich_print(call) or _markup_disabled(call):
                continue
            for value in _unescaped_values(call):
                found.append((rel, value.lineno, functions.get(id(call), "<module>"), ast.unparse(value)))
    return found


def test_values_printed_with_rich_markup_are_escaped():
    offending = [f for f in _unescaped_interpolations() if (f[0], f[2], f[3]) not in _ALLOWED]
    assert not offending, (
        "Wrap these in rich.markup.escape(str(...)), or add them to _ALLOWED with a reason if our own "
        "code fully controls the value:\n"
        + "\n".join(f"  src/agent_scan/{f}:{line} in {fn}: {{{expr}}}" for f, line, fn, expr in offending)
    )


def test_allowlist_has_no_stale_entries():
    present = {(f, fn, expr) for f, _, fn, expr in _unescaped_interpolations()}
    stale = sorted(set(_ALLOWED) - present)
    assert not stale, f"Remove these _ALLOWED entries, they no longer match any print: {stale}"


def test_config_file_error_with_markup_characters_prints_literally(tmp_path, capsys):
    missing = tmp_path / "[/]" / "[/dim]" / "agent-scan.yaml"

    with pytest.raises(SystemExit) as exc:
        load_config_file(str(missing))

    assert exc.value.code == 2
    # Rich wraps long lines.
    err = capsys.readouterr().err.replace("\n", "")
    assert "Config file not found" in err
    assert "dim]" in err
    assert "agent-scan.yaml" in err
    if os.sep == "/":
        assert str(missing) in err
    # On Windows "/" is a path separator, so the folders are "[", "]", "[" and "dim]", and the path
    # prints as "...[\][\dim]\agent-scan.yaml": Rich drops a backslash before a "[" that escape()
    # does not escape (one not followed by a letter, "#", "/" or "@"). That only changes how the
    # path looks, so this test checks the exit code and that the message prints, not the exact path.


def test_revoke_error_with_markup_characters_is_a_warning(monkeypatch, capsys):
    monkeypatch.setenv("SNYK_TOKEN", "token")
    with patch.object(guard_module, "revoke_push_key", side_effect=RuntimeError("HTTP 400: [/dim] bad")):
        guard_module._try_revoke_push_key({"auth_value": "pk", "tenant_id": "tid", "url": "https://x"}, "Claude Code")

    assert "Could not revoke push key: HTTP 400: [/dim] bad" in capsys.readouterr().out


def test_scan_traceback_with_markup_characters_prints_literally(capsys):
    traceback = "Traceback:\n  x: dict[str, Any] = [/dim] boom\nValueError: [bold]not bold[/bold]"
    path = InspectedPath(
        path="/tmp/mcp.json",
        servers=[
            InspectedServer(
                name="srv",
                server=StdioServer(command="srv"),
                error=ScanError(message="failed", traceback=traceback),
            )
        ],
    )

    print_inspected_path(path, print_errors=True)

    out = capsys.readouterr().out
    assert "x: dict[str, Any] = [/dim] boom" in out
    assert "[bold]not bold[/bold]" in out


def test_path_traceback_with_markup_characters_prints_literally(capsys):
    traceback = "Traceback:\n  x: dict[str, Any] = [/dim] boom\nValueError: [bold]not bold[/bold]"
    path = InspectedPath(
        path="/tmp/mcp.json",
        servers=[],
        error=ScanError(message="could not parse config", traceback=traceback),
    )

    print_inspected_path(path, print_errors=True)

    out = capsys.readouterr().out
    assert "x: dict[str, Any] = [/dim] boom" in out
    assert "[bold]not bold[/bold]" in out


def test_status_with_markup_characters_in_the_push_key_prints_literally(capsys):
    info = {"auth_type": "pushkey", "auth_value": "[/]", "host": "api.snyk.io", "events": ["PreToolUse"]}

    guard_module._print_client_status("Claude Code", Path("/tmp/settings.json"), info)

    assert "[Push Key: [/]]" in capsys.readouterr().out
