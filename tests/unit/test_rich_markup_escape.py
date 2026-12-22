"""Values printed through Rich markup must be escaped.

Rich parses ``[...]`` in the string given to ``rich.print`` / ``console.print`` as markup. A path,
error message or config value that contains ``[/]`` or ``[/dim]`` makes it raise ``MarkupError``,
which turns a handled error into a traceback (and, in the install rollback, skipped restoring a
hook script). Text like ``\\[cache]`` in a Windows path does not raise but prints wrong.

So every value interpolated into an f-string passed to ``rich.print`` / ``console.print`` must be
wrapped in ``rich.markup.escape``, unless it is listed in ``_ALLOWED`` below.
"""

import ast
from pathlib import Path
from unittest.mock import patch

import pytest

from agent_scan import guard as guard_module
from agent_scan.cli import load_config_file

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
    ("guard.py", "_print_client_status", "auth_label"): "markup fragment around a masked key",
    ("guard.py", "_print_client_status", "hooks_suffix"): "fixed hook event names",
    # Client labels and install scope come from fixed tables, not from input.
    ("guard.py", "_run_install", "label"): "fixed client labels",
    ("guard.py", "_run_install", "scope"): "user or managed",
    ("guard.py", "_run_install", "_client_label(c)"): "fixed client label",
    ("guard.py", "_run_install", "names"): "fixed client labels",
    ("guard.py", "_run_install", "_mask_key(push_key)"): "masked key",
    ("guard.py", "_install_hooks", "scope.title()"): "user or managed",
    ("guard.py", "_install_hooks", "scope"): "user or managed",
    ("guard.py", "_install_hooks", "label"): "fixed client label",
    ("guard.py", "_install_hooks", "_mask_key(push_key)"): "masked key",
    ("guard.py", "_install_hooks", "_mask_key(old_push_key)"): "masked key",
    ("guard.py", "_uninstall_single_client", "scope"): "user or managed",
    ("guard.py", "_uninstall_single_client", "label"): "fixed client label",
    ("guard.py", "_try_revoke_push_key", "_mask_key(push_key)"): "masked key",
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
}


def _enclosing_functions(tree: ast.AST) -> dict[int, str]:
    names: dict[int, str] = {}

    def visit(node: ast.AST, name: str) -> None:
        for child in ast.iter_child_nodes(node):
            child_name = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else name
            names[id(child)] = child_name
            visit(child, child_name)

    visit(tree, "<module>")
    return names


def _is_rich_print(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "print"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in ("rich", "console")
    )


def _is_escape(node: ast.expr) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "escape"


def _unescaped_interpolations() -> list[tuple[str, int, str, str]]:
    found = []
    for path in sorted(_SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        functions = _enclosing_functions(tree)
        for call in ast.walk(tree):
            if not _is_rich_print(call):
                continue
            for arg in call.args:
                for node in ast.walk(arg):
                    if not isinstance(node, ast.JoinedStr):
                        continue
                    for value in node.values:
                        if isinstance(value, ast.FormattedValue) and not _is_escape(value.value):
                            rel = path.relative_to(_SRC).as_posix()
                            found.append(
                                (rel, value.value.lineno, functions.get(id(call), "<module>"), ast.unparse(value.value))
                            )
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
    assert "[/]" in capsys.readouterr().err.replace("\n", "")


def test_revoke_error_with_markup_characters_is_a_warning(monkeypatch, capsys):
    monkeypatch.setenv("SNYK_TOKEN", "token")
    with patch.object(guard_module, "revoke_push_key", side_effect=RuntimeError("HTTP 400: [/dim] bad")):
        guard_module._try_revoke_push_key({"auth_value": "pk", "tenant_id": "tid", "url": "https://x"}, "Claude Code")

    assert "Could not revoke push key: HTTP 400: [/dim] bad" in capsys.readouterr().out
