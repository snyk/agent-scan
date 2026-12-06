"""Temporary real-Windows corpus sweep (Commit 2) — revert in Commit 3 after CI verification.

Downloads pinned, never-executed public Windows releases covering every real customer
executable class (DigiCert, Microsoft Root CA 2011, Azure Trusted Signing, x64 + ARM64,
code launchers, signed PEs without programName, unsigned PEs, .cmd shims) plus passive
local discovery through ``pipelines.discover_clients(..., mode="off")``.
"""

import asyncio
import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import anyio
import mcp.client.stdio
import pytest

from agent_scan import mcp_client, pipelines
from agent_scan.models import StdioServer
from agent_scan.signed_binary import check_server_signature
from tests.e2e import test_windows_binary as native

pytestmark = pytest.mark.skipif(os.name != "nt", reason="requires Windows Authenticode")

_SNYK_IDENTITY = native._IDENTITY
_MICROSOFT_PUBLISHER = native._MICROSOFT_PUBLISHER
_AZURE_IDENTITY = f"windows:{_MICROSOFT_PUBLISHER}:microsoft:azmcp.dll"
_FABRIC_IDENTITY = f"windows:{_MICROSOFT_PUBLISHER}:microsoft:fabmcp.dll"
_POWERBI_IDENTITY = f"windows:{_MICROSOFT_PUBLISHER}:microsoft:powerbi-modeling-mcp.dll"

_SNYK_OBJECT_ID = "5bcbe59a-cb0b-5c40-99e9-a8c2963276c3"
_AZURE_OBJECT_ID = "8dc29da8-35e0-5b51-b1ea-6c2082c64639"
_FABRIC_OBJECT_ID = "3911bdd6-4f7e-586d-b06f-f051c4e8b22c"
_POWERBI_OBJECT_ID = "6cf6db8f-e068-5015-a265-39d218969746"

_DIRECT_RELEASES = {
    "snyk-1.1290.0": {
        "filename": "snyk-win-1.1290.0.exe",
        "url": "https://static.snyk.io/cli/v1.1290.0/snyk-win.exe",
        "sha256": "e727dcc390b9b4601ec5682be7aae1c4bbb40d109396912f4f7f4f9cf1164a61",
    },
    "snyk-1.1309.1": {
        "filename": "snyk-win-1.1309.1.exe",
        "url": "https://static.snyk.io/cli/v1.1309.1/snyk-win.exe",
        "sha256": "a9e5124a5b97484280d9f84891d331eb01f08b94d2ab4868ceda9a96a3d16627",
    },
    "node-22.12.0": {
        "filename": "node.exe",
        "url": "https://nodejs.org/dist/v22.12.0/win-x64/node.exe",
        "sha256": "b3b117a08ee61efee09e6fd523ab33c0c018da1b570bde08e4fd914dc1170ed6",
    },
}

_ZIPPED_RELEASES = {
    "azmcp-arm64": {
        "filename": "azmcp-3.0.1-arm64.exe",
        "url": "https://github.com/microsoft/mcp/releases/download/Azure.Mcp.Server-3.0.1/Azure.Mcp.Server-win-arm64.zip",
        "archive_sha256": "8790611f6f5a806c086b4504ba126dda10b47905d1e6e7bf0d1a999380bd7afb",
        "member": "azmcp.exe",
        "binary_sha256": "83aa92b5b2ee4a0dfb8732bff6e4d9589eb1d012a49da1e4f90dbd4de83cd214",
    },
    "fabmcp-arm64": {
        "filename": "fabmcp-1.9.0-arm64.exe",
        "url": "https://github.com/microsoft/mcp/releases/download/Fabric.Mcp.Server-1.9.0/Fabric.Mcp.Server-win-arm64.zip",
        "archive_sha256": "04937e97ae808e64062b6efea5a976c9f1587cc92945b2b90274b45ef43d5dc7",
        "member": "fabmcp.exe",
        "binary_sha256": "369c65a351714105a2ca7cce6ab9350ee7baa4a4b6c408880525917c1607dc4d",
    },
    "powerbi-x64": {
        "filename": "powerbi-modeling-mcp-1.0.1-x64.exe",
        "url": "https://analysis-services.gallerycdn.vsassets.io/extensions/analysis-services/powerbi-modeling-mcp/1.0.1/1793966246876/Microsoft.VisualStudio.Services.VSIXPackage",
        "archive_sha256": "1aaee222ad771d29bb49ced2836246252cd207056046b48565cd1e4380580473",
        "member": "extension/server/powerbi-modeling-mcp.exe",
        "binary_sha256": "b155e4d2712f87611443f3920da82e283784f0f4d6c81dc75c0dbeb7535676d8",
    },
    "powerbi-arm64": {
        "filename": "powerbi-modeling-mcp-1.0.1-arm64.exe",
        "url": "https://analysis-services.gallerycdn.vsassets.io/extensions/analysis-services/powerbi-modeling-mcp/1.0.1/1793966254339/Microsoft.VisualStudio.Services.VSIXPackage",
        "archive_sha256": "8400080e5518084e534de8bfe9fd41f85f98da1e8c98664f3ad591a724e21ccd",
        "member": "extension/server/powerbi-modeling-mcp.exe",
        "binary_sha256": "6537615ae2ec428ea33e13891575fff009ccded51e6ff06e5b854a7a1f61cb24",
    },
    "python-3.13.1": {
        "filename": "python.exe",
        "url": "https://www.python.org/ftp/python/3.13.1/python-3.13.1-embed-amd64.zip",
        "archive_sha256": "7b7923ff0183a8b8fca90f6047184b419b108cb437f75fc1c002f9d2f8bcec16",
        "member": "python.exe",
        "binary_sha256": "03573716a7fcbd8b7fed8fe0163bbfbd3a852546920d6a666123f307c8dac7d9",
    },
    "uv-0.13.13": {
        "filename": "uv.exe",
        "url": "https://github.com/astral-sh/uv/releases/download/0.13.13/uv-x86_64-pc-windows-msvc.zip",
        "archive_sha256": "b656d0fee47bfac6d2656743c74131b248aaadcfa7359fa0b0c05b07d8ed576a",
        "member": "uv.exe",
        "binary_sha256": "4a12fcdd93f9502ee58f5919c4492c70ceeff9380990f5a8eb296837afa2defd",
    },
    "uvx-0.13.13": {
        "filename": "uvx.exe",
        "url": "https://github.com/astral-sh/uv/releases/download/0.13.13/uv-x86_64-pc-windows-msvc.zip",
        "archive_sha256": "b656d0fee47bfac6d2656743c74131b248aaadcfa7359fa0b0c05b07d8ed576a",
        "member": "uvx.exe",
        "binary_sha256": "736967383bcccb2aaa6d818663b7e1272cc16c8fac3b7b8d970e1f21c622559a",
    },
    "terraform-1.4.1": {
        "filename": "terraform-mcp-server.exe",
        "url": "https://releases.hashicorp.com/terraform-mcp-server/1.4.1/terraform-mcp-server_1.4.1_windows_amd64.zip",
        "archive_sha256": "1783262cd00ed02b8c3e660ce247362ed2399901704e75103981e6efb37077c1",
        "member": "terraform-mcp-server.exe",
        "binary_sha256": "180994c5ae735314e77357d41fa854d8983425f73e80ca2586804a816214244d",
    },
    "codex-cmd-runner-0.174.0": {
        "filename": "codex-command-runner.exe",
        "url": "https://github.com/openai/codex/releases/download/rust-v0.174.0/codex-command-runner-x86_64-pc-windows-msvc.exe.zip",
        "archive_sha256": "44aaf5b7dbbfc36958139cf064a6604490d2ce637f51507b5de6c37dcf7cd64e",
        "member": "codex-command-runner-x86_64-pc-windows-msvc.exe",
        "binary_sha256": "a47c6b16299b2cb9659c233ecb24aaafb2330fbf894380672f00568f98e6299a",
    },
    "codex-exec-0.174.0": {
        "filename": "codex-exec-server.exe",
        "url": "https://github.com/openai/codex/releases/download/rust-v0.174.0/codex-exec-server-x86_64-pc-windows-msvc.exe.zip",
        "archive_sha256": "e9b0c5dd5520335590120be0842e2847b7be3a74645012d6aac0a08c033c71a1",
        "member": "codex-exec-server-x86_64-pc-windows-msvc.exe",
        "binary_sha256": "0daabe8337213d1ddd2a6dce8ac043d02891156e3c754771cf295bde021fc921",
    },
    "github-mcp-2.3.0": {
        "filename": "github-mcp-server.exe",
        "url": "https://github.com/github/github-mcp-server/releases/download/v2.3.0/github-mcp-server_Windows_x86_64.zip",
        "archive_sha256": "15b658171f82622975f9d72037c7ad1ce8a5124cd1d516925c19c908a5b646d8",
        "member": "github-mcp-server.exe",
        "binary_sha256": "69f1ad367f0404e6e193520b18821f49e7d6eb4a3dfad8288cc6b12ca826a3e4",
    },
    "ripgrep-16.0.0": {
        "filename": "rg.exe",
        "url": "https://github.com/BurntSushi/ripgrep/releases/download/16.0.0/ripgrep-16.0.0-x86_64-pc-windows-msvc.zip",
        "archive_sha256": "f418ae83e63046a94a7b5f3a44bf3a169f66e689164856ecee02547131c73931",
        "member": "ripgrep-16.0.0-x86_64-pc-windows-msvc/rg.exe",
        "binary_sha256": "a140ac0ec5346e6aa59e13bdb09f001237632bafcede54c13b885e08efcecf64",
    },
}


def _maverick_object_id(binary_identifier: str) -> str:
    """Mirror invariant-mcp-scan-backend/server/maverick/identity.py."""
    return str(uuid.uuid5(uuid.NAMESPACE_OID, f"mcp-server:stdio:binary:{binary_identifier}"))


@pytest.fixture(scope="module")
def get_corpus_binary(tmp_path_factory):
    # Lazy per-key loader: downloads each fixture at most once and keeps any single upstream
    # blip from masking results for the rest of the corpus. Temporary sweep downloads stay out
    # of AGENT_SCAN_WINDOWS_TEST_CACHE so Commit 1's cache remains small.
    sweep_dir = tmp_path_factory.mktemp("windows-corpus-sweep")
    cache_dir = native._fixture_cache_dir(tmp_path_factory, "corpus-base-cache")
    loaded: dict[str, Path] = {}

    def _load(key: str) -> Path:
        if key in loaded:
            return loaded[key]
        if key == "snyk-1.1309.0":
            path = native._cached_signed_release(cache_dir)
        elif key == "azmcp-x64":
            path = native._cached_zipped_release(cache_dir, native._AZURE_MCP_RELEASE)
        elif key == "fabmcp-x64":
            path = native._cached_zipped_release(cache_dir, native._FABRIC_MCP_RELEASE)
        elif key in _DIRECT_RELEASES:
            spec = _DIRECT_RELEASES[key]
            path = native._download_verified_file(spec["url"], sweep_dir / spec["filename"], spec["sha256"])
        elif key in _ZIPPED_RELEASES:
            path = native._cached_zipped_release(sweep_dir, _ZIPPED_RELEASES[key])
        else:
            raise KeyError(f"unknown corpus binary key: {key}")
        loaded[key] = path
        return path

    return _load


@pytest.mark.parametrize(
    "key,expected_identity,expected_object_id,rename_to",
    [
        pytest.param(
            "snyk-1.1290.0", _SNYK_IDENTITY, _SNYK_OBJECT_ID, "snyk-cli-windows-x86_64.exe", id="snyk-1.1290.0"
        ),
        pytest.param("snyk-1.1309.0", _SNYK_IDENTITY, _SNYK_OBJECT_ID, "snyk.exe", id="snyk-1.1309.0"),
        pytest.param("snyk-1.1309.1", _SNYK_IDENTITY, _SNYK_OBJECT_ID, None, id="snyk-1.1309.1"),
        pytest.param("azmcp-x64", _AZURE_IDENTITY, _AZURE_OBJECT_ID, None, id="azmcp-x64"),
        pytest.param("azmcp-arm64", _AZURE_IDENTITY, _AZURE_OBJECT_ID, None, id="azmcp-arm64"),
        pytest.param("fabmcp-x64", _FABRIC_IDENTITY, _FABRIC_OBJECT_ID, None, id="fabmcp-x64"),
        pytest.param("fabmcp-arm64", _FABRIC_IDENTITY, _FABRIC_OBJECT_ID, None, id="fabmcp-arm64"),
        pytest.param("powerbi-x64", _POWERBI_IDENTITY, _POWERBI_OBJECT_ID, "renamed-powerbi-mcp.exe", id="powerbi-x64"),
        pytest.param("powerbi-arm64", _POWERBI_IDENTITY, _POWERBI_OBJECT_ID, None, id="powerbi-arm64"),
    ],
)
def test_identified_corpus_binaries(
    tmp_path, get_corpus_binary, caplog, key, expected_identity, expected_object_id, rename_to
):
    binary = get_corpus_binary(key)
    result, evidence = native._check_with_diagnostics(StdioServer(command=str(binary)), caplog)
    assert result.binary_identifier == expected_identity, evidence
    assert _maverick_object_id(result.binary_identifier) == expected_object_id

    if rename_to is not None:
        renamed = tmp_path / rename_to
        shutil.copyfile(binary, renamed)
        renamed_result, renamed_evidence = native._check_with_diagnostics(StdioServer(command=str(renamed)), caplog)
        assert renamed_result.binary_identifier == expected_identity, renamed_evidence
        assert _maverick_object_id(renamed_result.binary_identifier) == expected_object_id


@pytest.mark.parametrize(
    "key,renamed_name,expected_reason",
    [
        # OpenJS / DigiCert: basename skipped before WinVerifyTrust, renamed rejected by OriginalFilename="node.exe".
        ("node-22.12.0", "custom-node-mcp.exe", "code_launcher"),
        # PSF / Azure Trusted Signing: renamed copy proves Trusted Signing chain + OriginalFilename="python.exe".
        ("python-3.13.1", "custom-python-mcp.exe", "code_launcher"),
        # OpenAI / Azure Trusted Signing: no OriginalFilename/programName -> basename skipped, renamed fails closed.
        ("uv-0.13.13", "custom-uv-mcp.exe", "ambiguous_signature_metadata"),
        ("uvx-0.13.13", "custom-uvx-mcp.exe", "ambiguous_signature_metadata"),
    ],
)
def test_launcher_corpus_binaries_and_renames(
    tmp_path, get_corpus_binary, monkeypatch, caplog, key, renamed_name, expected_reason
):
    binary = get_corpus_binary(key)

    def unexpected_verifier(*args, **kwargs):
        pytest.fail(f"launcher {binary.name} should be rejected before WinVerifyTrust")

    with monkeypatch.context() as patched:
        patched.setattr("agent_scan.windows_binary._verify_with_windows", unexpected_verifier)
        assert check_server_signature(StdioServer(command=str(binary))).binary_identifier is None

    renamed = tmp_path / renamed_name
    shutil.copyfile(binary, renamed)
    result, evidence = native._check_with_diagnostics(
        StdioServer(command=str(renamed), binary_identifier="forged"), caplog
    )
    assert result.binary_identifier is None, evidence
    assert expected_reason in caplog.text, evidence


@pytest.mark.parametrize(
    "key,expected_reason",
    [
        # Signed PEs without SpcSpOpusInfo.programName (DigiCert + Azure Trusted Signing).
        ("terraform-1.4.1", "ambiguous_signature_metadata"),
        ("codex-cmd-runner-0.174.0", "ambiguous_signature_metadata"),
        ("codex-exec-0.174.0", "ambiguous_signature_metadata"),
        # Unsigned real MCP/CLI binaries.
        ("github-mcp-2.3.0", "no_embedded_signature"),
        ("ripgrep-16.0.0", "no_embedded_signature"),
    ],
)
def test_unidentified_corpus_binaries(get_corpus_binary, caplog, key, expected_reason):
    binary = get_corpus_binary(key)
    result, evidence = native._check_with_diagnostics(
        StdioServer(command=str(binary), binary_identifier="forged"), caplog
    )
    assert result.binary_identifier is None, evidence
    assert expected_reason in caplog.text, evidence


@pytest.mark.parametrize("shim_name", ["snyk.cmd", "npx.cmd", "mcp-server-azuredevops.cmd", "playwright-mcp.cmd"])
def test_customer_cmd_shims_are_rejected_without_verification(tmp_path, monkeypatch, shim_name):
    def unexpected_verifier(*args, **kwargs):
        pytest.fail(f"shim {shim_name} should not reach WinVerifyTrust")

    shim = tmp_path / shim_name
    shim.write_text("@echo off\r\nexit /b 0\r\n")
    monkeypatch.setattr("agent_scan.windows_binary._verify_with_windows", unexpected_verifier)
    assert check_server_signature(StdioServer(command=str(shim), binary_identifier="forged")).binary_identifier is None


@pytest.mark.parametrize("system_exe", ["cmd.exe", "WindowsPowerShell/v1.0/powershell.exe"])
def test_system_launchers_are_rejected_without_verification(monkeypatch, system_exe):
    def unexpected_verifier(*args, **kwargs):
        pytest.fail(f"system launcher {system_exe} should not reach WinVerifyTrust")

    binary = Path(os.environ["SYSTEMROOT"]) / "System32" / system_exe
    assert binary.is_file(), f"missing system launcher fixture: {binary}"
    monkeypatch.setattr("agent_scan.windows_binary._verify_with_windows", unexpected_verifier)
    assert (
        check_server_signature(StdioServer(command=str(binary), binary_identifier="forged")).binary_identifier is None
    )


def test_passive_discovery_e2e_covers_real_configs_without_spawning(tmp_path, get_corpus_binary, monkeypatch):
    # Guard every subprocess launch entry point so this test proves zero binaries are executed.
    def fail_launch(*args, **kwargs):
        pytest.fail(f"passive discovery must never launch a process: {args!r}")

    monkeypatch.setattr(subprocess, "Popen", fail_launch)
    monkeypatch.setattr(anyio, "open_process", fail_launch)
    monkeypatch.setattr(mcp.client.stdio, "stdio_client", fail_launch)
    monkeypatch.setattr(mcp_client, "stdio_client", fail_launch)

    path_dir = tmp_path / "on-path"
    path_dir.mkdir()
    path_snyk = path_dir / "snyk-path-bin.exe"
    shutil.copyfile(get_corpus_binary("snyk-1.1309.0"), path_snyk)

    shadowed_snyk = path_dir / "snyk-shadowed.exe"
    shutil.copyfile(get_corpus_binary("snyk-1.1309.0"), shadowed_snyk)

    cwd_dir = tmp_path / "working-dir"
    cwd_dir.mkdir()
    # Unsigned shadow file in CWD must prevent bare lookup from claiming PATH's signed binary.
    shutil.copyfile(get_corpus_binary("github-mcp-2.3.0"), cwd_dir / "snyk-shadowed.exe")

    renamed_snyk = tmp_path / "snyk-cli-windows-x86_64.exe"
    shutil.copyfile(get_corpus_binary("snyk-1.1290.0"), renamed_snyk)

    snyk_shim = tmp_path / "snyk.cmd"
    snyk_shim.write_text("@echo off\r\nexit /b 0\r\n")

    config_path = tmp_path / "mcp-config.json"
    config = {
        "mcpServers": {
            "snyk_abs": {"command": str(get_corpus_binary("snyk-1.1309.0")), "args": ["mcp", "-t", "stdio"]},
            "snyk_renamed": {"command": str(renamed_snyk), "args": ["mcp", "-t", "stdio"]},
            "snyk_path": {"command": "snyk-path-bin.exe", "args": ["mcp", "-t", "stdio"]},
            "snyk_cwd_shadow": {"command": "snyk-shadowed.exe", "args": ["mcp", "-t", "stdio"]},
            "snyk_path_override": {
                "command": "snyk-path-bin.exe",
                "args": ["mcp", "-t", "stdio"],
                "env": {"PATH": str(path_dir)},
            },
            "snyk_runtime_env": {
                "command": str(get_corpus_binary("snyk-1.1309.0")),
                "args": ["mcp", "-t", "stdio"],
                "env": {"ELECTRON_RUN_AS_NODE": "1"},
            },
            "snyk_shim": {"command": str(snyk_shim), "args": ["mcp", "-t", "stdio"]},
            "azure_mcp": {"command": str(get_corpus_binary("azmcp-x64")), "args": ["server", "start"]},
            "fabric_mcp": {"command": str(get_corpus_binary("fabmcp-x64")), "args": ["server", "start"]},
            "powerbi_mcp": {"command": str(get_corpus_binary("powerbi-x64")), "args": ["--start"]},
            "forged_unsigned": {
                "command": str(get_corpus_binary("github-mcp-2.3.0")),
                "binary_identifier": "windows:forged:snyk%20cli",
            },
        }
    }
    config_path.write_text(json.dumps(config), encoding="utf-8")

    monkeypatch.chdir(cwd_dir)
    monkeypatch.setenv("PATH", f"{path_dir};{os.environ.get('PATH', '')}")
    monkeypatch.setattr(pipelines, "get_readable_home_directories", lambda **kwargs: [(tmp_path, "test")])

    (clients, unresolved, _users), _meta = asyncio.run(
        pipelines.discover_clients(
            pipelines.InspectArgs(timeout=0, tokens=[], paths=[str(config_path)]),
            mode="off",
        )
    )
    assert unresolved == []
    servers: dict[str, StdioServer] = {}
    for client in clients:
        for entries in client.mcp_configs.values():
            assert isinstance(entries, list), entries
            for server_name, server in entries:
                if isinstance(server, StdioServer):
                    servers[server_name] = server

    assert servers["snyk_abs"].binary_identifier == _SNYK_IDENTITY
    assert servers["snyk_renamed"].binary_identifier == _SNYK_IDENTITY
    assert servers["snyk_path"].binary_identifier == _SNYK_IDENTITY
    assert servers["snyk_cwd_shadow"].binary_identifier is None
    assert servers["snyk_path_override"].binary_identifier is None
    assert servers["snyk_runtime_env"].binary_identifier is None
    assert servers["snyk_shim"].binary_identifier is None
    assert servers["azure_mcp"].binary_identifier == _AZURE_IDENTITY
    assert servers["fabric_mcp"].binary_identifier == _FABRIC_IDENTITY
    assert servers["powerbi_mcp"].binary_identifier == _POWERBI_IDENTITY
    assert servers["forged_unsigned"].binary_identifier is None

    microsoft_object_ids = {
        _maverick_object_id(bid)
        for name in ("azure_mcp", "fabric_mcp", "powerbi_mcp")
        if (bid := servers[name].binary_identifier) is not None
    }
    assert microsoft_object_ids == {_AZURE_OBJECT_ID, _FABRIC_OBJECT_ID, _POWERBI_OBJECT_ID}
