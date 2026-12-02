"""The Windows installer's files and workflows, checked as text (they only run on Windows CI)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = ROOT / "packaging" / "windows"
WORKFLOWS = ROOT / ".github" / "workflows"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def setup_section() -> dict[str, str]:
    iss = read(WINDOWS / "dnskit.iss")
    section = iss.split("[Setup]", 1)[1].split("\n[", 1)[0]
    pairs = (
        line.split("=", 1)
        for line in section.splitlines()
        if "=" in line and not line.startswith(";")
    )
    return {key.strip(): value.strip() for key, value in pairs}


def test_installer_is_per_user_with_license_and_path() -> None:
    setup = setup_section()

    assert setup["PrivilegesRequired"] == "lowest"  # no admin rights
    assert "PrivilegesRequiredOverridesAllowed" not in setup
    assert setup["DefaultDirName"] == r"{autopf}\dnskit"  # %LOCALAPPDATA%\Programs in this mode
    assert setup["LicenseFile"] == r"..\..\LICENSE"
    assert setup["ChangesEnvironment"] == "yes"  # new terminals see the PATH change
    assert setup["OutputBaseFilename"] == "dnskit-setup"  # the name README links to
    assert setup["AppPublisher"] == "Glad Khumalo"
    assert setup["AppPublisherURL"] == "https://github.com/gladkhumalo/dnskit"


def test_installer_and_exe_use_the_dnskit_icon() -> None:
    setup = setup_section()
    iss = read(WINDOWS / "dnskit.iss")

    assert (WINDOWS / "dnskit.ico").read_bytes()[:4] == b"\x00\x00\x01\x00"  # an .ico file
    assert (WINDOWS / "dnskit-icon.svg").is_file()  # its source
    assert setup["SetupIconFile"] == "dnskit.ico"
    assert setup["UninstallDisplayIcon"] == r"{app}\dnskit.ico"
    assert 'Source: "dnskit.ico"; DestDir: "{app}"' in iss  # so that path exists
    assert 'icon=str(Path(SPECPATH) / "dnskit.ico")' in read(WINDOWS / "dnskit.spec")


def test_installer_version_comes_from_the_build() -> None:
    setup = setup_section()

    # Never a hard-coded version: build.ps1 passes the one in pyproject.toml.
    assert setup["AppVersion"] == "{#AppVersion}"
    assert setup["VersionInfoVersion"] == "{#AppFileVersion}"
    assert "/DAppVersion=$version" in read(WINDOWS / "build.ps1")


def test_installer_path_handling_is_in_code_for_install_and_uninstall() -> None:
    code = read(WINDOWS / "dnskit.iss").split("[Code]", 1)[1]

    assert "RegWriteExpandStringValue(HKCU, EnvironmentKey, 'Path'" in code
    assert "procedure CurStepChanged" in code and "ssPostInstall" in code
    assert "procedure CurUninstallStepChanged" in code and "usPostUninstall" in code


def test_smoke_test_uses_the_installers_app_id() -> None:
    app_id = setup_section()["AppId"]  # "{{GUID}": Inno's escaped brace

    assert re.fullmatch(r"\{\{[0-9A-F-]{36}\}", app_id)
    assert f"'{app_id[1:]}_is1'" in read(WINDOWS / "smoke.ps1")


def test_spec_keeps_metadata_and_dynamic_imports() -> None:
    spec = read(WINDOWS / "dnskit.spec")

    assert 'copy_metadata("dnskit")' in spec  # or dnskit --version says 0+unknown
    assert 'collect_submodules("dns")' in spec
    assert 'collect_submodules("rich")' in spec
    assert "exclude_binaries=True" in spec  # onedir
    assert "upx=False" in spec


def test_installer_workflow_uses_no_cache() -> None:
    workflow = read(WORKFLOWS / "installer.yml")

    # No cache that a branch run could fill and a release build then use.
    assert "cache" not in re.sub(r"#.*", "", workflow)
    assert "persist-credentials: false" in workflow
    assert "--require-hashes" in read(WINDOWS / "build.ps1")


def test_inno_setup_download_is_pinned_and_checked() -> None:
    workflow = read(WORKFLOWS / "installer.yml")

    assert re.search(r"INNO_SHA256: [0-9a-f]{64}\n", workflow)
    assert "Get-FileHash" in workflow and "Get-AuthenticodeSignature" in workflow


def test_release_attests_and_attaches_the_installer_but_pypi_never_gets_it() -> None:
    release = read(WORKFLOWS / "release.yml")
    github_job = release.split("\n  github:", 1)[1].split("\n  pypi:", 1)[0]
    pypi_job = release.split("\n  pypi:", 1)[1]

    assert "uses: ./.github/workflows/installer.yml" in release
    assert "needs: [build, installer]" in github_job
    assert (
        "installer/dnskit-setup.exe" in github_job.split("subject-path:", 1)[1].split("- name:")[0]
    )
    assert "gh release create" in github_job and "installer/dnskit-setup.exe \\" in github_job
    assert "name: installer" not in pypi_job and "path: dist/" in pypi_job


def test_ci_builds_the_installer() -> None:
    assert "uses: ./.github/workflows/installer.yml" in read(WORKFLOWS / "ci.yml")
