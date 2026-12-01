"""scripts/third_party_notices.py, with real .dist-info folders in a temp dir."""

import importlib.util
from importlib.metadata import PathDistribution
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "third_party_notices.py"


@pytest.fixture(scope="module")
def tpn() -> ModuleType:
    spec = importlib.util.spec_from_file_location("third_party_notices", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_dist(site: Path, name: str, version: str, files: dict[str, str]) -> PathDistribution:
    """A minimal installed distribution: METADATA, RECORD and the given files."""
    info = site / f"{name.replace('-', '_')}-{version}.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n", encoding="utf-8"
    )
    record = [f"{info.name}/METADATA,,", f"{info.name}/RECORD,,"]
    for relative, text in files.items():
        path = site / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        record.append(f"{relative},,")
    (info / "RECORD").write_text("\n".join(record) + "\n", encoding="utf-8")
    return PathDistribution(info)


@pytest.fixture
def site(tmp_path: Path) -> dict[str, PathDistribution]:
    return {
        "rich": make_dist(
            tmp_path,
            "rich",
            "15.0.0",
            {
                "rich-15.0.0.dist-info/licenses/LICENSE": "rich license",
                "rich/__init__.py": "",
            },
        ),
        "cryptography": make_dist(
            tmp_path,
            "cryptography",
            "50.0.2",
            {
                "cryptography-50.0.2.dist-info/licenses/LICENSE.APACHE": "apache",
                "cryptography-50.0.2.dist-info/licenses/LICENSE.BSD": "bsd",
                "cryptography-50.0.2.dist-info/WHEEL": "not a license",
                "cryptography/LICENSE": "inside the package, not metadata",
            },
        ),
        "nolicense": make_dist(tmp_path, "nolicense", "1.0", {"nolicense/__init__.py": ""}),
    }


def test_distributions_for_maps_bundled_modules_to_packages(tpn, site) -> None:
    owners = {
        "rich": ["rich"],
        "cryptography": ["cryptography"],
        "dnskit": ["dnskit"],
        "_cffi_backend": ["cryptography"],
    }

    dists = tpn.distributions_for(
        ["rich.console", "rich", "cryptography.x509", "_cffi_backend", "dnskit.cli", "json"],
        owners=owners,
        find=site.__getitem__,
    )

    # Sorted, each once, dnskit itself and the standard library (json) left out.
    assert [d.metadata["Name"] for d in dists] == ["cryptography", "rich"]


def test_license_files_reads_only_license_files_in_the_metadata(tpn, site) -> None:
    files = tpn.license_files(site["cryptography"])

    assert files == [("licenses/LICENSE.APACHE", "apache"), ("licenses/LICENSE.BSD", "bsd")]


def test_notices_lists_python_then_each_package(tpn, site) -> None:
    text = tpn.notices([site["cryptography"], site["rich"]], "3.13.4", "PSF license text")

    assert text.startswith("Third-party software included in dnskit for Windows")
    assert "OpenSSL" in text and "Apache License 2.0" in text
    python, crypto, rich = (
        text.index(s) for s in ("Python 3.13.4", "cryptography 50.0.2", "rich 15.0.0")
    )
    assert python < crypto < rich
    assert "PSF license text" in text
    assert "--- licenses/LICENSE.BSD ---\n\nbsd" in text
    assert "rich license" in text
    assert text.endswith("\n")


def test_notices_fails_for_a_package_without_a_license_file(tpn, site) -> None:
    with pytest.raises(ValueError, match="no license file found for: nolicense"):
        tpn.notices([site["rich"], site["nolicense"]], "3.13.4", "PSF")


def test_python_license_prefers_windows_license_txt(tpn, tmp_path: Path) -> None:
    (tmp_path / "LICENSE.txt").write_text("windows build license", encoding="utf-8")

    assert tpn.python_license(tmp_path) == "windows build license"


def test_python_license_falls_back_to_license(tpn, tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("posix license", encoding="utf-8")

    assert tpn.python_license(tmp_path) == "posix license"


def test_python_license_fails_without_one(tpn, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Python's license file isn't in"):
        tpn.python_license(tmp_path)


def test_write_notices_adds_pyinstaller(tpn, site, tmp_path: Path, monkeypatch) -> None:
    pyinstaller = make_dist(
        tmp_path / "pi",
        "pyinstaller",
        "6.22.3",
        {"pyinstaller-6.22.3.dist-info/licenses/COPYING.txt": "bootloader exception"},
    )
    monkeypatch.setattr(tpn, "distributions_for", lambda modules: [site["rich"]])
    monkeypatch.setattr(tpn, "distribution", lambda name: pyinstaller)
    monkeypatch.setattr(tpn, "python_license", lambda: "PSF")
    out = tmp_path / "THIRD-PARTY-NOTICES.txt"

    tpn.write_notices(out, ["rich"])

    text = out.read_text(encoding="utf-8")
    assert "rich 15.0.0" in text and "pyinstaller 6.22.3" in text
    assert "bootloader exception" in text
