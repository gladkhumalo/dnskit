# PyInstaller spec for the Windows build: dnskit.exe in a folder (onedir), which the Inno
# Setup script (dnskit.iss) packs into dnskit-setup.exe. Run by build.ps1 after
# `pip install .`, so dnskit and its dependencies are the installed, hash-locked ones.
#
# onedir, not onefile: a onefile exe unpacks itself into %TEMP% on every run (slow for a CLI
# that scripts call over and over) and self-extracting exes look suspicious to antivirus.
# No UPX for the same reason.
import re
import sys
from importlib.metadata import version
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules, copy_metadata
from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo,
    StringFileInfo,
    StringStruct,
    StringTable,
    VarFileInfo,
    VarStruct,
    VSVersionInfo,
)

VERSION = version("dnskit")
# The four numbers Windows shows in the file's properties: 0.2.0 -> (0, 2, 0, 0)
_numbers = [int(n) for n in re.findall(r"\d+", VERSION)[:3]]
NUMBERS = tuple(_numbers + [0] * (4 - len(_numbers)))

# dnspython imports its record types (dns.rdtypes.*) by name at run time, and rich loads its
# unicode width tables the same way, so PyInstaller can't find them by itself.
hidden = collect_submodules("dns") + collect_submodules("rich")

# dnskit.__version__ reads the installed package's metadata; without it, `dnskit --version`
# would say 0+unknown.
datas = copy_metadata("dnskit")

version_info = VSVersionInfo(
    ffi=FixedFileInfo(filevers=NUMBERS, prodvers=NUMBERS),
    kids=[
        StringFileInfo(
            [
                StringTable(
                    "040904B0",
                    [
                        StringStruct("CompanyName", "dnskit"),
                        StringStruct("FileDescription", "dnskit DNS troubleshooting toolkit"),
                        StringStruct("FileVersion", VERSION),
                        StringStruct("InternalName", "dnskit"),
                        StringStruct("LegalCopyright", "Copyright (c) 2026 Glad Khumalo. MIT License."),
                        StringStruct("OriginalFilename", "dnskit.exe"),
                        StringStruct("ProductName", "dnskit"),
                        StringStruct("ProductVersion", VERSION),
                    ],
                )
            ]
        ),
        VarFileInfo([VarStruct("Translation", [0x0409, 1200])]),
    ],
)

ROOT = Path(SPECPATH).parents[1]

a = Analysis(
    [str(ROOT / "src" / "dnskit" / "__main__.py")],
    hiddenimports=hidden,
    datas=datas,
    # Nothing in dnskit uses these; setuptools only comes in through a PyInstaller runtime
    # hook and optional imports (pydantic's mypy plugin).
    excludes=["tkinter", "setuptools", "pkg_resources", "distutils", "pydantic.mypy", "mypy"],
    noarchive=False,
)

# THIRD-PARTY-NOTICES.txt for exactly the packages that ended up in the bundle: pure
# modules by name, extension modules by their package folder.
sys.path.insert(0, str(ROOT / "scripts"))
from third_party_notices import write_notices  # noqa: E402

bundled = {name for name, _, _ in a.pure} | {
    name.replace("\\", "/").split("/")[0] for name, _, _ in a.binaries
}
notices_path = Path(SPECPATH) / "build" / "THIRD-PARTY-NOTICES.txt"
notices_path.parent.mkdir(parents=True, exist_ok=True)
write_notices(notices_path, bundled)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="dnskit",
    console=True,
    upx=False,
    version=version_info,
    # dnskit.ico is made from dnskit-icon.svg; dnskit.iss uses it too.
    icon=str(Path(SPECPATH) / "dnskit.ico"),
)
coll = COLLECT(exe, a.binaries, a.datas, name="dnskit", upx=False)
