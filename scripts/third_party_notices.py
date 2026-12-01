"""THIRD-PARTY-NOTICES.txt for the Windows installer.

dnskit-setup.exe ships Python and every package PyInstaller bundled with dnskit (dnspython,
cryptography with OpenSSL inside, rich, typer, ...), and their licenses require their
notices to travel with them. packaging/windows/dnskit.spec calls `write_notices` with the
top-level modules PyInstaller actually bundled, so the file lists exactly what's inside. Each
package's license files come from its installed metadata; Python's own LICENSE.txt covers
Python and the libraries built into it (OpenSSL, libffi, bzip2, ...). It fails if a bundled
package has no license file, rather than ship an installer without one.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterable, Mapping
from importlib.metadata import Distribution, distribution, packages_distributions
from pathlib import Path

from packaging.utils import canonicalize_name

# File names (in .dist-info or its licenses/ folder) that hold a license or notice.
_NOTICE_PREFIXES = ("license", "licence", "copying", "notice", "authors")
_RULE = "=" * 78
_INTRO = """\
Third-party software included in dnskit for Windows

dnskit itself is under the MIT License (LICENSE.txt). The installer also contains the
software below, each under its own license. OpenSSL, in Python's libssl/libcrypto DLLs and
inside cryptography, is under the Apache License 2.0, whose text is included below."""


def distributions_for(
    modules: Iterable[str],
    owners: Mapping[str, list[str]] | None = None,
    find: Callable[[str], Distribution] = distribution,
    exclude: Iterable[str] = ("dnskit",),
) -> list[Distribution]:
    """The installed distributions that provide these modules, by name, `exclude` left out.

    Modules with no distribution (the standard library) are skipped.
    """
    owners = packages_distributions() if owners is None else owners
    skip = {canonicalize_name(name) for name in exclude}
    names = {
        canonicalize_name(dist)
        for module in modules
        for dist in owners.get(module.split(".")[0], [])
    }
    return [find(name) for name in sorted(names - skip)]


def license_files(dist: Distribution) -> list[tuple[str, str]]:
    """(file name, text) of each license or notice file in the distribution's metadata."""
    texts = []
    for file in dist.files or []:
        parts = file.parts
        if not parts[0].endswith(".dist-info"):
            continue
        if not file.name.lower().startswith(_NOTICE_PREFIXES):
            continue
        data = Path(str(dist.locate_file(file))).read_bytes()
        texts.append(("/".join(parts[1:]), data.decode("utf-8", errors="replace")))
    return sorted(texts)


def notices(dists: Iterable[Distribution], python_version: str, python_license: str) -> str:
    """The notices file: Python's license, then each package's license files."""
    sections = [
        _INTRO,
        f"{_RULE}\nPython {python_version}\n{_RULE}\n\n{python_license.strip()}",
    ]
    missing = []
    for dist in dists:
        files = license_files(dist)
        if not files:
            missing.append(dist.metadata["Name"])
            continue
        header = f"{_RULE}\n{dist.metadata['Name']} {dist.version}\n{_RULE}"
        body = "\n\n".join(f"--- {name} ---\n\n{text.strip()}" for name, text in files)
        sections.append(f"{header}\n\n{body}")
    if missing:
        raise ValueError(f"no license file found for: {', '.join(missing)}")
    return "\n\n\n".join(sections) + "\n"


def python_license(prefix: Path = Path(sys.base_prefix)) -> str:
    """The license text that comes with this Python (LICENSE.txt in a Windows install)."""
    for name in ("LICENSE.txt", "LICENSE"):
        path = prefix / name
        if path.is_file():
            return path.read_text(encoding="utf-8", errors="replace")
    raise ValueError(f"Python's license file isn't in {prefix}")


def write_notices(path: Path, modules: Iterable[str]) -> None:
    """Write the notices for these bundled modules, plus PyInstaller (dnskit.exe's launcher)."""
    dists = [*distributions_for(modules), distribution("pyinstaller")]
    text = notices(dists, sys.version.split()[0], python_license())
    path.write_text(text, encoding="utf-8")
