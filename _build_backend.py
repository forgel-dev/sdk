"""PEP 517 build backend for the sdk distribution.

The backend uses the Python standard library only, so producing and installing
the package needs nothing beyond a standard Python installation: no network
access, no package index and no third-party build requirement.

The distribution version is not repeated in the project metadata; it is read
from the package itself, which declares it once.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import re
import tarfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PACKAGE = "sdk"
VERSION_SOURCE = ROOT / PACKAGE / "__init__.py"
VERSION_HELPER = ROOT / PACKAGE / "_version.py"
_normalizer = None
_VERSION_PATTERN = re.compile(
    r"""^__version__\s*=\s*['"]([^'"]+)['"]""", re.IGNORECASE | re.MULTILINE
)
_FIXED_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
_SDIST_INCLUDES = (
    "pyproject.toml",
    "README.md",
    "AGENTS.md",
    "FORGEL.md",
    "_build_backend.py",
    PACKAGE,
    "tests",
)


def _project() -> dict:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)["project"]


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _name() -> str:
    return _normalize(_project()["name"])


def _declared_version() -> str:
    match = _VERSION_PATTERN.search(VERSION_SOURCE.read_text(encoding="utf-8"))
    if match is None:
        raise RuntimeError(f"no __version__ declaration in {VERSION_SOURCE}")
    return match.group(1)


def _normalize_version(value: str) -> str:
    global _normalizer
    if _normalizer is None:
        spec = importlib.util.spec_from_file_location("_sdk_version", VERSION_HELPER)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load version helper {VERSION_HELPER}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _normalizer = module.normalize
    try:
        return _normalizer(value)
    except ValueError as error:
        raise RuntimeError(str(error)) from error


def _version() -> str:
    return _normalize_version(_declared_version())


def _dist_info_name() -> str:
    return f"{_name()}-{_version()}.dist-info"


def _metadata_text() -> str:
    project = _project()
    headers = [
        "Metadata-Version: 2.1",
        f"Name: {project['name']}",
        f"Version: {_version()}",
        f"Summary: {project['description']}",
        f"Requires-Python: {project['requires-python']}",
    ]
    headers.extend(f"Requires-Dist: {item}" for item in project.get("dependencies") or [])
    body = ""
    readme = project.get("readme")
    if isinstance(readme, str):
        readme_path = ROOT / readme
        body = readme_path.read_text(encoding="utf-8")
        content_type = "text/markdown" if readme_path.suffix == ".md" else "text/plain"
        headers.append(f"Description-Content-Type: {content_type}")
    return "\n".join(headers) + "\n\n" + body


def _wheel_text() -> str:
    return (
        "Wheel-Version: 1.0\n"
        "Generator: sdk-build-backend\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    )


def _wanted(relative: Path) -> bool:
    return "__pycache__" not in relative.parts and relative.suffix not in {".pyc", ".pyo"}


def _package_files() -> list[tuple[str, Path]]:
    files = []
    for path in sorted((ROOT / PACKAGE).rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(ROOT)
        if _wanted(relative):
            files.append((relative.as_posix(), path))
    return files


def _sdist_files() -> list[tuple[str, Path]]:
    files = []
    for entry in _SDIST_INCLUDES:
        path = ROOT / entry
        if path.is_file():
            files.append((entry, path))
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if not child.is_file():
                    continue
                relative = child.relative_to(ROOT)
                if _wanted(relative):
                    files.append((relative.as_posix(), child))
    return files


def _record_line(arcname: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"{arcname},sha256={digest},{len(data)}"


def get_requires_for_build_wheel(config_settings=None) -> list[str]:
    return []


def get_requires_for_build_sdist(config_settings=None) -> list[str]:
    return []


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None) -> str:
    dist_info = _dist_info_name()
    target = Path(metadata_directory) / dist_info
    target.mkdir(parents=True, exist_ok=True)
    (target / "METADATA").write_text(_metadata_text(), encoding="utf-8")
    (target / "WHEEL").write_text(_wheel_text(), encoding="utf-8")
    return dist_info


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None) -> str:
    dist_info = _dist_info_name()
    entries = [(arcname, path.read_bytes()) for arcname, path in _package_files()]
    entries.append((f"{dist_info}/METADATA", _metadata_text().encode("utf-8")))
    entries.append((f"{dist_info}/WHEEL", _wheel_text().encode("utf-8")))
    record_arcname = f"{dist_info}/RECORD"
    lines = [_record_line(arcname, data) for arcname, data in entries]
    lines.append(f"{record_arcname},,")
    entries.append((record_arcname, ("\n".join(lines) + "\n").encode("utf-8")))

    wheel_name = f"{_name()}-{_version()}-py3-none-any.whl"
    with zipfile.ZipFile(Path(wheel_directory) / wheel_name, "w", zipfile.ZIP_DEFLATED) as archive:
        for arcname, data in entries:
            info = zipfile.ZipInfo(arcname, date_time=_FIXED_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return wheel_name


def build_sdist(sdist_directory, config_settings=None) -> str:
    base = f"{_name()}-{_version()}"
    sdist_name = f"{base}.tar.gz"
    with tarfile.open(Path(sdist_directory) / sdist_name, "w:gz") as archive:
        for relative, path in _sdist_files():
            info = archive.gettarinfo(str(path), arcname=f"{base}/{relative}")
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            with path.open("rb") as handle:
                archive.addfile(info, handle)
        pkg_info = _metadata_text().encode("utf-8")
        info = tarfile.TarInfo(f"{base}/PKG-INFO")
        info.mode = 0o644
        info.size = len(pkg_info)
        archive.addfile(info, io.BytesIO(pkg_info))
    return sdist_name
