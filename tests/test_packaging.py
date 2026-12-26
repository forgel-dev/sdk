"""Proofs that the sdk repository yields an installable, dependency-free package.

Everything here uses the Python standard library only, and the offline
install proof runs without a package index and with dependency resolution
disabled, so a regression in the packaging substrate is caught immediately.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile

from sdk._version import normalize as normalize_version

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DISTRIBUTION_NAME = "sdk"
IMPORT_NAME = "sdk"
MINIMUM_PYTHON = ">=3.11"
ALLOWED_INSTALLED_DISTRIBUTIONS = {DISTRIBUTION_NAME, "pip", "setuptools", "wheel"}
VERSION_PATTERN = re.compile(r"""^__version__\s*=\s*['"]([^'"]+)['"]""", re.MULTILINE)

SCRIPT_IMPORT = (
    "import json, pathlib, sys\n"
    f"import {IMPORT_NAME} as package\n"
    "print(json.dumps({\n"
    "    'version': package.__version__,\n"
    "    'file': str(pathlib.Path(package.__file__).resolve()),\n"
    "    'arguments': sys.argv[1:],\n"
    "}))\n"
)

SCRIPT_METADATA = (
    "import importlib.metadata as metadata, json\n"
    f"import {IMPORT_NAME} as package\n"
    f"meta = metadata.metadata({DISTRIBUTION_NAME!r})\n"
    "print(json.dumps({\n"
    "    'runtime': package.__version__,\n"
    f"    'installed': metadata.version({DISTRIBUTION_NAME!r}),\n"
    "    'recorded': meta['Version'],\n"
    "    'requires_dist': meta.get_all('Requires-Dist') or [],\n"
    "    'requires_python': meta['Requires-Python'],\n"
    "}))\n"
)

SCRIPT_INVENTORY = (
    "import importlib.metadata as metadata, json\n"
    "names = sorted({d.metadata['Name'] for d in metadata.distributions() if d.metadata['Name']})\n"
    "print(json.dumps(names))\n"
)

SCRIPT_INDEPENDENCE = (
    "import json, shutil, subprocess, sys\n"
    "def _refuse(*args, **kwargs):\n"
    "    raise AssertionError('importing the package must not run a command')\n"
    "subprocess.Popen.__init__ = _refuse\n"
    "subprocess.run = _refuse\n"
    f"import {IMPORT_NAME} as package\n"
    "engine = sorted(n for n in sys.modules if n == 'forgel' or n.startswith('forgel.'))\n"
    "print(json.dumps({\n"
    "    'version': package.__version__,\n"
    "    'engine_modules': engine,\n"
    "    'engine_executable': shutil.which('forgel'),\n"
    "}))\n"
)

SCRIPT_BUILD = (
    "import json, pathlib, sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "import _build_backend as backend\n"
    "target = pathlib.Path(sys.argv[2])\n"
    "wheel = backend.build_wheel(str(target))\n"
    "sdist = backend.build_sdist(str(target))\n"
    "print(json.dumps({\n"
    "    'wheel': wheel,\n"
    "    'sdist': sdist,\n"
    "    'wheel_requirements': backend.get_requires_for_build_wheel(),\n"
    "    'sdist_requirements': backend.get_requires_for_build_sdist(),\n"
    "}))\n"
)


def _venv_python(venv: pathlib.Path) -> pathlib.Path:
    if os.name == "nt":
        return venv / "Scripts" / "python.exe"
    return venv / "bin" / "python"


def _declared_version() -> str:
    source = (REPO_ROOT / IMPORT_NAME / "__init__.py").read_text(encoding="utf-8")
    match = VERSION_PATTERN.search(source)
    if match is None:
        raise AssertionError("the package declares no version")
    return match.group(1)


def _installed_version() -> str:
    return normalize_version(_declared_version())


class InstalledPackageTests(unittest.TestCase):
    """Install the package offline into a fresh environment and inspect it."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tempdir = tempfile.TemporaryDirectory(prefix="sdk-packaging-")
        cls.root = pathlib.Path(cls._tempdir.name)
        cls.home = cls.root / "home"
        cls.home.mkdir()
        cls.venv = cls.root / "venv"
        cls.outside = cls.root / "outside"
        cls.outside.mkdir()
        cls.python = _venv_python(cls.venv)

        subprocess.run(
            [sys.executable, "-m", "venv", str(cls.venv)],
            check=True,
            capture_output=True,
            text=True,
        )
        cls.install = cls._run(
            str(cls.python),
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            str(REPO_ROOT),
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tempdir.cleanup()

    @classmethod
    def _environment(cls) -> dict[str, str]:
        binary = cls.python.parent
        return {
            "PATH": os.pathsep.join([str(binary), os.defpath]),
            "HOME": str(cls.home),
            "TMPDIR": str(cls.home),
            "PIP_NO_INDEX": "1",
            "PIP_NO_CACHE_DIR": "1",
            "PIP_NO_INPUT": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PIP_CONFIG_FILE": os.devnull,
            "PYTHONNOUSERSITE": "1",
            "HTTP_PROXY": "http://127.0.0.1:9",
            "HTTPS_PROXY": "http://127.0.0.1:9",
            "ALL_PROXY": "http://127.0.0.1:9",
        }

    @classmethod
    def _run(cls, *argv: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            list(argv),
            cwd=str(cls.outside),
            env=cls._environment(),
            capture_output=True,
            text=True,
        )

    @classmethod
    def _script(cls, source: str) -> subprocess.CompletedProcess[str]:
        return cls._run(str(cls.python), "-I", "-c", source)

    @classmethod
    def _payload(cls, source: str) -> dict:
        result = cls._script(source)
        if result.returncode != 0:
            raise AssertionError(f"script failed:\n{result.stdout}\n{result.stderr}")
        return json.loads(result.stdout)

    def test_install_from_repository_sources_needs_no_network(self) -> None:
        self.assertEqual(
            self.install.returncode,
            0,
            msg=f"offline install failed:\n{self.install.stdout}\n{self.install.stderr}",
        )
        output = (self.install.stdout + self.install.stderr).lower()
        for forbidden in ("downloading", "looking in indexes", "http://", "https://"):
            self.assertNotIn(forbidden, output)

    def test_importable_from_outside_the_repository_under_its_public_name(self) -> None:
        payload = self._payload(SCRIPT_IMPORT)
        location = pathlib.Path(payload["file"]).resolve()
        venv = self.venv.resolve()
        self.assertIn(venv, location.parents)
        self.assertNotIn(REPO_ROOT, location.parents)
        self.assertNotIn(str(REPO_ROOT), str(location))
        self.assertEqual(payload["arguments"], [])
        self.assertEqual(payload["version"], _installed_version())

    def test_reported_version_matches_installed_version_from_one_declared_value(self) -> None:
        payload = self._payload(SCRIPT_METADATA)
        installed = _installed_version()
        self.assertEqual(payload["runtime"], installed)
        self.assertEqual(payload["installed"], installed)
        self.assertEqual(payload["recorded"], installed)

        with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
            project = tomllib.load(handle)["project"]
        self.assertNotIn("version", project)
        self.assertIn("version", project.get("dynamic", []))

    def test_declares_no_third_party_runtime_requirement(self) -> None:
        payload = self._payload(SCRIPT_METADATA)
        self.assertEqual(payload["requires_dist"], [])
        self.assertEqual(payload["requires_python"], MINIMUM_PYTHON)

        inventory = set(self._payload(SCRIPT_INVENTORY))
        self.assertIn(DISTRIBUTION_NAME, inventory)
        self.assertTrue(
            inventory <= ALLOWED_INSTALLED_DISTRIBUTIONS,
            msg=f"unexpected packages in the install environment: {sorted(inventory)}",
        )

    def test_import_needs_no_engine_and_invokes_no_command(self) -> None:
        payload = self._payload(SCRIPT_INDEPENDENCE)
        self.assertEqual(payload["engine_modules"], [])
        self.assertIsNone(payload["engine_executable"])
        self.assertEqual(payload["version"], _installed_version())


class BuildBackendTests(unittest.TestCase):
    """Produce the distribution with the standard library alone."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tempdir = tempfile.TemporaryDirectory(prefix="sdk-build-")
        cls.root = pathlib.Path(cls._tempdir.name)
        result = subprocess.run(
            [sys.executable, "-I", "-c", SCRIPT_BUILD, str(REPO_ROOT), str(cls.root)],
            cwd=str(cls.root),
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise AssertionError(f"build failed:\n{result.stdout}\n{result.stderr}")
        cls.payload = json.loads(result.stdout)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tempdir.cleanup()

    def test_producing_the_distribution_needs_nothing_beyond_the_standard_library(self) -> None:
        self.assertEqual(self.payload["wheel_requirements"], [])
        self.assertEqual(self.payload["sdist_requirements"], [])
        self.assertTrue((self.root / self.payload["wheel"]).is_file())
        self.assertTrue((self.root / self.payload["sdist"]).is_file())

    def test_distribution_carries_a_pep_440_version(self) -> None:
        expected = _installed_version()
        self.assertEqual(normalize_version("0.1.0-alpha.7"), "0.1.0a7")
        self.assertEqual(normalize_version("0.1.0-beta.2"), "0.1.0b2")
        self.assertEqual(normalize_version("1.2.3-rc.4"), "1.2.3rc4")
        self.assertEqual(normalize_version("1.2.3"), "1.2.3")
        self.assertNotIn("-alpha.", self.payload["wheel"])
        self.assertEqual(
            self.payload["wheel"], f"{DISTRIBUTION_NAME}-{expected}-py3-none-any.whl"
        )
        self.assertEqual(
            self.payload["sdist"], f"{DISTRIBUTION_NAME}-{expected}.tar.gz"
        )

    def test_wheel_carries_the_package_and_consistent_metadata(self) -> None:
        declared = _installed_version()
        dist_info = f"{DISTRIBUTION_NAME}-{declared}.dist-info"
        with zipfile.ZipFile(self.root / self.payload["wheel"]) as archive:
            names = set(archive.namelist())
            self.assertIn(f"{IMPORT_NAME}/__init__.py", names)
            for entry in ("METADATA", "WHEEL", "RECORD"):
                self.assertIn(f"{dist_info}/{entry}", names)

            metadata = archive.read(f"{dist_info}/METADATA").decode("utf-8")
            self.assertIn(f"Version: {declared}", metadata)
            self.assertNotIn("Requires-Dist:", metadata)
            self.assertIn(f"Requires-Python: {MINIMUM_PYTHON}", metadata)

            record = archive.read(f"{dist_info}/RECORD").decode("utf-8").splitlines()
            recorded = {line.split(",", 1)[0]: line for line in record if line}
            self.assertEqual(recorded[f"{dist_info}/RECORD"], f"{dist_info}/RECORD,,")
            for name in names - {f"{dist_info}/RECORD"}:
                self.assertIn(name, recorded)
                _, digest, size = recorded[name].rsplit(",", 2)
                data = archive.read(name)
                expected = base64.urlsafe_b64encode(
                    hashlib.sha256(data).digest()
                ).rstrip(b"=").decode("ascii")
                self.assertEqual(digest, f"sha256={expected}")
                self.assertEqual(int(size), len(data))

    def test_sdist_carries_the_project_sources(self) -> None:
        declared = _installed_version()
        with tarfile.open(self.root / self.payload["sdist"]) as archive:
            names = set(archive.getnames())
        base = f"{DISTRIBUTION_NAME}-{declared}"
        for entry in ("pyproject.toml", "README.md", f"{IMPORT_NAME}/__init__.py", "PKG-INFO"):
            self.assertIn(f"{base}/{entry}", names)


if __name__ == "__main__":
    unittest.main()
