"""Version-parity regression test (whiteboard audit #005, P1-6).

Guards against the packaging/metadata version drifting out of lockstep with the
released app version across the whole repo surface: the single Python source of
truth (__version__), the pip/package metadata (pyproject.toml), the web manifest
(package.json) and the doc header (README.md). A bump on one surface and not the
others used to ship silently — pyproject.toml lagged at 2.6.0 while the rest of
the tree was at 2.8.0, so any `pip install .` reported a stale version.
"""
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


class TestVersionParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import sys
        sys.path.insert(0, str(REPO_ROOT / "src"))
        from agent_capsule_jail import __version__
        cls.app_version = __version__

    def test_all_surfaces_share_one_version(self):
        pyproject_m = re.search(
            r'^version\s*=\s*"([^"]+)"', _read(REPO_ROOT / "pyproject.toml"), re.M
        )
        pkg_m = re.search(
            r'"version"\s*:\s*"([^"]+)"', _read(REPO_ROOT / "package.json")
        )
        readme_m = re.search(r"v(\d+\.\d+\.\d+)", _read(REPO_ROOT / "README.md"))
        self.assertIsNotNone(pyproject_m, "pyproject.toml missing 'version' field")
        self.assertIsNotNone(pkg_m, "package.json missing 'version' field")
        self.assertIsNotNone(readme_m, "README.md missing version in header")
        surfaces = {
            "pyproject.toml": pyproject_m.group(1),
            "package.json": pkg_m.group(1),
            "README.md badge": readme_m.group(1),
        }
        for name, value in surfaces.items():
            with self.subTest(surface=name):
                self.assertEqual(
                    value, self.app_version,
                    f"{name} ({value}) drifted out of sync with __version__ ({self.app_version})",
                )

    def test_app_version_is_semver(self):
        self.assertRegex(self.app_version, SEMVER)


if __name__ == "__main__":
    unittest.main()