"""Tests for integration metadata, translations, YAML syntax, and absence of fabricated API URLs."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_DIR = REPO_ROOT / "custom_components" / "syncup_drive"


def _flatten_keys(obj: dict, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    for k, v in obj.items():
        full = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            keys.update(_flatten_keys(v, full))
        else:
            keys.add(full)
    return keys


def _validate_yaml_file(path: Path) -> None:
    """Validate YAML syntax using PyYAML (in-process or via /usr/bin/python3)."""
    script = (
        "import sys, yaml\n"
        "class HALoader(yaml.SafeLoader): pass\n"
        "HALoader.add_constructor('!input', lambda loader, node: ('!input', loader.construct_scalar(node)))\n"
        "with open(sys.argv[1], 'r', encoding='utf-8') as f:\n"
        "    data = yaml.load(f, Loader=HALoader)\n"
        "assert isinstance(data, dict) and data\n"
    )
    try:
        import yaml  # type: ignore[import-untyped]

        class HALoader(yaml.SafeLoader):
            pass

        HALoader.add_constructor(
            "!input", lambda loader, node: ("!input", loader.construct_scalar(node))
        )
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=HALoader)
        assert isinstance(data, dict) and data
    except ImportError:
        py_bin = Path("/usr/bin/python3")
        assert py_bin.exists(), "PyYAML unavailable for YAML validation"
        res = subprocess.run(
            [str(py_bin), "-c", script, str(path)],
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"YAML invalid for {path}: {res.stderr}"


class TestMetadataAndTranslations:
    def test_manifest_json(self) -> None:
        manifest = json.loads((INTEGRATION_DIR / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["domain"] == "syncup_drive"
        assert manifest["config_flow"] is True
        assert manifest["iot_class"] == "cloud_polling"
        assert re.fullmatch(r"\d+\.\d+\.\d+", manifest["version"]), manifest["version"]
        # T-Life PoP signing needs PyJWT + cryptography (both ship with HA core).
        reqs = manifest["requirements"]
        assert any(r.lower().startswith("pyjwt") for r in reqs)
        assert any(r.lower().startswith("cryptography") for r in reqs)
        assert "http" in manifest["dependencies"]
        assert "webhook" in manifest["dependencies"]

    def test_strings_and_en_translations_match(self) -> None:
        strings = json.loads((INTEGRATION_DIR / "strings.json").read_text(encoding="utf-8"))
        en = json.loads(
            (INTEGRATION_DIR / "translations" / "en.json").read_text(encoding="utf-8")
        )
        assert _flatten_keys(strings) == _flatten_keys(en)
        assert strings == en

    def test_hacs_json(self) -> None:
        hacs = json.loads((REPO_ROOT / "hacs.json").read_text(encoding="utf-8"))
        assert hacs["content_in_root"] is False
        assert hacs["render_readme"] is True
        assert hacs["homeassistant"] == "2024.12.0"

    def test_services_yaml_and_blueprint_yaml_valid(self) -> None:
        _validate_yaml_file(INTEGRATION_DIR / "services.yaml")
        _validate_yaml_file(
            REPO_ROOT / "blueprints" / "automation" / "tlife_notification_to_syncup.yaml"
        )

    def test_no_fabricated_tmobile_api_endpoints_in_production_code(self) -> None:
        forbidden_patterns = [
            re.compile(r"https?://[^/\s\"']*auth\.tmus\.net", re.IGNORECASE),
            re.compile(r"https?://[^/\s\"']*token\.tmus\.net", re.IGNORECASE),
            re.compile(r"https?://[^/\s\"']*munic-obd2\.cloud\.iot\.t-mobile\.com", re.IGNORECASE),
            re.compile(r"https?://[^/\s\"']*api\.t-mobile\.com", re.IGNORECASE),
            re.compile(r"https?://[^/\s\"']*accounts\.t-mobile\.com", re.IGNORECASE),
        ]
        targets = [
            *INTEGRATION_DIR.glob("*.py"),
            REPO_ROOT / "tools" / "tlife_bridge.py",
            REPO_ROOT / "tools" / "sample_endpoint_profile.json",
            REPO_ROOT / "tools" / "har_to_adapter.py",
        ]
        for file_path in targets:
            text = file_path.read_text(encoding="utf-8")
            for pattern in forbidden_patterns:
                assert not pattern.search(text), (
                    f"Hardcoded T-Mobile endpoint matching {pattern.pattern} found in {file_path}"
                )
