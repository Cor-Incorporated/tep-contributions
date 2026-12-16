"""Intake must reject Windows home-directory paths written with forward slashes.

CI runs ``python scripts/validate.py`` on every pull request. That gate is
supposed to keep filesystem paths out of the public corpus. These tests
submit otherwise-valid legacy and named-public payloads through that same
entry point. A home path such as ``C:/Users/PatDoe/AppData`` names a person
and their machine and must be rejected wherever a contributor can place it.

The named-public ``project_path`` field keeps its per-segment allowlist.
The aggregate profile has no free-form string slot, so it is not a carrier.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.falsify_security import named_payload
from scripts.validate import V2_PURPOSE


ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "scripts" / "validate.py"
HOME_PATH = "C:/Users/PatDoe/AppData"
HOME_DIR = "C:/Users/PatDoe"


def _legacy(
    metrics: dict[str, object],
    *,
    attribution: str | None = None,
    tool_name: str = "grift",
    context_profile: dict[str, object] | None = None,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "contribution_schema": "tep-contribution-v1",
        "purpose": V2_PURPOSE,
        "provenance": {
            "tool_name": tool_name,
            "tool_version": "0.5.5",
            "definition_version": "x",
            "origin_definition_version": "x",
            "activity_definition_version": "x",
            "analysis_scope": "repo",
        },
        "metrics": metrics,
        "context_profile": context_profile if context_profile is not None else {},
    }
    if attribution is not None:
        payload["attribution"] = attribution
    return payload


def _named_with_project_id(project_id: str) -> dict[str, object]:
    payload = named_payload()
    payload["data"]["project"]["project_id"] = project_id
    payload["data"]["authority"]["accounts"][0]["project_id"] = project_id
    return payload


class DrivePathIntakeTests(unittest.TestCase):
    def run_submission(
        self, payload_raw: str
    ) -> tuple[subprocess.CompletedProcess[str], bytes]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload_dir = root / "payloads" / "2026"
            payload_dir.mkdir(parents=True)
            payload_path = payload_dir / "security-case.json"
            original = payload_raw.encode("utf-8")
            payload_path.write_bytes(original)
            digest = hashlib.sha256(original).hexdigest()
            (payload_dir / "security-case.meta.json").write_text(
                json.dumps(
                    {
                        "id": "security-case",
                        "sha256": digest,
                        "received_at": "2026-08-31T00:00:00Z",
                        "door": "pr",
                    }
                ),
                encoding="utf-8",
            )
            result = subprocess.run(
                [sys.executable, str(VALIDATOR)],
                cwd=root,
                check=False,
                capture_output=True,
                text=True,
            )
            return result, payload_path.read_bytes()

    def assert_rejected(self, payload_raw: str) -> None:
        result, retained = self.run_submission(payload_raw)
        detail = result.stdout + result.stderr
        self.assertNotEqual(
            result.returncode,
            0,
            "intake accepted a home-directory path into the public corpus:\n" + detail,
        )
        self.assertEqual(
            retained,
            payload_raw.encode("utf-8"),
            "validator mutated or removed the submission while refusing it",
        )

    def assert_accepted(self, payload: dict[str, object]) -> None:
        raw = json.dumps(payload, ensure_ascii=False)
        result, retained = self.run_submission(raw)
        self.assertEqual(
            result.returncode,
            0,
            result.stdout + result.stderr,
        )
        self.assertEqual(retained, raw.encode("utf-8"))

    def test_benign_submissions_are_accepted(self) -> None:
        self.assert_accepted(
            _legacy({"series": {"kind": "observed", "value": 1, "unit": "commits"}})
        )
        self.assert_accepted(named_payload())
        self.assert_accepted(_named_with_project_id("gid://gitlab/Project/123"))

    def test_unix_and_backslash_home_paths_stay_rejected(self) -> None:
        for value in (
            "/Users/PatDoe/AppData",
            "/home/patdoe/appdata",
            "C:\\Users\\PatDoe\\AppData",
        ):
            with self.subTest(value=value):
                self.assert_rejected(
                    json.dumps(
                        _legacy({"series": {"value": value}}),
                        ensure_ascii=False,
                    )
                )
                self.assert_rejected(
                    json.dumps(_named_with_project_id(value), ensure_ascii=False)
                )

    def test_project_path_allowlist_rejects_forward_slash_drive_path(self) -> None:
        payload = named_payload()
        payload["data"]["project"]["project_path"] = HOME_PATH
        self.assert_rejected(json.dumps(payload, ensure_ascii=False))

    def test_forward_slash_drive_home_paths_are_rejected(self) -> None:
        cases: list[tuple[str, str]] = [
            (
                "legacy-metric-value",
                json.dumps(
                    _legacy({"series": {"kind": "observed", "value": HOME_PATH}}),
                    ensure_ascii=False,
                ),
            ),
            (
                "legacy-metric-embedded",
                json.dumps(
                    _legacy(
                        {
                            "series": {
                                "note": f"workspace {HOME_PATH}/Local/Temp file"
                            }
                        }
                    ),
                    ensure_ascii=False,
                ),
            ),
            (
                "legacy-metric-home-directory",
                json.dumps(
                    _legacy({"series": {"value": HOME_DIR + "/"}}),
                    ensure_ascii=False,
                ),
            ),
            (
                "legacy-metric-lowercase-drive",
                json.dumps(
                    _legacy({"series": {"value": "c:/Users/PatDoe/Documents"}}),
                    ensure_ascii=False,
                ),
            ),
            (
                "legacy-metric-other-drive",
                json.dumps(
                    _legacy({"series": {"value": "D:/Users/PatDoe/Documents"}}),
                    ensure_ascii=False,
                ),
            ),
            (
                "legacy-metric-key",
                json.dumps(
                    _legacy({HOME_PATH: {"kind": "observed", "value": 1}}),
                    ensure_ascii=False,
                ),
            ),
            (
                "legacy-list-metric",
                json.dumps(
                    _legacy({"series": [HOME_PATH]}),
                    ensure_ascii=False,
                ),
            ),
            (
                "legacy-attribution",
                json.dumps(
                    _legacy(
                        {"series": {"value": 1}},
                        attribution=HOME_DIR,
                    ),
                    ensure_ascii=False,
                ),
            ),
            (
                "legacy-provenance",
                json.dumps(
                    _legacy(
                        {"series": {"value": 1}},
                        tool_name=HOME_PATH + "/grift",
                    ),
                    ensure_ascii=False,
                ),
            ),
            (
                "legacy-context-profile",
                json.dumps(
                    _legacy(
                        {"series": {"value": 1}},
                        context_profile={"workspace": HOME_PATH},
                    ),
                    ensure_ascii=False,
                ),
            ),
            (
                "named-public-project-id",
                json.dumps(_named_with_project_id(HOME_PATH), ensure_ascii=False),
            ),
            (
                "named-public-project-id-lowercase",
                json.dumps(
                    _named_with_project_id("c:/Users/PatDoe"),
                    ensure_ascii=False,
                ),
            ),
            (
                "named-public-project-id-other-drive",
                json.dumps(
                    _named_with_project_id("D:/Users/PatDoe/Documents"),
                    ensure_ascii=False,
                ),
            ),
            (
                "named-public-project-id-prefixed",
                json.dumps(
                    _named_with_project_id("repo-" + HOME_PATH),
                    ensure_ascii=False,
                ),
            ),
            (
                "named-public-project-id-gid-scheme",
                json.dumps(
                    _named_with_project_id("gid://" + HOME_PATH),
                    ensure_ascii=False,
                ),
            ),
        ]

        canonical = json.dumps(
            _legacy({"series": {"value": HOME_PATH}}),
            ensure_ascii=False,
        )
        literal = json.dumps(HOME_PATH)
        cases.append(
            (
                "legacy-metric-unicode-escape",
                canonical.replace(literal, r'"\u0043:/Users/PatDoe/AppData"', 1),
            )
        )
        cases.append(
            (
                "legacy-metric-escaped-slashes",
                canonical.replace(literal, r'"C:\/Users\/PatDoe\/AppData"', 1),
            )
        )

        for name, raw in cases:
            with self.subTest(case=name):
                parsed = json.loads(raw)
                self.assertIn("/Users/PatDoe", json.dumps(parsed))
                self.assert_rejected(raw)
