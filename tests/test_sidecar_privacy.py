"""Privacy sweeps must cover contribution sidecar metadata.

A public pull request can otherwise place an email, a filesystem path, or a
git object id in the submission sidecar. The payload sweep rejects those
identifiers in the contribution body, but the intake still accepts them in
the sidecar, and the manifest artifact copies every sidecar field.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "scripts" / "validate.py"
WORKFLOW = ROOT / ".github" / "workflows" / "validate.yml"
V1_PAYLOAD = (ROOT / "payloads" / "2026" / "sample-1.json").read_text(encoding="utf-8")
V2_PAYLOAD = (
    ROOT / "tests" / "fixtures" / "grift-cli-v060-contract" / "aggregate.json"
).read_text(encoding="utf-8")

EMAIL = "corpus-subject@example.com"
AT_SIGN = "subject@localhost"
FILE_PATH = "/srv/corpus-subject/private"
WINDOWS_PATH = "C:\\\\Users\\\\corpus-subject\\\\private"
COMMIT40 = "0123456789abcdef0123456789abcdef01234567"
COMMIT64 = "ab" * 32
RECEIVED_AT = "2026-08-23T00:00:00Z"
IDENTIFIER_NEEDLES = (EMAIL, AT_SIGN, FILE_PATH, WINDOWS_PATH, COMMIT40, COMMIT64)


class SidecarPrivacyTests(unittest.TestCase):
    def test_ordinary_sidecar_is_still_accepted(self) -> None:
        result = self.run_intake("sample-1", V1_PAYLOAD, {})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("VALIDATION FAIL", result.stdout)

    def test_identifiers_inside_the_payload_are_rejected(self) -> None:
        payload = json.loads(V1_PAYLOAD)
        payload["metrics"]["leak"] = f"{EMAIL} {FILE_PATH} {COMMIT40}"
        result = self.run_intake(
            "payload-identifiers",
            json.dumps(payload, ensure_ascii=False),
            {},
        )
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_email_submission_id_is_rejected_for_every_public_schema(self) -> None:
        for schema, payload in (("v1", V1_PAYLOAD), ("v2", V2_PAYLOAD)):
            with self.subTest(schema=schema):
                result = self.run_intake(EMAIL, payload, {})
                self.assert_identifiers_rejected(result)

    def test_timestamp_suffix_cannot_carry_identifiers(self) -> None:
        suffixes = (
            f"{RECEIVED_AT} {FILE_PATH}",
            f"{RECEIVED_AT} {COMMIT40}",
            f"{RECEIVED_AT} {EMAIL}",
            f"{RECEIVED_AT} {AT_SIGN}",
            f"{RECEIVED_AT} {WINDOWS_PATH}",
            f"{RECEIVED_AT} {COMMIT64}",
        )
        for received_at in suffixes:
            with self.subTest(received_at=received_at):
                result = self.run_intake(
                    "timestamp-suffix",
                    V1_PAYLOAD,
                    {"received_at": received_at},
                )
                self.assert_identifiers_rejected(result)

    def test_extra_sidecar_values_cannot_carry_identifiers(self) -> None:
        extras = (
            {"note": EMAIL},
            {"note": AT_SIGN},
            {"note": FILE_PATH},
            {"note": WINDOWS_PATH},
            {"note": COMMIT40},
            {"note": COMMIT64},
            {"context": {"who": EMAIL, "where": FILE_PATH, "oid": COMMIT40}},
            {"aliases": [EMAIL, FILE_PATH, COMMIT64]},
            {EMAIL: "named"},
        )
        for schema, payload in (("v1", V1_PAYLOAD), ("v2", V2_PAYLOAD)):
            for extra in extras:
                with self.subTest(schema=schema, extra=extra):
                    result = self.run_intake("extra-field", payload, extra)
                    self.assert_identifiers_rejected(result)

    def test_git_object_id_is_rejected_as_the_submission_id(self) -> None:
        for submission_id in (COMMIT40, COMMIT64):
            with self.subTest(submission_id=submission_id):
                result = self.run_intake(submission_id, V1_PAYLOAD, {})
                self.assert_identifiers_rejected(result)

    def test_private_door_sidecar_gets_the_same_identifier_sweep(self) -> None:
        result = self.run_intake(
            "private-door",
            V1_PAYLOAD,
            {"door": "private", "note": f"{EMAIL} {FILE_PATH} {COMMIT40}"},
        )
        self.assert_identifiers_rejected(result)

    def test_manifest_artifact_does_not_publish_sidecar_identifiers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary) / "repo"
            shutil.copytree(
                ROOT,
                repo,
                ignore=shutil.ignore_patterns(".git", "__pycache__", ".DS_Store"),
            )
            self.plant(repo, EMAIL, V1_PAYLOAD, {
                "received_at": f"{RECEIVED_AT} {FILE_PATH} {COMMIT40}",
                "context": {
                    "who": EMAIL,
                    "at": AT_SIGN,
                    "where": FILE_PATH,
                    "windows": WINDOWS_PATH,
                    "commit": COMMIT40,
                    "object": COMMIT64,
                },
            })
            published, saw_upload = self.published_manifests(repo)
            validation = subprocess.run(
                [sys.executable, str(VALIDATOR)],
                cwd=repo,
                check=False,
                capture_output=True,
                text=True,
            )

        problems: list[str] = []
        if not saw_upload and "upload-artifact" in WORKFLOW.read_text(encoding="utf-8"):
            problems.append("the manifest upload step could not be evaluated")
        if validation.returncode == 0:
            problems.append(
                "intake accepted a sidecar that carries an email, a path, "
                "and a git object id outside the payload sweep\n"
                + validation.stdout
            )
        for blob in published:
            published_text = "\n".join(self.manifest_strings(blob))
            leaked = [needle for needle in IDENTIFIER_NEEDLES if needle in published_text]
            if leaked:
                problems.append(
                    "manifest artifact contains sidecar identifiers "
                    + ", ".join(leaked)
                )
        self.assertEqual(problems, [], "\n".join(problems))

    def manifest_strings(self, blob: str) -> list[str]:
        found = [blob]
        for line in blob.splitlines():
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            found.extend(self.nested_strings(value))
        return found

    def nested_strings(self, value: object) -> list[str]:
        if isinstance(value, str):
            return [value]
        if isinstance(value, dict):
            found: list[str] = []
            for key, item in value.items():
                found.extend(self.nested_strings(key))
                found.extend(self.nested_strings(item))
            return found
        if isinstance(value, list):
            found = []
            for item in value:
                found.extend(self.nested_strings(item))
            return found
        return []

    def assert_identifiers_rejected(
        self, result: subprocess.CompletedProcess[str]
    ) -> None:
        self.assertNotEqual(
            result.returncode,
            0,
            "intake accepted identifiers that the payload sweep excludes\n"
            + result.stdout
            + result.stderr,
        )

    def run_intake(
        self,
        submission_id: str,
        payload: str,
        sidecar: dict[str, object],
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "payloads" / "2026"
            directory.mkdir(parents=True)
            payload_path = directory / f"{submission_id}.json"
            payload_path.write_text(payload, encoding="utf-8")
            digest = hashlib.sha256(payload_path.read_bytes()).hexdigest()
            meta: dict[str, object] = {
                "received_at": RECEIVED_AT,
                "door": "pr",
            }
            meta.update(sidecar)
            meta["id"] = submission_id
            meta["sha256"] = digest
            (directory / f"{submission_id}.meta.json").write_text(
                json.dumps(meta, ensure_ascii=False),
                encoding="utf-8",
            )
            return subprocess.run(
                [sys.executable, str(VALIDATOR)],
                cwd=root,
                check=False,
                capture_output=True,
                text=True,
            )

    def plant(
        self,
        repo: Path,
        submission_id: str,
        payload: str,
        sidecar: dict[str, object],
    ) -> None:
        directory = repo / "payloads" / "2026"
        directory.mkdir(parents=True, exist_ok=True)
        payload_path = directory / f"{submission_id}.json"
        payload_path.write_text(payload, encoding="utf-8")
        digest = hashlib.sha256(payload_path.read_bytes()).hexdigest()
        meta: dict[str, object] = {"received_at": RECEIVED_AT, "door": "pr"}
        meta.update(sidecar)
        meta["id"] = submission_id
        meta["sha256"] = digest
        (directory / f"{submission_id}.meta.json").write_text(
            json.dumps(meta, ensure_ascii=False),
            encoding="utf-8",
        )

    def published_manifests(self, repo: Path) -> tuple[list[str], bool]:
        steps = self.workflow_steps(WORKFLOW.read_text(encoding="utf-8"))
        failed = False
        published: list[str] = []
        saw_upload = False
        for step in steps:
            path_value = str(step["with"].get("path", ""))
            uploads_manifest = (
                "upload-artifact" in str(step["uses"])
                and Path(path_value).name == "manifest.jsonl"
            )
            if uploads_manifest:
                saw_upload = True
                if not failed or step["always"]:
                    target = repo / path_value
                    published.append(
                        target.read_text(encoding="utf-8") if target.is_file() else ""
                    )
            command = str(step["run"])
            if not command:
                continue
            if failed and not step["always"]:
                continue
            if self.skip_workflow_command(command):
                continue
            if uploads_manifest:
                continue
            # Steps after the manifest upload cannot retract an artifact that
            # was already published. Keep running only while publication is
            # still ahead, plus a validator that sits before that upload.
            if saw_upload:
                continue
            result = self.run_workflow_command(command, repo)
            if result.returncode != 0:
                failed = True
        return published, saw_upload

    def skip_workflow_command(self, command: str) -> bool:
        return "pip install" in command or "unittest" in command

    def run_workflow_command(
        self, command: str, repo: Path
    ) -> subprocess.CompletedProcess[str]:
        localized = re.sub(
            r"(?<![\w.-])python3?(?=\s|$)",
            shlex.quote(sys.executable),
            command,
        )
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": os.environ.get("HOME", "/tmp"),
            "LANG": "C.UTF-8",
            "PYTHONUNBUFFERED": "1",
            "GITHUB_WORKSPACE": str(repo),
        }
        return subprocess.run(
            ["bash", "-c", localized],
            cwd=repo,
            env=env,
            check=False,
            capture_output=True,
            text=True,
        )

    def workflow_steps(self, workflow: str) -> list[dict[str, object]]:
        lines = workflow.splitlines()
        steps_at = next(
            (index for index, line in enumerate(lines) if line.strip() == "steps:"),
            None,
        )
        if steps_at is None:
            self.fail("validate workflow has no steps")
        step_indent: int | None = None
        chunks: list[list[str]] = []
        for line in lines[steps_at + 1 :]:
            if not line.strip() or line.strip().startswith("#"):
                if chunks:
                    chunks[-1].append(line)
                continue
            indent = len(line) - len(line.lstrip(" "))
            if step_indent is None:
                step_indent = indent
            if indent < step_indent:
                break
            if indent == step_indent and line.lstrip().startswith("- "):
                chunks.append([line])
            elif chunks:
                chunks[-1].append(line)
        assert step_indent is not None
        return [self.parse_step(chunk, step_indent) for chunk in chunks]

    def parse_step(self, chunk: list[str], step_indent: int) -> dict[str, object]:
        parsed: dict[str, object] = {
            "run": "",
            "uses": "",
            "always": False,
            "with": {},
        }
        folding = False
        folded: list[str] = []
        in_with = False
        for raw in chunk:
            if not raw.strip() or raw.strip().startswith("#"):
                if folding:
                    folded.append("")
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            content = raw.strip()
            if content.startswith("- "):
                content = content[2:].strip()
            if folding and indent > step_indent:
                folded.append(content)
                continue
            folding = False
            if content.startswith("run:"):
                rest = content[4:].strip()
                if rest in {"|", ">", "|-", ">-", "|+", ">+"}:
                    folding = True
                    folded = []
                else:
                    parsed["run"] = rest
                in_with = False
            elif content.startswith("uses:"):
                parsed["uses"] = content[5:].strip().strip("'\"")
                in_with = False
            elif content.startswith("if:"):
                parsed["always"] = "always()" in content
                in_with = False
            elif content.startswith("with:"):
                in_with = True
            elif in_with and ":" in content:
                key, value = content.split(":", 1)
                with_map = parsed["with"]
                assert isinstance(with_map, dict)
                with_map[key.strip()] = value.strip().strip("'\"")
            elif content.startswith("name:"):
                in_with = False
        if folded:
            parsed["run"] = "\n".join(folded).strip()
        return parsed


if __name__ == "__main__":
    unittest.main()
