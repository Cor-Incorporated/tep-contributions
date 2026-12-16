"""Git object ids must not pass public contribution intake.

An untrusted pull request can place a commit id in a named-public field that
the structural checks allow. The corpus is the payload file this intake
validates. These tests fail while a 40- or 64-character object id is still
accepted when it is uppercase or sits inside a longer token.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.falsify_security import named_payload


ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "scripts" / "validate.py"

# Contiguous hex that is not the registered transformation digest.
OBJECT_ID_40 = "abcdef0123456789abcdef0123456789abcdef01"
OBJECT_ID_64 = "abcdef0123456789" * 4
assert len(OBJECT_ID_40) == 40
assert len(OBJECT_ID_64) == 64
assert re.fullmatch(r"[0-9a-f]{40}", OBJECT_ID_40)
assert re.fullmatch(r"[0-9a-f]{64}", OBJECT_ID_64)


def _disguises(object_id: str) -> dict[str, str]:
    """Forms the lowercase word-boundary scan does not treat as an object id."""

    return {
        "uppercase": object_id.upper(),
        "mixed-case": object_id[:20].upper() + object_id[20:],
        "leading-letter": "x" + object_id,
        "trailing-letter": object_id + "y",
        "interior-letters": "zz" + object_id + "qq",
    }


def _set_project_id(payload: dict, value: str) -> None:
    payload["data"]["project"]["project_id"] = value
    payload["data"]["authority"]["accounts"][0]["project_id"] = value


def _set_account_id(payload: dict, value: str) -> None:
    payload["data"]["authority"]["accounts"][0]["account_id"] = value
    payload["data"]["actors"][0]["account"]["account_id"] = value


def _set_project_path(payload: dict, value: str) -> None:
    payload["data"]["project"]["project_path"] = value


def _set_handle(payload: dict, value: str) -> None:
    payload["data"]["actors"][0]["account"]["handle"] = value
    host = payload["data"]["actors"][0]["account"]["host"]
    payload["data"]["actors"][0]["account"]["profile_url"] = f"https://{host}/{value}"


def _set_host(payload: dict, value: str) -> None:
    payload["data"]["project"]["host"] = value
    payload["data"]["authority"]["accounts"][0]["host"] = value
    payload["data"]["actors"][0]["account"]["host"] = value
    handle = payload["data"]["actors"][0]["account"]["handle"]
    payload["data"]["actors"][0]["account"]["profile_url"] = f"https://{value}/{handle}"


def _object_ids_outside_digest(text: str, digest_hex: str) -> list[str]:
    """Return hex runs of 40 or more characters that are not the registered digest."""

    allowed = digest_hex.lower()
    leaked: list[str] = []
    for match in re.finditer(r"[0-9A-Fa-f]{40,}", text):
        run = match.group(0).lower()
        covered = [False] * len(run)
        start = 0
        while True:
            found = run.find(allowed, start)
            if found < 0:
                break
            for index in range(found, found + len(allowed)):
                covered[index] = True
            start = found + 1
        index = 0
        while index < len(run):
            if covered[index]:
                index += 1
                continue
            end = index
            while end < len(run) and not covered[end]:
                end += 1
            if end - index >= 40:
                leaked.append(run[index:end])
            index = end
    return leaked


class GitObjectIdIntakeTests(unittest.TestCase):
    def intake(self, payload_raw: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload_dir = root / "payloads" / "2026"
            payload_dir.mkdir(parents=True)
            payload_path = payload_dir / "security-case.json"
            payload_path.write_text(payload_raw, encoding="utf-8")
            digest = hashlib.sha256(payload_path.read_bytes()).hexdigest()
            meta = {
                "id": "security-case",
                "sha256": digest,
                "received_at": "2026-08-31T00:00:00Z",
                "door": "pr",
            }
            (payload_dir / "security-case.meta.json").write_text(
                json.dumps(meta), encoding="utf-8"
            )
            result = subprocess.run(
                [sys.executable, str(VALIDATOR)],
                cwd=root,
                check=False,
                capture_output=True,
                text=True,
            )
            self.published_raw = payload_path.read_text(encoding="utf-8")
        return result

    def published_views(self) -> list[str]:
        views = [self.published_raw]
        try:
            parsed = json.loads(self.published_raw)
        except json.JSONDecodeError:
            return views
        views.append(json.dumps(parsed, ensure_ascii=False))
        return views

    def assert_object_id_not_accepted(self, payload: dict) -> None:
        digest = str(payload["transformation_spec_digest"])
        digest_hex = digest.split(":", 1)[-1]
        raw = json.dumps(payload, ensure_ascii=False)
        result = self.intake(raw)
        leaks = [
            object_id
            for view in self.published_views()
            for object_id in _object_ids_outside_digest(view, digest_hex)
        ]
        self.assertFalse(
            result.returncode == 0 and bool(leaks),
            "intake accepted a contribution that still contains a git object id "
            f"outside the registered digest: {leaks}\n"
            f"{result.stdout}{result.stderr}",
        )

    def test_ordinary_named_public_payload_is_still_accepted(self) -> None:
        payload = named_payload()
        result = self.intake(json.dumps(payload, ensure_ascii=False))
        digest_hex = str(payload["transformation_spec_digest"]).split(":", 1)[-1]
        leaks = [
            object_id
            for view in self.published_views()
            for object_id in _object_ids_outside_digest(view, digest_hex)
        ]
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(leaks, [])

    def test_lowercase_bounded_object_ids_are_rejected(self) -> None:
        for name, object_id in (("sha1", OBJECT_ID_40), ("sha256", OBJECT_ID_64)):
            with self.subTest(name=name):
                payload = named_payload()
                _set_project_id(payload, object_id)
                result = self.intake(json.dumps(payload, ensure_ascii=False))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_project_id_cannot_carry_a_disguised_object_id(self) -> None:
        for width, object_id in (("40", OBJECT_ID_40), ("64", OBJECT_ID_64)):
            for shape, disguised in _disguises(object_id).items():
                with self.subTest(width=width, shape=shape):
                    payload = named_payload()
                    _set_project_id(payload, disguised)
                    self.assert_object_id_not_accepted(payload)
            with self.subTest(width=width, shape="gid-scheme"):
                payload = named_payload()
                _set_project_id(payload, f"gid://github/{object_id.upper()}")
                self.assert_object_id_not_accepted(payload)

    def test_account_id_cannot_carry_a_disguised_object_id(self) -> None:
        for width, object_id in (("40", OBJECT_ID_40), ("64", OBJECT_ID_64)):
            for shape, disguised in _disguises(object_id).items():
                with self.subTest(width=width, shape=shape):
                    payload = named_payload()
                    _set_account_id(payload, disguised)
                    self.assert_object_id_not_accepted(payload)

    def test_project_path_cannot_carry_a_disguised_object_id(self) -> None:
        for width, object_id in (("40", OBJECT_ID_40), ("64", OBJECT_ID_64)):
            for shape, disguised in _disguises(object_id).items():
                for placement, path in (
                    ("first-segment", f"{disguised}/example"),
                    ("second-segment", f"example/{disguised}"),
                ):
                    with self.subTest(width=width, shape=shape, placement=placement):
                        payload = named_payload()
                        _set_project_path(payload, path)
                        self.assert_object_id_not_accepted(payload)

    def test_handle_cannot_carry_a_disguised_object_id(self) -> None:
        for width, object_id in (("40", OBJECT_ID_40), ("64", OBJECT_ID_64)):
            for shape, disguised in _disguises(object_id).items():
                with self.subTest(width=width, shape=shape):
                    payload = named_payload()
                    _set_handle(payload, disguised)
                    self.assert_object_id_not_accepted(payload)

    def test_host_cannot_carry_an_embedded_object_id(self) -> None:
        # Hosts must already be lowercase, so only embedded lowercase ids are
        # reachable. A 64-character id does not fit in a DNS label.
        for shape, host in (
            ("leading-letter", "x" + OBJECT_ID_40),
            ("trailing-letter", OBJECT_ID_40 + "y"),
            ("interior-letters", "zz" + OBJECT_ID_40 + "qq"),
            ("dotted-suffix", "x" + OBJECT_ID_40 + ".example"),
        ):
            with self.subTest(shape=shape):
                payload = named_payload()
                _set_host(payload, host)
                self.assert_object_id_not_accepted(payload)

    def test_unicode_escaped_object_id_in_raw_payload_is_not_accepted(self) -> None:
        payload = named_payload()
        disguised = OBJECT_ID_40.upper()
        _set_project_id(payload, disguised)
        raw = json.dumps(payload, ensure_ascii=False)
        escaped = "".join(f"\\u{ord(character):04x}" for character in disguised)
        self.assertIn(disguised, raw)
        raw = raw.replace(disguised, escaped)
        self.assertNotIn(disguised, raw)
        result = self.intake(raw)
        digest_hex = str(payload["transformation_spec_digest"]).split(":", 1)[-1]
        leaks = [
            object_id
            for view in self.published_views()
            for object_id in _object_ids_outside_digest(view, digest_hex)
        ]
        self.assertFalse(
            result.returncode == 0 and bool(leaks),
            "intake accepted a raw payload whose parsed text still contains "
            f"a git object id: {leaks}\n{result.stdout}{result.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
