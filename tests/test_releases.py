"""Offline checks for publication and retention. No GitHub calls."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import releases  # noqa: E402


NOW = datetime(2026, 12, 8, tzinfo=timezone.utc)


def managed(character, age, until, *, complete=True, draft=False):
    tag = "geoip-" + character * 64
    return {
        "name": tag,
        "tag_name": tag,
        "draft": draft,
        "published_at": None if draft else (NOW - timedelta(days=age)).strftime(releases.UTC_FORMAT),
        "body": "" if until is None else releases.USE_UNTIL + until.strftime(releases.UTC_FORMAT),
        "assets": [
            dict(name=name, state="uploaded", digest="sha256:" + "a" * 64)
            for name in releases.ASSETS
        ] if complete else [],
    }


class Releases(unittest.TestCase):
    def test_retention_with_no_successful_build(self):
        until = NOW + timedelta(days=3)
        old = managed("a", 22, until)
        newer = managed("b", 20, until)
        unmanaged = dict(old, name="unmanaged", tag_name="unmanaged")
        self.assertEqual(releases.retirement([newer, old, unmanaged], NOW), ([old["tag_name"]], []))

    def test_last_usable_release_outlives_ordinary_retention(self):
        until = NOW + timedelta(days=3)
        old = managed("a", 22, until)
        last = managed("b", 21, until)
        draft = managed("c", 1, until, draft=True)
        incomplete = managed("d", 1, until, complete=False)
        ambiguous = managed("e", 1, None)
        self.assertEqual(releases.retirement([old, last, draft, incomplete, ambiguous], NOW),
                         ([old["tag_name"]], [ambiguous["tag_name"]]))
        self.assertEqual(releases.retirement([last], NOW), ([], []))

    def test_retention_prefers_eligible_immutable_generation_and_keeps_its_tag(self):
        until = NOW + timedelta(days=3)
        trusted = dict(managed("a", 24, until), immutable=True, author={"login": "github-actions[bot]"})
        mutable = managed("b", 22, until)
        newer = dict(managed("c", 21, until), immutable=True, author={"login": "maintainer"})
        self.assertEqual(releases.retirement([trusted, mutable, newer], NOW),
                         ([mutable["tag_name"], newer["tag_name"]], []))
        expired = dict(trusted, body=releases.USE_UNTIL + NOW.strftime(releases.UTC_FORMAT))
        with patch.object(releases, "gh") as gh:
            self.assertTrue(releases.retire("org/repo", [expired], NOW))
        gh.assert_called_once_with("release", "delete", expired["tag_name"], "--repo", "org/repo", "--yes")

    def test_deadline_withdraws_even_the_last_release_and_draft(self):
        # The lead time covers the next scheduled sweep.
        due = NOW + timedelta(hours=24)
        last = managed("a", 9, due)
        draft = managed("b", 0, NOW, draft=True)
        self.assertEqual(releases.retirement([last, draft], NOW),
                         ([last["tag_name"], draft["tag_name"]], []))

    def test_retirement_continues_after_a_failed_draft_deletion(self):
        draft = managed("a", 0, NOW, draft=True)
        published = managed("b", 9, NOW)
        with patch.object(releases, "gh", side_effect=[subprocess.CalledProcessError(1, "gh"), ""]) as gh:
            with patch("sys.stderr"):
                self.assertFalse(releases.retire("org/repo", [draft, published], NOW))
        self.assertEqual(gh.call_args_list, [
            call("release", "delete", draft["tag_name"], "--repo", "org/repo", "--yes"),
            call("release", "delete", published["tag_name"], "--repo", "org/repo", "--yes", "--cleanup-tag"),
        ])

    def test_existing_release_requires_all_digests(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            assets = []
            for name in releases.ASSETS:
                data = name.encode()
                (directory / name).write_bytes(data)
                assets.append(dict(name=name, state="uploaded", digest="sha256:" + hashlib.sha256(data).hexdigest()))
            expected = releases.local_digests(directory)
            self.assertEqual(releases.asset_inventory({"assets": assets}), expected)
            self.assertEqual(releases.asset_inventory({"assets": assets[:-1]}), {})
            assets[-1]["digest"] = None
            self.assertEqual(releases.asset_inventory({"assets": assets}), {})

    def test_outdated_edition_blocks_publication_before_github_request(self):
        with tempfile.TemporaryDirectory() as directory:
            generation = "a" * 64
            directory = Path(directory) / generation
            directory.mkdir()
            manifest = {"generation": generation, "assets": {
                name: {"build_epoch": int((NOW - timedelta(days=8)).timestamp())}
                for name in releases.ASSETS[:3]
            }}
            (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with patch.object(releases, "gh") as gh, self.assertRaisesRegex(SystemExit, "freshness"):
                releases.publish("org/repo", [], directory, "commit", NOW)
            gh.assert_not_called()

    def test_draft_upload_is_verified_before_immutable_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            generation = "a" * 64
            directory = Path(directory) / generation
            directory.mkdir()
            manifest = {"generation": generation, "assets": {
                name: {"build_epoch": int((NOW - timedelta(days=age)).timestamp())}
                for name, age in zip(releases.ASSETS[:3], [7, 1, 3])
            }}
            (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            for name in releases.ASSETS[:-1]:
                (directory / name).write_text(name, encoding="utf-8")
            deadline = NOW + timedelta(days=23)
            draft = dict(managed("a", 0, deadline, complete=False, draft=True), id=1,
                         author={"login": "github-actions[bot]"}, target_commitish="commit")
            complete = dict(draft, assets=[dict(name=name, state="uploaded", digest=digest)
                                           for name, digest in releases.local_digests(directory).items()])
            published = dict(complete, draft=False, immutable=True)
            tag_path = f"repos/org/repo/git/matching-refs/tags/{draft['tag_name']}"
            tag_ref = json.dumps([{"ref": f"refs/tags/{draft['tag_name']}",
                                  "object": {"type": "commit", "sha": "commit"}}])
            responses = ["[]", json.dumps(draft), *([""] * len(releases.ASSETS)),
                         json.dumps(complete), "[]", json.dumps(published), tag_ref, ""]
            with patch.object(releases, "gh", side_effect=responses) as gh:
                releases.publish("org/repo", [], directory, "commit", NOW)
            stages = gh.call_args_list
            notes = next(value.removeprefix("body=") for value in stages[1].args if value.startswith("body="))
            self.assertIn("GeoLite Data created by MaxMind", notes)
            self.assertIn("blob/commit/SOURCES.md", notes)
            self.assertEqual(releases.use_until({"body": notes}), deadline)
            self.assertEqual(stages[2:8], [
                call("api", "--method", "POST", f"https://uploads.github.com/repos/org/repo/releases/1/assets?name={name}",
                     "--input", str(directory / name), "-H", "Content-Type: application/octet-stream")
                for name in releases.ASSETS
            ])
            self.assertEqual(stages[8:], [
                call("api", "repos/org/repo/releases/1"), call("api", tag_path),
                call("api", "--method", "PATCH", "repos/org/repo/releases/1", "-F", "draft=false", "-f", "make_latest=false"),
                call("api", tag_path), call("api", "--method", "PATCH", "repos/org/repo/releases/1", "-f", "make_latest=true"),
            ])

            with patch.object(releases, "gh") as gh:
                releases.publish("org/repo", [published], directory, "commit", NOW)
            gh.assert_not_called()

            partial = dict(complete, assets=complete["assets"][:-1])
            with patch.object(releases, "gh", side_effect=["", json.dumps(partial)]) as gh:
                with self.assertRaisesRegex(SystemExit, "complete verified"):
                    releases.publish("org/repo", [partial], directory, "commit", NOW)
            self.assertEqual(gh.call_args_list, [
                call("api", "--method", "POST", "https://uploads.github.com/repos/org/repo/releases/1/assets?name=manifest.json",
                     "--input", str(directory / "manifest.json"), "-H", "Content-Type: application/octet-stream"),
                call("api", "repos/org/repo/releases/1"),
            ])

            with patch.object(releases, "gh", return_value=tag_ref) as gh:
                with self.assertRaisesRegex(SystemExit, "already exists"):
                    releases.publish("org/repo", [], directory, "commit", NOW)
            gh.assert_called_once_with("api", tag_path)

            with patch.object(releases, "gh", side_effect=[json.dumps(complete), "[]",
                              json.dumps(dict(published, immutable=False)), tag_ref, ""]) as gh:
                with self.assertRaisesRegex(SystemExit, "failed immutable"):
                    releases.publish("org/repo", [complete], directory, "commit", NOW)
            self.assertEqual(gh.call_args, call("api", "--method", "DELETE", "repos/org/repo/releases/1"))


if __name__ == "__main__":
    unittest.main()
