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
            self.assertTrue(releases.matches({"assets": assets}, directory))
            self.assertFalse(releases.matches({"assets": assets[:-1]}, directory))
            assets[-1]["digest"] = None
            self.assertFalse(releases.matches({"assets": assets}, directory))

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

    def test_publication_stamps_earliest_authorized_use_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            generation = "a" * 64
            directory = Path(directory) / generation
            directory.mkdir()
            manifest = {"generation": generation, "assets": {
                name: {"build_epoch": int((NOW - timedelta(days=age)).timestamp())}
                for name, age in zip(releases.ASSETS[:3], [7, 1, 3])
            }}
            (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with patch.object(releases, "gh") as gh:
                releases.publish("org/repo", [], directory, "commit", NOW)
            args = gh.call_args.args
            notes = args[args.index("--notes") + 1]
            self.assertIn("GeoLite Data created by MaxMind", notes)
            self.assertIn("blob/commit/SOURCES.md", notes)
            self.assertEqual(releases.use_until({"body": notes}), NOW + timedelta(days=23))


if __name__ == "__main__":
    unittest.main()
