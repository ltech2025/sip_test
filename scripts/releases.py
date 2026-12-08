"""Manage releases in the dedicated STREAMERA GeoIP repository."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


ASSETS = (
    "GeoLite2-Country.mmdb",
    "GeoLite2-City.mmdb",
    "GeoLite2-ASN.mmdb",
    "STREAMERA-Network-ISP.mmdb",
    "streamera-asn-catalog.v1.json",
    "manifest.json",
)
TAG = re.compile(r"geoip-[0-9a-f]{64}")
ASSET_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MAX_UPSTREAM_AGE = timedelta(days=7)
RETENTION = timedelta(days=21)
MAX_GEOLITE_USE_AGE = timedelta(days=30)
RETIREMENT_LEAD = timedelta(days=1)
USE_UNTIL = "STREAMERA-GeoIP-Use-Until: "
UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True)


def upstream_current(manifest, now):
    return all(
        timedelta() <= now - timestamp <= MAX_UPSTREAM_AGE
        for timestamp in upstream_build_dates(manifest)
    )


def upstream_build_dates(manifest):
    return [
        datetime.fromtimestamp(manifest["assets"][name]["build_epoch"], tz=timezone.utc)
        for name in ASSETS[:3]
    ]


def parse_utc(value):
    return datetime.strptime(value, UTC_FORMAT).replace(tzinfo=timezone.utc)


def use_until(release):
    fields = [line.removeprefix(USE_UNTIL) for line in (release.get("body") or "").splitlines()
              if line.startswith(USE_UNTIL)]
    if len(fields) != 1:
        return None
    try:
        return parse_utc(fields[0])
    except ValueError:
        return None


def asset_inventory(release):
    assets = release.get("assets", [])
    if len(assets) != len(ASSETS):
        return {}
    inventory = {
        item["name"]: item["digest"]
        for item in assets
        if item.get("state") == "uploaded" and ASSET_DIGEST.fullmatch(item.get("digest") or "")
    }
    return inventory if inventory.keys() == set(ASSETS) else {}


def matches(release, directory):
    expected = {}
    for name in ASSETS:
        digest = hashlib.sha256()
        with (directory / name).open("rb") as asset:
            for chunk in iter(lambda: asset.read(1024 * 1024), b""):
                digest.update(chunk)
        expected[name] = "sha256:" + digest.hexdigest()
    return asset_inventory(release) == expected


def retirement(releases, now, source_limit=None):
    cutoff = now - RETENTION
    expiry_cutoff = now + RETIREMENT_LEAD
    candidates = []
    withdraw = []
    missing_deadlines = []
    for release in releases:
        tag = release.get("tag_name", "")
        if not TAG.fullmatch(tag) or release.get("name") != tag:
            continue
        deadline = use_until(release)
        if source_limit is not None and source_limit <= expiry_cutoff:
            withdraw.append(tag)
            continue
        if deadline is None:
            missing_deadlines.append(tag)
            continue
        if deadline <= expiry_cutoff:
            withdraw.append(tag)
            continue
        published = release.get("published_at")
        if not release["draft"] and not release.get("prerelease") and published:
            candidates.append((parse_utc(published), tag, bool(asset_inventory(release))))
    usable = [(published, tag) for published, tag, complete in candidates if complete]
    if usable:
        _, protected = max(usable)
        withdraw.extend(tag for published, tag, _ in candidates if published <= cutoff and tag != protected)
    return withdraw, missing_deadlines


def publish(repo, releases, directory, commit, now, source_limit=None):
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    tag = "geoip-" + manifest["generation"]
    if not TAG.fullmatch(tag) or directory.name != manifest["generation"]:
        raise SystemExit("Invalid generation identity.")
    if not upstream_current(manifest, now):
        raise SystemExit("A required upstream edition is outside the publication freshness window.")
    max_geolite_deadline = min(upstream_build_dates(manifest)) + MAX_GEOLITE_USE_AGE
    deadline = min(max_geolite_deadline, source_limit) if source_limit is not None else max_geolite_deadline
    if deadline <= now + RETIREMENT_LEAD:
        raise SystemExit("The data use deadline leaves no safe window for scheduled retirement.")
    current = next((release for release in releases if release["tag_name"] == tag), None)
    if current:
        if current["draft"] or not matches(current, directory):
            raise SystemExit("Existing release inventory differs or is still a draft.")
        existing_limit = use_until(current)
        if existing_limit is None or not now + RETIREMENT_LEAD < existing_limit <= max_geolite_deadline:
            raise SystemExit("Existing release has no valid data use deadline.")
        print(f"Generation {tag} already has the complete validated inventory.")
        return
    notes = f"See manifest.json and the repository dataset attribution.\n\n{USE_UNTIL}{deadline.strftime(UTC_FORMAT)}"
    gh("release", "create", tag, "--repo", repo, "--target", commit, "--title", tag,
       "--notes", notes, "--latest",
       *(str(directory / name) for name in ASSETS))


def retire(repo, releases, now, source_limit=None):
    tags, missing_deadlines = retirement(releases, now, source_limit)
    drafts = {release["tag_name"] for release in releases if release["draft"]}
    failed = []
    for tag in tags:
        cleanup = () if tag in drafts else ("--cleanup-tag",)
        try:
            gh("release", "delete", tag, "--repo", repo, "--yes", *cleanup)
        except subprocess.CalledProcessError:
            failed.append(tag)
            print(f"Could not withdraw managed release {tag}.", file=sys.stderr)
    for tag in missing_deadlines:
        print(f"Managed release {tag} has no valid data use deadline.", file=sys.stderr)
    return not (failed or missing_deadlines)


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("publish").add_argument("verified_directory", type=Path)
    sub.add_parser("retire")
    args = parser.parse_args()
    repo = os.environ["GITHUB_REPOSITORY"]
    configured_limit = os.environ.get("GEOIP_PUBLIC_USE_UNTIL")
    invalid_limit = False
    try:
        source_limit = parse_utc(configured_limit) if configured_limit else None
    except ValueError:
        message = "GEOIP_PUBLIC_USE_UNTIL must be a UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)."
        if args.action == "publish":
            raise SystemExit(message) from None
        print(message, file=sys.stderr)
        source_limit = None
        invalid_limit = True
    pages = json.loads(gh("api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100"))
    releases = [release for page in pages for release in page]
    now = datetime.now(timezone.utc)
    if args.action == "publish":
        publish(repo, releases, args.verified_directory, os.environ["GITHUB_SHA"], now, source_limit)
    else:
        clean = retire(repo, releases, now, source_limit)
        if invalid_limit or not clean:
            raise SystemExit("Resolve the reported retention errors.")


if __name__ == "__main__":
    main()
