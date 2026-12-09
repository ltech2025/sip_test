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
from urllib.parse import urlencode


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


def uploaded_assets(release):
    assets = release.get("assets", [])
    inventory = {
        item["name"]: item["digest"]
        for item in assets
        if item.get("name") in ASSETS and item.get("state") == "uploaded"
        and ASSET_DIGEST.fullmatch(item.get("digest") or "")
    }
    if len(inventory) != len(assets):
        raise ValueError("Unexpected, duplicate or unverified release assets.")
    return inventory


def asset_inventory(release):
    try:
        inventory = uploaded_assets(release)
    except ValueError:
        return {}
    return inventory if inventory.keys() == set(ASSETS) else {}


def local_digests(directory):
    expected = {}
    for name in ASSETS:
        digest = hashlib.sha256()
        with (directory / name).open("rb") as asset:
            for chunk in iter(lambda: asset.read(1024 * 1024), b""):
                digest.update(chunk)
        expected[name] = "sha256:" + digest.hexdigest()
    return expected


def immutable_actions_release(release):
    return release.get("immutable") is True and release.get("author", {}).get("login") == "github-actions[bot]"


def exact_tag_ref(repo, tag):
    refs = json.loads(gh("api", f"repos/{repo}/git/matching-refs/tags/{tag}"))
    return next((item["object"] for item in refs if item["ref"] == f"refs/tags/{tag}"), None)


def release_identity(release, tag, commit, deadline):
    return (release["tag_name"] == tag and release["name"] == tag and release["target_commitish"] == commit
            and not release.get("prerelease") and release.get("author", {}).get("login") == "github-actions[bot]"
            and use_until(release) == deadline)


def retirement(releases, now):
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
        if deadline is None:
            missing_deadlines.append(tag)
            continue
        if deadline <= expiry_cutoff:
            withdraw.append(tag)
            continue
        published = release.get("published_at")
        if not release["draft"] and not release.get("prerelease") and published:
            candidates.append((immutable_actions_release(release), parse_utc(published), tag,
                               bool(asset_inventory(release))))
    usable = [(immutable, published, tag) for immutable, published, tag, complete in candidates if complete]
    if usable:
        _, _, protected = max(usable)
        withdraw.extend(tag for _, published, tag, _ in candidates if published <= cutoff and tag != protected)
    return withdraw, missing_deadlines


def publish(repo, releases, directory, commit, now):
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    tag = "geoip-" + manifest["generation"]
    if not TAG.fullmatch(tag) or directory.name != manifest["generation"]:
        raise SystemExit("Invalid generation identity.")
    if not upstream_current(manifest, now):
        raise SystemExit("A required upstream edition is outside the publication freshness window.")
    deadline = min(upstream_build_dates(manifest)) + MAX_GEOLITE_USE_AGE
    current = next((release for release in releases if release["tag_name"] == tag), None)
    expected = local_digests(directory)
    if current and not current["draft"]:
        if current.get("prerelease") or asset_inventory(current) != expected:
            raise SystemExit("Existing published release does not match the complete dataset.")
        existing_limit = use_until(current)
        if existing_limit is None or not now + RETIREMENT_LEAD < existing_limit <= deadline:
            raise SystemExit("Existing release has no valid data use deadline.")
        status = "immutable Actions release" if immutable_actions_release(current) else "existing release outside unattended policy"
        print(f"Generation {tag} is unchanged ({status}).")
        return
    notes = (
        "This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com.\n\n"
        "The Country, City and ASN databases are unchanged. The ISP database and ASN catalogue "
        "are derived from GeoLite2 ASN. See the [data terms and attribution]"
        f"(https://github.com/{repo}/blob/{commit}/SOURCES.md) and the source digests in manifest.json.\n\n"
        f"{USE_UNTIL}{deadline.strftime(UTC_FORMAT)}"
    )
    if current is None:
        if exact_tag_ref(repo, tag) is not None:
            raise SystemExit("Generation tag already exists without a release. Preserve the tag and wait for new data.")
        current = json.loads(gh("api", "--method", "POST", f"repos/{repo}/releases",
                                "-f", f"tag_name={tag}", "-f", f"target_commitish={commit}",
                                "-f", f"name={tag}", "-f", f"body={notes}", "-F", "draft=true"))
    release_path = f"repos/{repo}/releases/{current['id']}"
    if not current["draft"] or not release_identity(current, tag, commit, deadline):
        raise SystemExit("Draft identity or permitted-use deadline differs from the validated generation.")
    inventory = uploaded_assets(current)
    if any(expected[name] != digest for name, digest in inventory.items()):
        raise SystemExit("Existing draft asset differs. Preserve the draft for review.")
    for name in ASSETS:
        if name not in inventory:
            upload = f"https://uploads.github.com/{release_path}/assets?{urlencode({'name': name})}"
            gh("api", "--method", "POST", upload, "--input", str(directory / name),
               "-H", "Content-Type: application/octet-stream")
    draft = json.loads(gh("api", release_path))
    if not draft["draft"] or not release_identity(draft, tag, commit, deadline) or asset_inventory(draft) != expected:
        raise SystemExit("Draft lacks the complete verified asset inventory.")
    target = exact_tag_ref(repo, tag)
    if target is not None and (target.get("type"), target.get("sha")) != ("commit", commit):
        raise SystemExit("Generation tag points to a different commit. Preserve the draft for review.")
    published = json.loads(gh("api", "--method", "PATCH", release_path,
                              "-F", "draft=false", "-f", "make_latest=false"))
    target = exact_tag_ref(repo, tag) or {}
    if (published["draft"] or not release_identity(published, tag, commit, deadline)
            or not immutable_actions_release(published) or asset_inventory(published) != expected
            or (target.get("type"), target.get("sha")) != ("commit", commit)):
        if not published["draft"] and published["id"] == current["id"]:
            gh("api", "--method", "DELETE", release_path)
        raise SystemExit("Published release failed immutable Actions identity or asset verification.")
    gh("api", "--method", "PATCH", release_path, "-f", "make_latest=true")
    print(f"Published immutable Actions release {tag} with six verified assets.")


def retire(repo, releases, now):
    tags, missing_deadlines = retirement(releases, now)
    preserve_tags = {release["tag_name"] for release in releases if release["draft"] or release.get("immutable")}
    failed = []
    for tag in tags:
        cleanup = () if tag in preserve_tags else ("--cleanup-tag",)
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
    pages = json.loads(gh("api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100"))
    releases = [release for page in pages for release in page]
    now = datetime.now(timezone.utc)
    if args.action == "publish":
        publish(repo, releases, args.verified_directory, os.environ["GITHUB_SHA"], now)
    elif not retire(repo, releases, now):
        raise SystemExit("Resolve the reported retention errors.")


if __name__ == "__main__":
    main()
