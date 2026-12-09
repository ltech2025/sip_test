# STREAMERA GeoIP

Build a STREAMERA Network Intelligence generation with the official MaxMind GeoLite2 Country, City and ASN files. The builder preserves those files and generates a dual-stack ISP MMDB and ASN catalogue from the GeoLite2 ASN network tree. The independent [format library](format/) owns the export schema and validator.

Run the commands from this directory or the root of the standalone repository. Use Rust 1.100 and the checked-in lockfile.

## Build and verify

Use a private working directory. The example below keeps inputs and exports in the ignored `.geoip-work/` directory.

```sh
mkdir -p .geoip-work/exports
cargo build --locked --release
target/release/streamera-geoip-builder acquire .geoip-work/inputs
generation=$(target/release/streamera-geoip-builder build .geoip-work/inputs .geoip-work/exports)
target/release/streamera-geoip-builder verify ".geoip-work/exports/$generation"
```

On Windows use the same executable with the `.exe` suffix. `acquire` reads `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` from its process environment. Use the authorized account and inject credentials using the environment of the invoking process. The input destination must be new and its parent must already exist. The builder gets the provider-supplied `tar.gz.sha256` from the authenticated MaxMind download endpoint over HTTPS. It follows one redirect to the documented MaxMind object-storage host, without copying the Basic authorization header. The checksum verifies the compressed archive before the builder extracts the one expected regular MMDB member. The export manifest uses independently computed local SHA-256 checksums of the extracted and generated assets. [MaxMind acquisition guidance](https://support.maxmind.com/knowledge-base/articles/download-and-update-maxmind-databases)

For an offline build, supply `GeoLite2-Country.mmdb`, `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` in the input directory and run `build` directly. The default internal build uses APNIC and AFRINIC delegated statistics when available. `acquire` fetches them automatically. The builder warns and continues if an optional feed is missing or invalid.

Use `--public` with both `acquire` and `build` for a release candidate once the intended distribution is covered by the applicable terms. The public profile uses only GeoLite2. `build --local-enrichment` is available as a final flag after the two directories for operators with permitted local snapshots. See the [source policy and input filenames](SOURCES.md).

`build` writes diagnostics to standard error and prints a 64-character generation identity to standard output. It validates an export in private staging and renames the directory within the export root. The initial directory permissions are owner-only on Unix and inherited from the operator-controlled parent ACL on Windows. Input directories and export parents must be trusted against concurrent modification, and must stay on a local protected filesystem throughout the operation. After a forced stop, review and clear only the abandoned `.geoip-build-*` or `.geoip-download-*` directory once its owner has exited. The public generation path contains a complete export.

## Export v1

| Asset | Contents |
| --- | --- |
| `GeoLite2-Country.mmdb` | Official Country edition |
| `GeoLite2-City.mmdb` | Official City edition |
| `GeoLite2-ASN.mmdb` | Official ASN edition and authoritative prefix map |
| `STREAMERA-Network-ISP.mmdb` | Generated `STREAMERA-Network-ISP-v1` type with ASN, ISP label, evidence and source per record. The MMDB tree gives the matched network. |
| `streamera-asn-catalog.v1.json` | Sorted ASN rows with field-level provenance and disjoint IPv4/IPv6 coverage |
| `manifest.json` | Profile and format version, ordered asset kinds and SHA-256 digests, byte lengths, MMDB build epochs and source policy identifiers, source scopes and input digests |

The ID hashes the fixed v1 JSON encoding of the profile and the ordered asset inventory. It excludes build wall time, the workspace path and source policy declarations. Use a fresh export root when building an identical inventory with a different source policy. An existing release with the same ID and different bytes in its manifest is a conflict. The shared validator checks the exact file inventory, bounded sizes and digests before MMDB decoding, source and schema compatibility, ASN catalogue coverage and labelable ISP coverage.

The builder inherits label evidence from the effective ASN prefix. When permitted local snapshots are supplied, it takes a verified ISP overlay first, then a RIPE AS name mapped as enriched organization, then a PeeringDB organization, then GeoLite2 AS Organization. A narrower verified overlay wins over its enclosing one. A missing GeoLite2 name can use a name from another prefix of the same ASN, with the lexicographically first normalized name as the deterministic choice. If the ASN cannot supply a name and there is no enrichment, the prefix has no ISP label. The catalogue uses the same deterministic organization choice, delegated registration country before RIPE AS-name country, PeeringDB domain before authorized WHOIS domains and PeeringDB network type as descriptive ASN evidence. Fixed ties and conflicts are documented in [Dataset sources](SOURCES.md).

`verify <generation-dir> public` requires the GeoLite2-only public policy in addition to complete format and integrity validation. The `customers` scope still checks the declared scope of existing manifests. Source policy identifiers record the builder's declared basis for processing. Follow the applicable terms before distributing an export and use a trusted publication channel to establish origin. Keep production datasets out of Git.

## GitHub Actions

The workflow runs daily at 04:23 UTC and supports manual dispatch. The tests and build use GitHub-hosted `ubuntu-24.04` runners and Rust 1.100.0. Repository Actions policy must allow the pinned `actions/checkout` action. Use the `geoip-release` environment for the two MaxMind secrets. Set the three flags as repository variables under **Settings > Secrets and variables > Actions > Variables**. The publication decision runs before the dataset job enters `geoip-release`, so copies of these variables in that environment have no effect on the decision.

| Configuration | Where to set it | Purpose |
| --- | --- | --- |
| `MAXMIND_ACCOUNT_ID` | `geoip-release` environment secret | Authorized MaxMind account for upstream acquisition |
| `MAXMIND_LICENSE_KEY` | `geoip-release` environment secret | Authorized MaxMind license key for upstream acquisition |
| `GEOIP_ACQUIRE_ENABLED` | Actions repository variable | Set to `true` to enable authenticated acquisition on the default branch |
| `GEOIP_PUBLICATION_ENABLED` | Actions repository variable | Set to `true` only after public redistribution is authorized |
| `GEOIP_RETENTION_ENABLED` | Actions repository variable | Set to `true` before scheduled publication to enable the independent retirement job |

The qualification job uses `contents: read`. The dataset and retirement jobs use the built-in `GITHUB_TOKEN` with job-scoped `contents: write` to manage release assets when enabled. Keep the repository's default token permissions read-only and add the MaxMind values as environment secrets. The workflow needs no additional API secret.

To qualify with real data, set `GEOIP_ACQUIRE_ENABLED=true` and `GEOIP_PUBLICATION_ENABLED=false`, then dispatch **Build STREAMERA GeoIP** on `main` with **publish** cleared. The run acquires, builds, and validates the dataset in private runner storage and deletes the working copies. A required GeoLite2 acquisition or validation failure stops the release path.

To enable automatic releases, confirm that the [MaxMind terms](SOURCES.md#maxmind) applicable to the account cover the six downloadable files, the intended recipients and the GitHub distribution channel. Enable [GitHub release immutability](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases) for the repository. Configure the two secrets, then set `GEOIP_ACQUIRE_ENABLED=true` and `GEOIP_RETENTION_ENABLED=true`. Set `GEOIP_PUBLICATION_ENABLED=true` after those conditions are met. The next daily run builds and publishes the GeoLite2-only profile when all checks pass. To publish on demand, dispatch on the default branch and select **publish**. The workflow records the manual input and publication decision, including the reason for a skip.

Publication verifies the six GitHub asset SHA-256 digests on a private draft before publishing it. It checks the immutable flag, Actions author and tag commit before making the release latest. GitHub also generates a release attestation. Verify its signature with `gh release verify`, and verify a local asset with `gh release verify-asset`. A retry can upload missing assets into the matching draft. Unexpected assets, including incomplete upload records, require draft review. An unchanged generation keeps its original release, tag and deadline. Releases published before enabling immutability keep their original status.

The retention job runs independently on the daily schedule even if a build fails or publication is disabled. The 21-day threshold removes older managed releases while keeping the newest usable immutable Actions release. Until one exists, it keeps the newest usable release. Publication requires the three upstream editions to be at most seven days old. Each release is stamped with a use deadline of 30 days after the oldest included GeoLite2 build date. The daily sweep withdraws releases due within one day, including the last release and drafts that hold data. Retirement preserves immutable tags. GitHub reserves an immutable tag name even if the tag is later deleted.

If more restrictive terms apply, leave publication disabled until the release policy meets those terms. If a deadline changes after publication, update the affected release deadline to the earlier date or withdraw the release immediately when required. Monitor scheduled retirement and remove copies when supersession, revocation or a missed run requires earlier withdrawal.

## Local qualification

```sh
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
python3 -B -m unittest discover -s tests -p 'test_releases.py'
```

The example `make_fixture <new-directory> <pairs>` generates one synthetic IPv4 and one synthetic IPv6 prefix per pair for a representative build and validation benchmark. It never contacts a provider. Document the measured profile, hardware, resource caps and fixture coverage with any reported timings.

The [third-party Rust notices](THIRD_PARTY_LICENSES.html) cover the locked native Windows and Linux builder graphs. Binary distributions should include the applicable dependency notices and the [Rust standard-library notices](RUST_STANDARD_LIBRARY_COPYRIGHT.html) for their toolchain and targets.

## Licensing

The STREAMERA GeoIP builder is licensed under the MIT License.

GeoLite2 databases are provided by MaxMind and are subject to [MaxMind's licensing terms](https://www.maxmind.com/en/geolite/eula). Ensure that any download, usage, or redistribution complies with the applicable license agreement.

This product includes GeoLite Data created by MaxMind, available from [https://www.maxmind.com](https://www.maxmind.com).

The MIT License applies to the original software, not to third-party datasets or their derivatives.
