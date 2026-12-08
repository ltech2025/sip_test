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

For an offline build, supply `GeoLite2-Country.mmdb`, `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` in the input directory and run `build` directly. Pass a source configuration file as the last argument to `acquire` and `build` to opt in to permitted supplementary feeds. [Dataset sources and authorization](SOURCES.md) documents each source and its fixed local filename.

`build` writes diagnostics to standard error and prints a 64-character generation identity to standard output. It validates an export in private staging and renames the directory within the export root. The initial directory permissions are owner-only on Unix and inherited from the operator-controlled parent ACL on Windows. Input directories and export parents must be trusted against concurrent modification, and must stay on a local protected filesystem throughout the operation. After a forced stop, review and clear only the abandoned `.geoip-build-*` or `.geoip-download-*` directory once its owner has exited. The public generation path contains a complete export.

## Export v1

| Asset | Contents |
| --- | --- |
| `GeoLite2-Country.mmdb` | Official Country edition |
| `GeoLite2-City.mmdb` | Official City edition |
| `GeoLite2-ASN.mmdb` | Official ASN edition and authoritative prefix map |
| `STREAMERA-Network-ISP.mmdb` | Generated `STREAMERA-Network-ISP-v1` type with ASN, ISP label, evidence and source per record. The MMDB tree gives the matched network. |
| `streamera-asn-catalog.v1.json` | Sorted ASN rows with field-level provenance and disjoint IPv4/IPv6 coverage |
| `manifest.json` | Profile and format version, ordered asset kinds and SHA-256 digests, byte lengths, MMDB build epochs and declared source authorization references |

The ID hashes the fixed v1 JSON encoding of the profile and the ordered asset inventory. It excludes build wall time, the workspace path and source authorization declarations. Changing the authorization of an identical inventory requires a fresh export root and explicit re-verification. An existing release with the same ID and different bytes in its manifest is a conflict. The shared validator checks the exact file inventory, bounded sizes and digests before MMDB decoding, source and schema compatibility, ASN catalogue coverage and labelable ISP coverage.

The builder inherits label evidence from the effective ASN prefix, taking a verified ISP overlay first, then a RIPE AS name mapped as enriched organization, then a PeeringDB organization, then GeoLite2 AS Organization. A narrower verified overlay wins over its enclosing one. A missing GeoLite2 name can use a name from another prefix of the same ASN, with the lexicographically first normalized name as the deterministic choice. If the ASN cannot supply a name and there is no enrichment, the prefix has no ISP label. The catalogue uses the same deterministic organization choice, delegated registration country before RIPE AS-name country, PeeringDB domain before authorized WHOIS domains and PeeringDB network type as descriptive ASN evidence. Fixed ties and conflicts are documented in [Dataset sources](SOURCES.md).

`verify <generation-dir> customers` and `verify <generation-dir> public` additionally check the declared distribution scope for every included source. These are format and declaration checks. The operator's authorization record and, for future runtime ingestion, the trusted publication channel establish permission and origin. Keep production datasets out of Git.

## GitHub Actions

The workflow runs daily at 04:23 UTC and supports manual dispatch. The tests and build use GitHub-hosted `ubuntu-24.04` runners and Rust 1.100.0. Repository Actions policy must allow the pinned `actions/checkout` action. Configure the `geoip-release` and `geoip-retention` environments for the default branch. Apply the repository's required protections before enabling data access or publication.

| Configuration | Where to set it | Purpose |
| --- | --- | --- |
| `MAXMIND_ACCOUNT_ID` | `geoip-release` environment secret | Authorized MaxMind account for upstream acquisition |
| `MAXMIND_LICENSE_KEY` | `geoip-release` environment secret | Authorized MaxMind license key for upstream acquisition |
| `GEOIP_ACQUIRE_ENABLED` | Actions repository variable | Set to `true` to enable authenticated acquisition on the default branch |
| `GEOIP_PUBLICATION_ENABLED` | Actions repository variable | Set to `true` only after public redistribution is authorized |
| `GEOIP_RETENTION_ENABLED` | Actions repository variable | Set to `true` before scheduled publication to enable the independent retirement job |
| `GEOIP_PUBLIC_USE_UNTIL` | Optional Actions repository variable | An earlier applicable public use deadline in UTC (`YYYY-MM-DDTHH:MM:SSZ`) |

The qualification job uses `contents: read`. The dataset and retirement jobs use the built-in `GITHUB_TOKEN` with job-scoped `contents: write` to manage release assets when enabled. Keep the repository's default token permissions read-only and add the MaxMind values as environment secrets. The workflow needs no additional API secret.

Keep acquisition and publication disabled until the repository has the relevant authorization. For public distribution, record verified rights for the three GeoLite2 editions, every enabled supplementary input and their derivatives. Add a `geoip-sources.json` with opaque authorization references and `public` distribution scope for GeoLite2 and each enabled source. Keep credentials and the underlying approval records outside Git. The included example enables no supplemental sources and grants no public distribution. A manual run also requires selecting publication. Scheduled runs publish only a complete, current generation that passes the public export check. Same-tag releases are compared against the exact asset names and GitHub SHA-256 digests. Investigate interrupted drafts and digest conflicts before retrying. [Dataset authorization and attribution](SOURCES.md)

The scheduled job operates on the dedicated managed tag namespace independently of the build. The 21-day threshold removes older releases while retaining the newest complete, usable release. Publication requires all three upstream editions to be at most seven days old. It records a conservative use deadline of 30 days after the oldest included GeoLite2 build date, capped by an earlier applicable dataset deadline. Set the earliest applicable repository-wide cutoff under `GEOIP_PUBLIC_USE_UNTIL` in UTC (`YYYY-MM-DDTHH:MM:SSZ`). Keep a tightened cutoff in force until the affected releases have been withdrawn.

Retirement withdraws releases whose deadline falls within the next day, including the last release and drafts with data. Monitor the scheduled runs and resolve failures or missing deadlines. A workflow delay, supersession, licence revocation or a shorter applicable term can require manual withdrawal and removal of affected copies before the next sweep. Working inputs and staging are removed from the build runner. A private repository still requires rights to distribute to its recipients.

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
