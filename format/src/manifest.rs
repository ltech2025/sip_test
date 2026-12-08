use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use maxminddb::{WithinOptions, path};
use serde::{Deserialize, Serialize};

use crate::records::{CoverageCount, address_count};
use crate::{
    ASN_DB, CATALOG_FILE, CITY_DB, COUNTRY_DB, Catalog, Evidence, ISP_DB, ISP_TYPE, Isp,
    MAX_CATALOG, MAX_MMDB, MAX_NETWORKS, normalize_label, open_mmdb, prefix, read_file,
    require_directory, sha256, valid_country, valid_label,
};

pub const MANIFEST_FILE: &str = "manifest.json";
pub const MAX_MANIFEST: usize = 64 * 1024;
const PROFILE: &str = "streamera-geolite2-v1";
const MAX_CATALOG_ENTRIES: usize = 500_000;
const MMDB_ASSETS: [(&str, &str); 4] = [
    (COUNTRY_DB, "GeoLite2-Country"),
    (CITY_DB, "GeoLite2-City"),
    (ASN_DB, "GeoLite2-ASN"),
    (ISP_DB, ISP_TYPE),
];

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Geolite2Asn,
    RipeAsnames,
    RipeDelegated,
    ArinDelegated,
    ApnicDelegated,
    LacnicDelegated,
    AfrinicDelegated,
    Peeringdb,
    RipeWhois,
    ApnicWhois,
    AfrinicWhois,
    VerifiedIsp,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Distribution {
    Internal,
    Customers,
    Public,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceEvidence {
    pub sha256: String,
    /// A reference to the operator's authorization record, never the secret or agreement text.
    pub authorization: String,
    pub distribution: Distribution,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub kind: String,
    pub bytes: u64,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_epoch: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u16,
    pub profile: String,
    pub generation: String,
    pub assets: BTreeMap<String, Asset>,
    pub sources: BTreeMap<Source, SourceEvidence>,
}

impl Manifest {
    pub fn permits(&self, scope: Distribution) -> bool {
        self.sources
            .values()
            .all(|source| source.distribution >= scope)
    }
}

pub fn assemble_manifest(
    directory: &Path,
    sources: BTreeMap<Source, SourceEvidence>,
) -> Result<Manifest> {
    let assets = inspect(directory, &sources, None)?;
    Ok(Manifest {
        schema_version: 1,
        profile: PROFILE.to_owned(),
        generation: generation(&assets)?,
        assets,
        sources,
    })
}

pub fn verify_export(directory: &Path) -> Result<Manifest> {
    let contents = read_file(&directory.join(MANIFEST_FILE), MAX_MANIFEST)?;
    let manifest: Manifest = serde_json::from_slice(&contents).context("decode export manifest")?;
    ensure!(
        manifest.schema_version == 1 && manifest.profile == PROFILE,
        "unsupported export schema or profile"
    );
    // Reject unexpected files before inspecting the asset contents.
    let mut expected = BTreeSet::from([MANIFEST_FILE, CATALOG_FILE]);
    expected.extend(MMDB_ASSETS.map(|(name, _)| name));
    for entry in directory.read_dir()?.take(expected.len() + 1) {
        let name = entry?.file_name();
        ensure!(
            name.to_str().is_some_and(|name| expected.remove(name)),
            "unexpected export asset"
        );
    }
    ensure!(expected.is_empty(), "incomplete export");
    ensure!(manifest.assets.len() == 5, "unexpected manifest inventory");
    ensure!(
        manifest.generation == generation(&manifest.assets)?,
        "generation identity mismatch"
    );
    inspect(directory, &manifest.sources, Some(&manifest.assets))?;
    Ok(manifest)
}

fn generation(assets: &BTreeMap<String, Asset>) -> Result<String> {
    // Fixed v1 encoding includes ordered names, kinds, epochs, lengths and digests.
    Ok(sha256(&serde_json::to_vec(&(PROFILE, assets))?))
}

fn inspect(
    directory: &Path,
    sources: &BTreeMap<Source, SourceEvidence>,
    expected: Option<&BTreeMap<String, Asset>>,
) -> Result<BTreeMap<String, Asset>> {
    require_directory(directory)?;
    ensure!(
        sources.values().all(valid_source),
        "invalid source evidence"
    );
    let mut assets = BTreeMap::new();
    for (name, kind) in MMDB_ASSETS.into_iter().take(2) {
        let bytes =
            read_file(&directory.join(name), MAX_MMDB).with_context(|| format!("read {name}"))?;
        let mut item = validate_asset(name, kind, &bytes, expected)?;
        let reader = open_mmdb(&bytes, kind).with_context(|| format!("validate {name}"))?;
        validate_geography(&reader, name == CITY_DB)?;
        set_epoch(
            &mut item,
            reader.metadata().build_epoch,
            expected.and_then(|items| items.get(name)),
        )?;
        assets.insert(name.to_owned(), item);
    }
    let asn_bytes = read_file(&directory.join(ASN_DB), MAX_MMDB)?;
    let mut asn_asset = validate_asset(ASN_DB, "GeoLite2-ASN", &asn_bytes, expected)?;
    let asn = open_mmdb(&asn_bytes, "GeoLite2-ASN")?;
    set_epoch(
        &mut asn_asset,
        asn.metadata().build_epoch,
        expected.and_then(|items| items.get(ASN_DB)),
    )?;
    ensure!(
        sources
            .get(&Source::Geolite2Asn)
            .is_some_and(|source| source.sha256 == asn_asset.sha256),
        "missing or incompatible GeoLite2 provenance"
    );
    assets.insert(ASN_DB.to_owned(), asn_asset);

    let catalog_bytes = read_file(&directory.join(CATALOG_FILE), MAX_CATALOG)?;
    let catalog_asset = validate_asset(
        CATALOG_FILE,
        "streamera-asn-catalog-v1",
        &catalog_bytes,
        expected,
    )?;
    ensure!(
        expected
            .and_then(|items| items.get(CATALOG_FILE))
            .is_none_or(|item| item.build_epoch.is_none()),
        "unexpected catalogue epoch"
    );
    let catalog: Catalog =
        serde_json::from_slice(&catalog_bytes).context("decode ASN catalogue")?;
    let as_names = validate_catalog(&asn, &catalog, sources)?;
    assets.insert(CATALOG_FILE.to_owned(), catalog_asset);
    drop(catalog_bytes);

    let isp_bytes = read_file(&directory.join(ISP_DB), MAX_MMDB)?;
    let mut isp_asset = validate_asset(ISP_DB, ISP_TYPE, &isp_bytes, expected)?;
    let isp = open_mmdb(&isp_bytes, ISP_TYPE)?;
    ensure!(
        isp.metadata().build_epoch == asn.metadata().build_epoch,
        "ISP build epoch differs from its ASN input"
    );
    validate_isp(&asn, &isp, sources, &as_names, &catalog)?;
    set_epoch(
        &mut isp_asset,
        isp.metadata().build_epoch,
        expected.and_then(|items| items.get(ISP_DB)),
    )?;
    assets.insert(ISP_DB.to_owned(), isp_asset);
    Ok(assets)
}

fn validate_asset(
    name: &str,
    kind: &str,
    bytes: &[u8],
    expected: Option<&BTreeMap<String, Asset>>,
) -> Result<Asset> {
    let item = Asset {
        kind: kind.to_owned(),
        bytes: bytes.len() as u64,
        sha256: sha256(bytes),
        build_epoch: None,
    };
    if let Some(expected) = expected {
        ensure!(
            expected.get(name).is_some_and(|old| {
                old.kind == item.kind && old.bytes == item.bytes && old.sha256 == item.sha256
            }),
            "export asset digest, length or type mismatch for {name}"
        );
    }
    Ok(item)
}

fn set_epoch(item: &mut Asset, epoch: u64, expected: Option<&Asset>) -> Result<()> {
    ensure!(
        expected.is_none_or(|old| old.build_epoch == Some(epoch)),
        "MMDB build epoch mismatch"
    );
    item.build_epoch = Some(epoch);
    Ok(())
}

fn valid_source(source: &SourceEvidence) -> bool {
    source.sha256.len() == 64
        && source
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && (1..=128).contains(&source.authorization.len())
        && source
            .authorization
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./".contains(&byte))
}

fn validate_geography(reader: &maxminddb::Reader<&[u8]>, city: bool) -> Result<()> {
    let mut has_country = false;
    let mut has_city = false;
    for (i, found) in reader.networks(WithinOptions::default())?.enumerate() {
        ensure!(i < 8_000_000, "geography network limit exceeded");
        let found = found?;
        if let Some(code) = found.decode_path::<&str>(&path!["country", "iso_code"])? {
            ensure!(valid_country(code), "invalid geographic country code");
            has_country = true;
        }
        if city
            && found
                .decode_path::<u32>(&path!["city", "geoname_id"])?
                .is_some_and(|id| id > 0)
        {
            has_city = true;
        }
    }
    ensure!(has_country, "geography database has no country data");
    ensure!(!city || has_city, "City database has no city records");
    Ok(())
}

fn validate_catalog(
    asn: &maxminddb::Reader<&[u8]>,
    catalog: &Catalog,
    sources: &BTreeMap<Source, SourceEvidence>,
) -> Result<BTreeMap<u32, String>> {
    ensure!(
        catalog.schema_version == 1,
        "unsupported ASN catalogue schema"
    );
    ensure!(
        (1..=MAX_CATALOG_ENTRIES).contains(&catalog.entries.len()),
        "ASN catalogue size out of range"
    );
    let mut counts: BTreeMap<u32, CoverageCount> = BTreeMap::new();
    let mut names = BTreeMap::new();
    for (i, found) in asn.networks(WithinOptions::default())?.enumerate() {
        ensure!(i < MAX_NETWORKS, "ASN network limit exceeded");
        let found = found?;
        if let Some(number) = found.decode_path::<u32>(&path!["autonomous_system_number"])? {
            ensure!(number > 0, "invalid ASN");
            counts.entry(number).or_default().add(prefix(&found)?)?;
            ensure!(
                counts.len() <= MAX_CATALOG_ENTRIES,
                "ASN catalogue entry limit exceeded"
            );
            if let Some(name) = found
                .decode_path::<&str>(&path!["autonomous_system_organization"])?
                .and_then(normalize_label)
                && names.get(&number).is_none_or(|old| &name < old)
            {
                names.insert(number, name);
            }
        }
    }
    ensure!(
        counts.len() == catalog.entries.len(),
        "incomplete ASN catalogue"
    );
    for ((asn, coverage), entry) in counts.into_iter().zip(&catalog.entries) {
        ensure!(
            entry.asn == asn && entry.coverage == coverage.report(),
            "ASN catalogue coverage mismatch"
        );
        for fact in [
            &entry.organization,
            &entry.domain,
            &entry.registration_country,
            &entry.network_type,
        ]
        .into_iter()
        .flatten()
        {
            ensure!(
                valid_label(&fact.value) && sources.contains_key(&fact.source),
                "invalid ASN catalogue evidence"
            );
        }
        ensure!(
            entry
                .organization
                .as_ref()
                .is_none_or(|fact| match fact.source {
                    Source::Geolite2Asn => names.get(&asn) == Some(&fact.value),
                    Source::RipeAsnames | Source::Peeringdb => true,
                    _ => false,
                }),
            "invalid catalogue organization source"
        );
        ensure!(
            entry
                .registration_country
                .as_ref()
                .is_none_or(|fact| matches!(
                    fact.source,
                    Source::RipeAsnames
                        | Source::RipeDelegated
                        | Source::ArinDelegated
                        | Source::ApnicDelegated
                        | Source::LacnicDelegated
                        | Source::AfrinicDelegated
                )),
            "invalid catalogue registration source"
        );
        ensure!(
            entry.domain.as_ref().is_none_or(|fact| matches!(
                fact.source,
                Source::Peeringdb | Source::RipeWhois | Source::ApnicWhois | Source::AfrinicWhois
            )),
            "invalid catalogue domain source"
        );
        ensure!(
            entry
                .network_type
                .as_ref()
                .is_none_or(|fact| fact.source == Source::Peeringdb),
            "invalid catalogue network type source"
        );
        ensure!(
            entry
                .registration_country
                .as_ref()
                .is_none_or(|fact| valid_country(&fact.value)),
            "invalid registration country"
        );
    }
    Ok(names)
}

fn validate_isp(
    asn: &maxminddb::Reader<&[u8]>,
    isp: &maxminddb::Reader<&[u8]>,
    sources: &BTreeMap<Source, SourceEvidence>,
    names: &BTreeMap<u32, String>,
    catalog: &Catalog,
) -> Result<()> {
    let mut networks = 0;
    let mut comparisons = 0;
    let mut labeled = CoverageCount::default();
    for found in isp.networks(WithinOptions::default())? {
        networks += 1;
        ensure!(networks <= MAX_NETWORKS, "ISP network limit exceeded");
        let found = found?;
        let network = prefix(&found)?;
        let entry: Isp = found.decode()?.context("missing ISP record")?;
        let organization = catalog
            .entries
            .binary_search_by_key(&entry.asn, |row| row.asn)
            .ok()
            .and_then(|index| catalog.entries[index].organization.as_ref())
            .filter(|fact| fact.source != Source::Geolite2Asn);
        let fallback = names.get(&entry.asn);
        let has_base_label = organization.is_some() || fallback.is_some();
        ensure!(
            valid_label(&entry.label) && sources.contains_key(&entry.source),
            "invalid ISP evidence"
        );
        let correct_evidence = match entry.evidence {
            Evidence::VerifiedIsp => entry.source == Source::VerifiedIsp,
            Evidence::NetworkOrganization => organization
                .is_some_and(|fact| fact.source == entry.source && fact.value == entry.label),
            Evidence::AsOrganization => {
                organization.is_none() && entry.source == Source::Geolite2Asn
            }
        };
        ensure!(correct_evidence, "invalid ISP evidence");
        // The writer can merge neighboring equivalent records. Check all resulting
        // ASN leaves, including holes, when an ISP record crosses source prefixes.
        let options = WithinOptions::default().include_networks_without_data();
        let mut covered = 0u128;
        for parent in asn.within(network.to_string().parse()?, options)? {
            comparisons += 1;
            ensure!(
                comparisons <= 2 * MAX_NETWORKS,
                "ISP validation network limit exceeded"
            );
            let parent = parent?;
            let parent_prefix = prefix(&parent)?;
            let intersection = if parent_prefix.contains(&network) {
                network
            } else {
                ensure!(
                    network.contains(&parent_prefix),
                    "ASN lookup returned an unrelated prefix"
                );
                parent_prefix
            };
            ensure!(
                parent.decode_path::<u32>(&path!["autonomous_system_number"])? == Some(entry.asn),
                "ISP network is outside its authoritative ASN coverage"
            );
            if entry.evidence == Evidence::AsOrganization {
                let name = parent
                    .decode_path::<&str>(&path!["autonomous_system_organization"])?
                    .and_then(normalize_label);
                ensure!(
                    name.as_ref().or(fallback) == Some(&entry.label),
                    "invalid ISP AS label"
                );
            }
            covered = covered
                .checked_add(address_count(intersection)?)
                .context("ASN coverage overflow")?;
        }
        ensure!(
            covered == address_count(network)?,
            "ISP network has incomplete authoritative ASN coverage"
        );
        if has_base_label {
            labeled.add(network)?;
        }
    }
    ensure!(
        networks > 0,
        "generated ISP dataset has no labeled networks"
    );
    let mut expected = CoverageCount::default();
    for found in asn.networks(WithinOptions::default())? {
        let found = found?;
        if let Some(number) = found.decode_path::<u32>(&path!["autonomous_system_number"])?
            && (names.contains_key(&number)
                || catalog
                    .entries
                    .binary_search_by_key(&number, |row| row.asn)
                    .ok()
                    .is_some_and(|index| catalog.entries[index].organization.is_some()))
        {
            expected.add(prefix(&found)?)?;
        }
    }
    let (actual, expected) = (labeled.report(), expected.report());
    ensure!(
        actual.ipv4_addresses == expected.ipv4_addresses
            && actual.ipv6_addresses == expected.ipv6_addresses,
        "ISP dataset is missing labelable address coverage"
    );
    Ok(())
}
