use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use maxminddb::{Reader, WithinOptions};
use mmdb_writer::{MetadataPointers, Writer};
use streamera_geoip_format::{
    ASN_DB, Asn, CATALOG_FILE, CITY_DB, COUNTRY_DB, Catalog, CatalogEntry, CoverageCount, Evidence,
    Fact, ISP_DB, ISP_TYPE, Isp, MANIFEST_FILE, MAX_MMDB, MAX_NETWORKS, Manifest, Source,
    assemble_manifest, normalize_label, open_mmdb, prefix, read_file, require_directory, sha256,
    verify_export,
};

use crate::enrichment::{Enrichment, Policy};

pub(crate) const EDITIONS: [(&str, &str); 3] = [
    ("GeoLite2-Country", COUNTRY_DB),
    ("GeoLite2-City", CITY_DB),
    ("GeoLite2-ASN", ASN_DB),
];

#[derive(Default)]
struct AsnSummary {
    coverage: CoverageCount,
    organization: Option<String>,
}

pub(crate) fn build(input: &Path, output_root: &Path, policy: Policy) -> Result<String> {
    require_directory(input)?;
    require_directory(output_root)?;
    let stage = private_stage(output_root, ".geoip-build-")?;
    for (edition, file) in EDITIONS.into_iter().take(2) {
        let bytes =
            read_file(&input.join(file), MAX_MMDB).with_context(|| format!("read {edition}"))?;
        write(&stage.path().join(file), &bytes)?;
    }
    let bytes = read_file(&input.join(ASN_DB), MAX_MMDB).context("read GeoLite2-ASN")?;
    write(&stage.path().join(ASN_DB), &bytes)?;
    let asn = open_mmdb(&bytes, "GeoLite2-ASN")?;
    let summary = summarize(&asn)?;
    let numbers: BTreeSet<_> = summary.keys().copied().collect();
    let mut enrichment = Enrichment::load(input, policy, &numbers, sha256(&bytes))?;
    for &(network, _) in &enrichment.verified {
        if verified_segments(&asn, network)?
            .next()
            .transpose()?
            .is_none()
        {
            eprintln!(
                "Warning: skipping optional source VerifiedIsp: {network} is outside GeoLite2 ASN coverage"
            );
            enrichment.verified.clear();
            enrichment.sources.remove(&Source::VerifiedIsp);
            break;
        }
    }

    let mut writer = new_writer(ISP_TYPE, asn.metadata().build_time()?);
    let mut stats = [0u64; 4];
    for found in asn.networks(WithinOptions::default())? {
        let found = found?;
        let Some(record) = found.decode::<Asn>()? else {
            continue;
        };
        let Some(number) = record.autonomous_system_number else {
            continue;
        };
        let network = prefix(&found)?;
        let organization = enrichment
            .metadata
            .get(&number)
            .and_then(|row| row.organization.as_ref());
        let label = record
            .autonomous_system_organization
            .as_deref()
            .and_then(normalize_label);
        let (label, evidence, source) = if let Some(fact) = organization {
            stats[0] += 1;
            (
                fact.value.clone(),
                Evidence::NetworkOrganization,
                fact.source,
            )
        } else if let Some(label) = label.or_else(|| summary[&number].organization.clone()) {
            stats[1] += 1;
            (label, Evidence::AsOrganization, Source::Geolite2Asn)
        } else {
            stats[2] += 1;
            continue;
        };
        writer.insert(
            network,
            &Isp {
                asn: number,
                label,
                evidence,
                source,
            },
        )?;
    }
    for (network, label) in &enrichment.verified {
        for segment in verified_segments(&asn, *network)? {
            let (overlap, number) = segment?;
            writer.insert(
                overlap,
                &Isp {
                    asn: number,
                    label: label.clone(),
                    evidence: Evidence::VerifiedIsp,
                    source: Source::VerifiedIsp,
                },
            )?;
            stats[3] += 1;
            ensure!(
                stats[3] <= MAX_NETWORKS as u64,
                "verified ISP overlay exceeds network limit"
            );
        }
    }
    let isp_path = stage.path().join(ISP_DB);
    let mut isp = BufWriter::new(File::create_new(isp_path)?);
    writer.write_to(&mut isp)?;
    isp.flush()?;
    isp.get_ref().sync_all()?;
    drop(isp);
    drop(writer);

    let mut rows = enrichment.metadata;
    let entries = summary
        .into_iter()
        .map(|(asn, summary)| {
            let row = rows.remove(&asn).unwrap_or_default();
            CatalogEntry {
                asn,
                organization: row.organization.or_else(|| {
                    summary.organization.map(|value| Fact {
                        value,
                        source: Source::Geolite2Asn,
                    })
                }),
                domain: row.domain,
                registration_country: row.registration_country,
                network_type: row.network_type,
                coverage: summary.coverage.report(),
            }
        })
        .collect::<Vec<_>>();
    let entry_count = entries.len();
    write_json(
        &stage.path().join(CATALOG_FILE),
        &Catalog {
            schema_version: 1,
            entries,
        },
    )?;
    drop(asn);
    drop(bytes);
    let manifest = assemble_manifest(stage.path(), enrichment.sources)?;
    write_json(&stage.path().join(MANIFEST_FILE), &manifest)?;
    let target = output_root.join(&manifest.generation);
    publish(stage.path(), &target, &manifest)?;
    eprintln!(
        "ASN entries {entry_count}; base prefixes enriched {} AS-derived {} unlabeled {}; verified overlay segments {}",
        stats[0], stats[1], stats[2], stats[3]
    );
    Ok(manifest.generation)
}

fn verified_segments<'a>(
    reader: &'a Reader<&'a [u8]>,
    network: IpNet,
) -> Result<impl Iterator<Item = Result<(IpNet, u32)>> + 'a> {
    let entries = reader.within(network.to_string().parse()?, WithinOptions::default())?;
    Ok(entries.filter_map(move |entry| {
        let segment = || -> Result<Option<(IpNet, u32)>> {
            let found = entry?;
            let parent = prefix(&found)?;
            let Some(asn) = found
                .decode::<Asn>()?
                .and_then(|record| record.autonomous_system_number)
            else {
                return Ok(None);
            };
            let overlap = if parent.contains(&network) {
                network
            } else if network.contains(&parent) {
                parent
            } else {
                return Ok(None);
            };
            Ok(Some((overlap, asn)))
        };
        segment().transpose()
    }))
}

fn summarize(asn: &Reader<&[u8]>) -> Result<BTreeMap<u32, AsnSummary>> {
    let mut summary: BTreeMap<u32, AsnSummary> = BTreeMap::new();
    for (index, found) in asn.networks(WithinOptions::default())?.enumerate() {
        ensure!(index < MAX_NETWORKS, "ASN network limit exceeded");
        let found = found?;
        let record: Asn = found.decode()?.context("missing ASN record")?;
        let Some(number) = record.autonomous_system_number else {
            continue;
        };
        ensure!(number > 0, "invalid ASN");
        let entry = summary.entry(number).or_default();
        entry.coverage.add(prefix(&found)?)?;
        if let Some(label) = record
            .autonomous_system_organization
            .as_deref()
            .and_then(normalize_label)
            && entry.organization.as_ref().is_none_or(|old| &label < old)
        {
            entry.organization = Some(label);
        }
        ensure!(
            summary.len() <= 500_000,
            "ASN catalogue entry limit exceeded"
        );
    }
    Ok(summary)
}

pub(crate) fn new_writer(database_type: &str, epoch: std::time::SystemTime) -> Writer {
    Writer::builder(database_type)
        .description(&[("en", database_type)])
        .build_epoch(epoch)
        .metadata_pointers(MetadataPointers::Disabled)
        .build()
}

pub(crate) fn fresh_path(destination: &Path) -> Result<(PathBuf, tempfile::TempDir)> {
    let destination = std::path::absolute(destination)?;
    let parent = destination
        .parent()
        .context("destination has no parent directory")?;
    require_directory(parent)?;
    ensure!(!destination.try_exists()?, "destination already exists");
    let stage = private_stage(parent, ".geoip-download-")?;
    Ok((destination, stage))
}

fn private_stage(parent: &Path, prefix: &str) -> Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    Ok(builder.tempdir_in(parent)?)
}

pub(crate) fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut file = BufWriter::new(File::create_new(path)?);
    serde_json::to_writer(&mut file, value)?;
    file.write_all(b"\n")?;
    file.flush()?;
    file.get_ref().sync_all()?;
    Ok(())
}

fn publish(stage: &Path, target: &Path, expected: &Manifest) -> Result<()> {
    if !target.try_exists()? {
        match fs::rename(stage, target) {
            Ok(()) => return Ok(()),
            Err(error) if !target.try_exists()? => {
                return Err(error).context("finalize generation");
            }
            Err(_) => {}
        }
    }
    let current = verify_export(target)?;
    ensure!(
        current.generation == expected.generation && current.sources == expected.sources,
        "generation exists with different content or source evidence; choose a fresh export directory"
    );
    Ok(())
}
