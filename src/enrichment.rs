use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, Read},
    net::IpAddr,
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use flate2::read::MultiGzDecoder;
use ipnet::IpNet;
use serde::Deserialize;
use streamera_geoip_format::{
    Distribution, Fact, Source, SourceEvidence, normalize_label, read_file, sha256, valid_country,
    valid_label,
};

const MAX_CONFIG: usize = 32 * 1024;
pub(crate) const MAX_SUPPLEMENT: usize = 128 * 1024 * 1024;
const MAX_WHOIS_UNCOMPRESSED: u64 = 1024 * 1024 * 1024;
const MAX_LINE: u64 = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Grant {
    pub(crate) authorization: String,
    pub(crate) distribution: Distribution,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub(crate) geolite: Option<Grant>,
    pub(crate) sources: BTreeMap<Source, Grant>,
}

impl Config {
    pub(crate) fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let config: Self = serde_json::from_slice(&read_file(path, MAX_CONFIG)?)
            .context("decode source configuration")?;
        ensure!(
            !config.sources.contains_key(&Source::Geolite2Asn),
            "use the geolite grant for GeoLite2"
        );
        for grant in config.geolite.iter().chain(config.sources.values()) {
            ensure!(
                (1..=128).contains(&grant.authorization.len())
                    && grant
                        .authorization
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b)),
                "invalid source authorization reference"
            );
        }
        Ok(config)
    }
}

pub(crate) struct Feed {
    pub(crate) file: &'static str,
    pub(crate) url: Option<&'static str>,
}

pub(crate) fn feeds(source: Source) -> &'static [Feed] {
    use Source::*;
    match source {
        RipeAsnames => &[Feed {
            file: "ripe-asnames.txt",
            url: Some("https://ftp.ripe.net/ripe/asnames/asn.txt"),
        }],
        RipeDelegated => &[Feed {
            file: "delegated-ripencc.txt",
            url: Some("https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"),
        }],
        ArinDelegated => &[Feed {
            file: "delegated-arin.txt",
            url: Some("https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest"),
        }],
        ApnicDelegated => &[Feed {
            file: "delegated-apnic.txt",
            url: Some("https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest"),
        }],
        LacnicDelegated => &[Feed {
            file: "delegated-lacnic.txt",
            url: Some("https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest"),
        }],
        AfrinicDelegated => &[Feed {
            file: "delegated-afrinic.txt",
            url: Some(
                "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
            ),
        }],
        Peeringdb => &[Feed {
            file: "peeringdb-net.json",
            url: None,
        }],
        RipeWhois => &[
            Feed {
                file: "ripe-aut-num.gz",
                url: None,
            },
            Feed {
                file: "ripe-organisation.gz",
                url: None,
            },
        ],
        ApnicWhois => &[
            Feed {
                file: "apnic-aut-num.gz",
                url: None,
            },
            Feed {
                file: "apnic-organisation.gz",
                url: None,
            },
        ],
        AfrinicWhois => &[Feed {
            file: "afrinic-whois.gz",
            url: None,
        }],
        VerifiedIsp => &[Feed {
            file: "verified-isp.json",
            url: None,
        }],
        Geolite2Asn => &[],
    }
}

#[derive(Default)]
pub(crate) struct Metadata {
    pub(crate) organization: Option<Fact>,
    pub(crate) registration_country: Option<Fact>,
    pub(crate) domain: Option<Fact>,
    pub(crate) network_type: Option<Fact>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verified {
    prefix: String,
    isp: String,
}

#[derive(Default)]
pub(crate) struct Enrichment {
    pub(crate) metadata: BTreeMap<u32, Metadata>,
    pub(crate) verified: Vec<(IpNet, String)>,
    pub(crate) sources: BTreeMap<Source, SourceEvidence>,
}

impl Enrichment {
    pub(crate) fn load(
        root: &Path,
        config: Config,
        asns: &BTreeSet<u32>,
        asn_digest: String,
    ) -> Result<Self> {
        let mut state = Self::default();
        let geolite = config.geolite.unwrap_or(Grant {
            authorization: "operator-supplied-internal".into(),
            distribution: Distribution::Internal,
        });
        state.sources.insert(
            Source::Geolite2Asn,
            SourceEvidence {
                sha256: asn_digest,
                authorization: geolite.authorization,
                distribution: geolite.distribution,
            },
        );
        for (source, grant) in config.sources {
            let inputs = feeds(source);
            let mut digests = Vec::new();
            let mut whois = Whois::default();
            for feed in inputs {
                let bytes = read_file(&root.join("enrichment").join(feed.file), MAX_SUPPLEMENT)
                    .with_context(|| format!("read authorized source {:?}", source))?;
                digests.push((feed.file, sha256(&bytes)));
                match source {
                    Source::RipeAsnames => state.asnames(&bytes, asns)?,
                    Source::RipeDelegated
                    | Source::ArinDelegated
                    | Source::ApnicDelegated
                    | Source::LacnicDelegated
                    | Source::AfrinicDelegated => state.delegated(source, &bytes, asns)?,
                    Source::Peeringdb => state.peeringdb(&bytes, asns)?,
                    Source::RipeWhois | Source::ApnicWhois | Source::AfrinicWhois => {
                        whois.read(&bytes, asns)?
                    }
                    Source::VerifiedIsp => state.verified(&bytes)?,
                    Source::Geolite2Asn => bail!("unexpected supplementary ASN source"),
                }
            }
            for (asn, domain) in whois.domains() {
                set(
                    &mut state.metadata.entry(asn).or_default().domain,
                    source,
                    domain,
                    domain_rank,
                )?;
            }
            state.sources.insert(
                source,
                SourceEvidence {
                    sha256: sha256(&serde_json::to_vec(&digests)?),
                    authorization: grant.authorization,
                    distribution: grant.distribution,
                },
            );
        }
        Ok(state)
    }

    fn asnames(&mut self, bytes: &[u8], asns: &BTreeSet<u32>) -> Result<()> {
        for line in String::from_utf8_lossy(bytes).lines() {
            let Some((number, name)) = line.split_once(char::is_whitespace) else {
                continue;
            };
            let Ok(asn) = number.parse::<u32>() else {
                continue;
            };
            if !asns.contains(&asn) {
                continue;
            }
            let (name, country) = name
                .rsplit_once(',')
                .and_then(|(name, country)| {
                    let code = country.trim().to_ascii_uppercase();
                    (code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase()))
                        .then_some((name, code))
                })
                .unwrap_or((name, String::new()));
            let name = name.trim();
            // RIPE commonly starts a row with an uppercase AS handle preceding the display name.
            let display = name
                .split_once(char::is_whitespace)
                .filter(|(handle, _)| {
                    handle.is_ascii()
                        && handle.bytes().all(|b| {
                            b.is_ascii_uppercase() || b.is_ascii_digit() || b"-_:.".contains(&b)
                        })
                })
                .map_or(name, |(_, rest)| rest.trim_start_matches([' ', '-', '\t']));
            let row = self.metadata.entry(asn).or_default();
            if let Some(name) = normalize_label(display) {
                set(
                    &mut row.organization,
                    Source::RipeAsnames,
                    name,
                    organization_rank,
                )?;
            }
            if valid_country(&country) {
                set(
                    &mut row.registration_country,
                    Source::RipeAsnames,
                    country,
                    country_rank,
                )?;
            }
        }
        Ok(())
    }

    fn delegated(&mut self, source: Source, bytes: &[u8], asns: &BTreeSet<u32>) -> Result<()> {
        let registry = match source {
            Source::RipeDelegated => "ripencc",
            Source::ArinDelegated => "arin",
            Source::ApnicDelegated => "apnic",
            Source::LacnicDelegated => "lacnic",
            Source::AfrinicDelegated => "afrinic",
            _ => unreachable!("delegated reader source"),
        };
        for line in std::str::from_utf8(bytes)?.lines() {
            let mut fields = line.split('|');
            let [
                Some(origin),
                Some(country),
                Some("asn"),
                Some(start),
                Some(count),
                _,
                Some(status),
            ] = std::array::from_fn(|_| fields.next())
            else {
                continue;
            };
            if !matches!(status, "allocated" | "assigned") {
                continue;
            }
            ensure!(
                origin == registry,
                "delegated data contains an unexpected registry"
            );
            let code = country.to_ascii_uppercase();
            if !valid_country(&code) {
                continue;
            }
            let start: u32 = start.parse()?;
            let count: u32 = count.parse()?;
            let end = start
                .checked_add(count.checked_sub(1).context("empty delegated ASN range")?)
                .context("delegated ASN range overflow")?;
            for asn in asns.range(start..=end) {
                set(
                    &mut self.metadata.entry(*asn).or_default().registration_country,
                    source,
                    code.clone(),
                    country_rank,
                )?;
            }
        }
        Ok(())
    }

    fn peeringdb(&mut self, bytes: &[u8], asns: &BTreeSet<u32>) -> Result<()> {
        #[derive(Deserialize)]
        struct Net {
            asn: Option<u32>,
            name: Option<String>,
            website: Option<String>,
            info_type: Option<String>,
            #[serde(default)]
            info_types: Vec<String>,
        }
        #[derive(Deserialize)]
        struct Snapshot {
            data: Vec<Net>,
        }
        let snapshot: Snapshot =
            serde_json::from_slice(bytes).context("decode PeeringDB net snapshot")?;
        for net in snapshot.data {
            let Some(asn) = net.asn.filter(|asn| asns.contains(asn)) else {
                continue;
            };
            let row = self.metadata.entry(asn).or_default();
            if let Some(name) = net.name.as_deref().and_then(normalize_label) {
                set(
                    &mut row.organization,
                    Source::Peeringdb,
                    name,
                    organization_rank,
                )?;
            }
            if let Some(domain) = net.website.as_deref().and_then(web_domain) {
                set(&mut row.domain, Source::Peeringdb, domain, domain_rank)?;
            }
            let types: BTreeSet<_> = net
                .info_types
                .iter()
                .map(String::as_str)
                .chain(net.info_type.as_deref())
                .filter_map(network_type)
                .collect();
            if !types.is_empty() {
                let value = types.into_iter().collect::<Vec<_>>().join(", ");
                set(&mut row.network_type, Source::Peeringdb, value, |_| 1)?;
            }
        }
        Ok(())
    }

    fn verified(&mut self, bytes: &[u8]) -> Result<()> {
        let entries: Vec<Verified> =
            serde_json::from_slice(bytes).context("decode verified ISP prefixes")?;
        ensure!(
            entries.len() <= 100_000,
            "verified ISP prefix limit exceeded"
        );
        let mut unique = BTreeMap::new();
        for entry in entries {
            let prefix = entry.prefix.parse::<IpNet>()?;
            ensure!(
                prefix == prefix.trunc(),
                "verified ISP prefix has host bits"
            );
            let label = normalize_label(&entry.isp).context("invalid verified ISP label")?;
            insert_unique(&mut unique, prefix, label)?;
        }
        self.verified = unique.into_iter().collect();
        self.verified
            .sort_by_key(|(prefix, _)| (prefix.prefix_len(), *prefix));
        Ok(())
    }
}

fn organization_rank(source: Source) -> u8 {
    match source {
        Source::RipeAsnames => 2,
        Source::Peeringdb => 1,
        _ => 0,
    }
}

fn country_rank(source: Source) -> u8 {
    match source {
        Source::RipeDelegated => 6,
        Source::ArinDelegated => 5,
        Source::ApnicDelegated => 4,
        Source::LacnicDelegated => 3,
        Source::AfrinicDelegated => 2,
        Source::RipeAsnames => 1,
        _ => 0,
    }
}

fn domain_rank(source: Source) -> u8 {
    match source {
        Source::Peeringdb => 4,
        Source::RipeWhois => 3,
        Source::ApnicWhois => 2,
        Source::AfrinicWhois => 1,
        _ => 0,
    }
}

fn set(
    target: &mut Option<Fact>,
    source: Source,
    value: String,
    rank: impl Fn(Source) -> u8,
) -> Result<()> {
    if let Some(previous) = target {
        if rank(previous.source) > rank(source) {
            return Ok(());
        }
        if rank(previous.source) == rank(source) {
            ensure!(
                previous.source == source && previous.value == value,
                "conflicting authorized enrichment records"
            );
            return Ok(());
        }
    }
    *target = Some(Fact { value, source });
    Ok(())
}

fn web_domain(input: &str) -> Option<String> {
    let url = reqwest::Url::parse(input).ok()?;
    if !matches!(url.scheme(), "https" | "http") {
        return None;
    }
    domain(url.domain()?.trim_start_matches("www."))
}

fn domain(input: &str) -> Option<String> {
    let input = input.trim_end_matches('.').to_ascii_lowercase();
    if input.len() > 253
        || !input.contains('.')
        || input.parse::<IpAddr>().is_ok()
        || !input.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(input)
}

fn network_type(value: &str) -> Option<&'static str> {
    Some(match value.trim().to_ascii_lowercase().as_str() {
        "nsp" => "network_service_provider",
        "cable/dsl/isp" => "isp",
        "content" => "content",
        "enterprise" => "enterprise",
        "educational/research" => "education_research",
        "government" => "government",
        "non-profit" => "non_profit",
        "route server" => "route_server",
        "network services" => "network_services",
        "route collector" => "route_collector",
        _ => return None,
    })
}

fn insert_unique<K: Ord, V: PartialEq>(map: &mut BTreeMap<K, V>, key: K, value: V) -> Result<()> {
    match map.entry(key) {
        std::collections::btree_map::Entry::Occupied(old) => ensure!(
            old.get() == &value,
            "conflicting authorized enrichment records"
        ),
        std::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert(value);
        }
    }
    Ok(())
}

#[derive(Default)]
struct Whois {
    networks: BTreeMap<u32, (Option<String>, Option<String>)>,
    organizations: BTreeMap<String, String>,
}

#[derive(Default)]
struct WhoisRecord {
    asn: Option<u32>,
    organization: Option<String>,
    reference: Option<String>,
    domain: Option<String>,
}

impl Whois {
    fn read(&mut self, bytes: &[u8], asns: &BTreeSet<u32>) -> Result<()> {
        let mut reader =
            BufReader::new(MultiGzDecoder::new(bytes).take(MAX_WHOIS_UNCOMPRESSED + 1));
        let mut remaining = MAX_WHOIS_UNCOMPRESSED;
        let mut line = Vec::new();
        let mut record = WhoisRecord::default();
        loop {
            line.clear();
            let count = (&mut reader)
                .take(MAX_LINE + 1)
                .read_until(b'\n', &mut line)? as u64;
            ensure!(
                count <= MAX_LINE && count <= remaining,
                "bulk WHOIS limit exceeded"
            );
            remaining -= count;
            let line = String::from_utf8_lossy(&line);
            if line.trim().is_empty() {
                self.finish_record(std::mem::take(&mut record), asns)?;
            }
            if count == 0 {
                break;
            }
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match key.to_ascii_lowercase().as_str() {
                "aut-num" => {
                    record.asn = value
                        .get(2..)
                        .filter(|_| value.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("AS")))
                        .and_then(|value| value.parse().ok())
                }
                "organisation" if valid_label(value) => {
                    record.organization = Some(value.to_ascii_uppercase())
                }
                "org" if valid_label(value) => record.reference = Some(value.to_ascii_uppercase()),
                "abuse-mailbox" | "e-mail" if record.domain.is_none() => {
                    record.domain = value
                        .rsplit_once('@')
                        .and_then(|(_, host)| domain(host))
                        .filter(|host| {
                            !matches!(
                                host.as_str(),
                                "gmail.com"
                                    | "outlook.com"
                                    | "hotmail.com"
                                    | "yahoo.com"
                                    | "proton.me"
                                    | "icloud.com"
                                    | "live.com"
                                    | "aol.com"
                            )
                        });
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn finish_record(&mut self, record: WhoisRecord, asns: &BTreeSet<u32>) -> Result<()> {
        if let Some(asn) = record.asn.filter(|asn| asns.contains(asn)) {
            insert_unique(&mut self.networks, asn, (record.reference, record.domain))?;
        } else if let (Some(handle), Some(domain)) = (record.organization, record.domain) {
            ensure!(
                self.organizations.len() < 500_000,
                "bulk WHOIS organization limit exceeded"
            );
            insert_unique(&mut self.organizations, handle, domain)?;
        }
        Ok(())
    }

    fn domains(self) -> impl Iterator<Item = (u32, String)> {
        let org = self.organizations;
        self.networks
            .into_iter()
            .filter_map(move |(asn, (handle, direct))| {
                direct
                    .or_else(|| handle.and_then(|handle| org.get(&handle).cloned()))
                    .map(|domain| (asn, domain))
            })
    }
}
