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

pub(crate) const MAX_SUPPLEMENT: usize = 128 * 1024 * 1024;
const MAX_WHOIS_UNCOMPRESSED: u64 = 1024 * 1024 * 1024;
const MAX_LINE: u64 = 64 * 1024;

const PUBLIC_POLICY: &str = "streamera-geolite-public-policy-v1";
const AUTOMATIC_SOURCES: &[Source] = &[Source::ApnicDelegated, Source::AfrinicDelegated];
const LOCAL_SOURCES: &[Source] = &[
    Source::RipeAsnames,
    Source::RipeDelegated,
    Source::ArinDelegated,
    Source::ApnicDelegated,
    Source::LacnicDelegated,
    Source::AfrinicDelegated,
    Source::Peeringdb,
    Source::RipeWhois,
    Source::ApnicWhois,
    Source::AfrinicWhois,
    Source::VerifiedIsp,
];

#[derive(Clone, Copy)]
pub(crate) enum Policy {
    Internal,
    Public,
    LocalEnrichment,
}

impl Policy {
    pub(crate) fn automatic_supplements(self) -> &'static [Source] {
        match self {
            Self::Internal => AUTOMATIC_SOURCES,
            Self::Public | Self::LocalEnrichment => &[],
        }
    }

    fn supplements(self) -> &'static [Source] {
        match self {
            Self::LocalEnrichment => LOCAL_SOURCES,
            _ => self.automatic_supplements(),
        }
    }

    fn geolite(self, sha256: String) -> SourceEvidence {
        let (authorization, distribution) = match self {
            Self::Internal | Self::LocalEnrichment => {
                ("maxmind-geolite-eula-internal", Distribution::Internal)
            }
            Self::Public => (PUBLIC_POLICY, Distribution::Public),
        };
        SourceEvidence {
            sha256,
            authorization: authorization.into(),
            distribution,
        }
    }
}

pub(crate) fn permits_public(sources: &BTreeMap<Source, SourceEvidence>) -> bool {
    sources.len() == 1
        && sources.get(&Source::Geolite2Asn).is_some_and(|evidence| {
            evidence.distribution == Distribution::Public && evidence.authorization == PUBLIC_POLICY
        })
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
        policy: Policy,
        asns: &BTreeSet<u32>,
        asn_digest: String,
    ) -> Result<Self> {
        let mut state = Self::default();
        state
            .sources
            .insert(Source::Geolite2Asn, policy.geolite(asn_digest));

        for &source in policy.supplements() {
            match Self::load_source(&root.join("enrichment"), source, asns) {
                Ok(supplement) => {
                    if AUTOMATIC_SOURCES.contains(&source) {
                        eprintln!(
                            "Optional source {source:?}: matched {} ASNs",
                            supplement.metadata.len()
                        );
                    }
                    state.merge(supplement)?;
                }
                Err(error) => eprintln!("Warning: skipping optional source {source:?}: {error:#}"),
            }
        }
        Ok(state)
    }

    fn load_source(root: &Path, source: Source, asns: &BTreeSet<u32>) -> Result<Self> {
        let mut state = Self::default();
        let mut digests = Vec::new();
        let mut whois = Whois::default();
        for feed in feeds(source) {
            let bytes = read_file(&root.join(feed.file), MAX_SUPPLEMENT)
                .with_context(|| format!("read {}", feed.file))?;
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
        let authorization = match source {
            Source::ApnicDelegated => "apnic-delegated-conditions-of-use",
            Source::AfrinicDelegated => "afrinic-delegated-conditions-of-use",
            _ => "operator-supplied-internal",
        };
        state.sources.insert(
            source,
            SourceEvidence {
                sha256: sha256(&serde_json::to_vec(&digests)?),
                authorization: authorization.into(),
                distribution: Distribution::Internal,
            },
        );
        Ok(state)
    }

    fn merge(&mut self, supplement: Self) -> Result<()> {
        for (asn, row) in supplement.metadata {
            let current = self.metadata.entry(asn).or_default();
            for (target, fact, rank) in [
                (
                    &mut current.organization,
                    row.organization,
                    organization_rank as fn(Source) -> u8,
                ),
                (
                    &mut current.registration_country,
                    row.registration_country,
                    country_rank,
                ),
                (&mut current.domain, row.domain, domain_rank),
            ] {
                if let Some(fact) = fact {
                    set(target, fact.source, fact.value, rank)?;
                }
            }
            if row.network_type.is_some() {
                current.network_type = row.network_type;
            }
        }
        self.verified.extend(supplement.verified);
        self.sources.extend(supplement.sources);
        Ok(())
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
        let body = std::str::from_utf8(bytes)?;
        let mut lines = body
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'));
        let header = lines.next().context("missing delegated data header")?;
        let mut header = header.split('|');
        let (version, origin) = (header.next(), header.next());
        ensure!(
            matches!(version, Some("2" | "2.3")) && origin == Some(registry),
            "invalid delegated data header"
        );
        let expected: usize = header
            .nth(1)
            .context("missing delegated record count")?
            .parse()?;
        let mut records = 0;
        for line in lines {
            if line.ends_with("|summary") {
                continue;
            }
            let mut fields = line.split('|');
            let [
                Some(origin),
                Some(country),
                Some(kind),
                Some(start),
                Some(count),
                Some(_),
                Some(status),
            ] = std::array::from_fn(|_| fields.next())
            else {
                bail!("incomplete delegated data row");
            };
            ensure!(
                origin == registry && matches!(kind, "asn" | "ipv4" | "ipv6"),
                "delegated data contains an unexpected registry or resource type"
            );
            records += 1;
            if kind != "asn" || !matches!(status, "allocated" | "assigned") {
                continue;
            }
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
        ensure!(
            records == expected && records != 0,
            "incomplete delegated data"
        );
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
