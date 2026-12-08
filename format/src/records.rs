use std::net::IpAddr;

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use maxminddb::{LookupResult, Reader};
use serde::{Deserialize, Serialize};

use crate::Source;

pub const COUNTRY_DB: &str = "GeoLite2-Country.mmdb";
pub const CITY_DB: &str = "GeoLite2-City.mmdb";
pub const ASN_DB: &str = "GeoLite2-ASN.mmdb";
pub const ISP_DB: &str = "STREAMERA-Network-ISP.mmdb";
pub const ISP_TYPE: &str = "STREAMERA-Network-ISP-v1";
pub const CATALOG_FILE: &str = "streamera-asn-catalog.v1.json";
pub const MAX_MMDB: usize = 128 * 1024 * 1024;
pub const MAX_CATALOG: usize = 64 * 1024 * 1024;
pub const MAX_NETWORKS: usize = 3_000_000;

pub fn open_mmdb<'a>(bytes: &'a [u8], database_type: &str) -> Result<Reader<&'a [u8]>> {
    ensure!(bytes.len() <= MAX_MMDB, "MMDB exceeds byte limit");
    let reader = Reader::from_source(bytes).context("decode MMDB metadata")?;
    let metadata = reader.metadata();
    ensure!(
        metadata.database_type == database_type,
        "unexpected MMDB edition"
    );
    ensure!(metadata.ip_version == 6, "expected an IPv4/IPv6 MMDB");
    ensure!(metadata.build_epoch > 0, "missing MMDB build date");
    ensure!(
        metadata.node_count <= 12_000_000,
        "MMDB node limit exceeded"
    );
    reader.verify().context("verify MMDB structure")?;
    Ok(reader)
}

pub fn prefix(found: &LookupResult<'_, &[u8]>) -> Result<IpNet> {
    let network = found.network()?;
    Ok(IpNet::new(network.ip(), network.prefix())?.trunc())
}

pub fn valid_country(code: &str) -> bool {
    code.len() == 2
        && code.bytes().all(|byte| byte.is_ascii_uppercase())
        && !matches!(code, "ZZ" | "EU" | "AP")
}

pub fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.trim() == label
        && label.chars().count() <= 255
        && !label.chars().any(char::is_control)
}

pub fn normalize_label(raw: &str) -> Option<String> {
    if raw.len() > 4096 {
        return None;
    }
    let name = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let placeholder = matches!(
        name.to_ascii_uppercase().as_str(),
        "RESERVED" | "UNALLOCATED" | "NA" | "N/A" | "NOT DISCLOSED" | "UNKNOWN" | "-"
    );
    (!placeholder && valid_label(&name)).then_some(name)
}

#[derive(Deserialize, Serialize)]
pub struct Asn {
    pub autonomous_system_number: Option<u32>,
    pub autonomous_system_organization: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    VerifiedIsp,
    NetworkOrganization,
    AsOrganization,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Fact {
    pub value: String,
    pub source: Source,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Isp {
    pub asn: u32,
    pub label: String,
    pub evidence: Evidence,
    pub source: Source,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub ipv4_prefixes: u64,
    pub ipv6_prefixes: u64,
    pub ipv4_addresses: u64,
    // Decimal text preserves precision in non-Rust readers.
    pub ipv6_addresses: String,
}

#[derive(Default)]
pub struct CoverageCount {
    v4_prefixes: u64,
    v6_prefixes: u64,
    v4_addresses: u64,
    v6_addresses: u128,
}

impl CoverageCount {
    pub fn add(&mut self, network: IpNet) -> Result<()> {
        let count = address_count(network)?;
        match network.addr() {
            IpAddr::V4(_) => {
                self.v4_prefixes += 1;
                self.v4_addresses += u64::try_from(count)?;
            }
            IpAddr::V6(_) => {
                self.v6_prefixes += 1;
                self.v6_addresses = self
                    .v6_addresses
                    .checked_add(count)
                    .context("IPv6 coverage overflow")?;
            }
        }
        Ok(())
    }

    pub fn report(&self) -> Coverage {
        Coverage {
            ipv4_prefixes: self.v4_prefixes,
            ipv6_prefixes: self.v6_prefixes,
            ipv4_addresses: self.v4_addresses,
            ipv6_addresses: self.v6_addresses.to_string(),
        }
    }
}

pub(crate) fn address_count(network: IpNet) -> Result<u128> {
    let bits = if network.addr().is_ipv4() { 32 } else { 128 };
    1u128
        .checked_shl(u32::from(bits - network.prefix_len()))
        .context("network coverage exceeds format limit")
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntry {
    pub asn: u32,
    pub organization: Option<Fact>,
    pub domain: Option<Fact>,
    pub registration_country: Option<Fact>,
    pub network_type: Option<Fact>,
    pub coverage: Coverage,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub schema_version: u16,
    pub entries: Vec<CatalogEntry>,
}
