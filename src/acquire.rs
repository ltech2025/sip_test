use std::{
    env, fs,
    io::{self, Cursor, Read},
    path::{Component, Path},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use flate2::read::GzDecoder;
use reqwest::{
    Url,
    blocking::{Client, Response},
    redirect::Policy as RedirectPolicy,
};
use streamera_geoip_format::{MAX_MMDB, open_mmdb, sha256};

use crate::{
    build::{EDITIONS, fresh_path, write},
    enrichment::{MAX_SUPPLEMENT, Policy, feeds},
};

const MAX_ARCHIVE: usize = 128 * 1024 * 1024;
const MAX_EXPANDED_ARCHIVE: u64 = 144 * 1024 * 1024;
const MAXMIND: &str = "download.maxmind.com";
const STORAGE: &str =
    "mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com";

pub(crate) fn acquire(destination: &Path, policy: Policy) -> Result<()> {
    let credentials = Credentials::load()?;
    let (destination, stage) = fresh_path(destination)?;
    install_tls_provider();
    let client = Client::builder()
        .https_only(true)
        .no_proxy()
        .referer(false)
        .redirect(RedirectPolicy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(180))
        .user_agent("STREAMERA-GeoIP-Builder/0.1")
        .build()
        .map_err(|_| anyhow::anyhow!("could not initialize HTTPS client"))?;
    for (edition, name) in EDITIONS {
        let get = |suffix, limit| maxmind_asset(&client, &credentials, edition, suffix, limit);
        let digest =
            get("tar.gz.sha256", 4096).with_context(|| format!("acquire {edition} checksum"))?;
        let digest = std::str::from_utf8(&digest)?
            .split_ascii_whitespace()
            .next()
            .context("empty upstream checksum")?;
        ensure!(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid upstream SHA-256 checksum"
        );
        let archive =
            get("tar.gz", MAX_ARCHIVE).with_context(|| format!("acquire {edition} archive"))?;
        ensure!(
            sha256(&archive).eq_ignore_ascii_case(digest),
            "upstream archive checksum mismatch for {edition}"
        );
        let bytes = extract(&archive, name).with_context(|| format!("extract {edition}"))?;
        open_mmdb(&bytes, edition)?;
        write(&stage.path().join(name), &bytes)?;
        eprintln!("{edition}: verified provider SHA-256 and extracted MMDB");
    }
    let supplements = policy.automatic_supplements();
    if !supplements.is_empty() {
        let path = stage.path().join("enrichment");
        fs::create_dir(&path)?;
        for &source in supplements {
            for feed in feeds(source) {
                let Some(url) = feed.url else {
                    continue;
                };
                let download = client
                    .get(url)
                    .timeout(Duration::from_secs(30))
                    .send()
                    .map_err(|_| anyhow::anyhow!("supplementary HTTPS request failed"))
                    .and_then(|response| receive(response, MAX_SUPPLEMENT));
                match download {
                    Ok(bytes) => write(&path.join(feed.file), &bytes)?,
                    Err(error) => eprintln!(
                        "Warning: could not acquire optional source {source:?}: {error:#}"
                    ),
                }
            }
        }
    }
    fs::rename(stage.path(), destination).context("finalize acquired inputs")?;
    Ok(())
}

#[allow(deprecated)] // Use the same Ring backend as STREAMERA's native roles.
fn install_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

struct Credentials {
    account: String,
    license: String,
}

impl Credentials {
    fn load() -> Result<Self> {
        let account = env::var("MAXMIND_ACCOUNT_ID").context("set MAXMIND_ACCOUNT_ID")?;
        let license = env::var("MAXMIND_LICENSE_KEY").context("set MAXMIND_LICENSE_KEY")?;
        ensure!(
            (1..=19).contains(&account.len()) && account.bytes().all(|b| b.is_ascii_digit()),
            "invalid MaxMind account identifier"
        );
        ensure!(
            (1..=128).contains(&license.len()) && license.bytes().all(|b| b.is_ascii_graphic()),
            "invalid MaxMind license key"
        );
        Ok(Self { account, license })
    }
}

fn maxmind_asset(
    client: &Client,
    credentials: &Credentials,
    edition: &str,
    suffix: &str,
    limit: usize,
) -> Result<Vec<u8>> {
    let url = Url::parse(&format!(
        "https://{MAXMIND}/geoip/databases/{edition}/download?suffix={suffix}"
    ))?;
    let response = client
        .get(url)
        .basic_auth(&credentials.account, Some(&credentials.license))
        .send()
        .map_err(|_| anyhow::anyhow!("MaxMind HTTPS request failed"))?;
    if !response.status().is_redirection() {
        return receive(response, limit);
    }
    let url = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .context("missing MaxMind redirect")?;
    let url = storage_url(url)?;
    let response = client
        .get(url)
        .send()
        .map_err(|_| anyhow::anyhow!("MaxMind storage HTTPS request failed"))?;
    receive(response, limit)
}

fn storage_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| anyhow::anyhow!("invalid MaxMind redirect URL"))?;
    ensure!(
        url.scheme() == "https"
            && url.host_str() == Some(STORAGE)
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "unexpected MaxMind redirect destination"
    );
    Ok(url)
}

fn receive(response: Response, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "download returned HTTP {}",
        response.status().as_u16()
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|length| length <= limit as u64),
        "download exceeds byte limit"
    );
    let mut bytes = Vec::new();
    response
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow::anyhow!("read HTTPS response"))?;
    ensure!(bytes.len() <= limit, "download exceeds byte limit");
    Ok(bytes)
}

fn extract(archive: &[u8], name: &str) -> Result<Vec<u8>> {
    let decoder = GzDecoder::new(Cursor::new(archive)).take(MAX_EXPANDED_ARCHIVE + 1);
    let mut tar = tar::Archive::new(decoder);
    let mut selected = None;
    for (index, entry) in tar.entries()?.enumerate() {
        ensure!(index < 32, "MaxMind archive entry limit exceeded");
        let entry = entry?;
        let path = entry.path()?;
        ensure!(
            path.components()
                .all(|part| matches!(part, Component::Normal(_))),
            "unsafe MaxMind archive path"
        );
        ensure!(
            entry.header().entry_type().is_file() || entry.header().entry_type().is_dir(),
            "unexpected MaxMind archive entry"
        );
        let Some(leaf) = path.file_name().and_then(|leaf| leaf.to_str()) else {
            bail!("invalid MaxMind archive entry");
        };
        if leaf == name {
            ensure!(
                entry.header().entry_type().is_file() && selected.is_none(),
                "duplicate or invalid MMDB archive member"
            );
            ensure!(
                entry.size() <= MAX_MMDB as u64,
                "MMDB archive member exceeds byte limit"
            );
            let mut bytes = Vec::with_capacity(entry.size() as usize);
            entry.take(MAX_MMDB as u64 + 1).read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() <= MAX_MMDB,
                "MMDB archive member exceeds byte limit"
            );
            selected = Some(bytes);
        }
    }
    let mut decoder = tar.into_inner();
    io::copy(&mut decoder, &mut io::sink())?;
    ensure!(
        decoder.limit() > 0,
        "expanded MaxMind archive exceeds byte limit"
    );
    selected.context("MaxMind archive is missing the required MMDB")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_the_documented_redirect_and_preserves_signature() {
        let url = format!("https://{STORAGE}/db?signature=fixture");
        assert_eq!(
            storage_url(&url).unwrap().query(),
            Some("signature=fixture")
        );
        for bad in [
            format!("http://{STORAGE}/db"),
            format!("https://{STORAGE}.example.org/db"),
            format!("https://{STORAGE}:444/db"),
            format!("https://user:secret@{STORAGE}/db"),
            "https://127.0.0.1/db".into(),
        ] {
            assert!(storage_url(&bad).is_err());
        }
    }

    #[test]
    fn archive_extracts_one_regular_member_and_rejects_duplicate_or_link() {
        fn archive(entries: &[tar::EntryType]) -> Vec<u8> {
            let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            {
                let mut tar = tar::Builder::new(&mut gzip);
                for kind in entries {
                    let mut header = tar::Header::new_gnu();
                    header.set_entry_type(*kind);
                    header.set_path("fixture/GeoLite2-ASN.mmdb").unwrap();
                    header.set_size(3);
                    header.set_cksum();
                    tar.append(&header, &b"abc"[..]).unwrap();
                }
                tar.finish().unwrap();
            }
            gzip.finish().unwrap()
        }
        let name = "GeoLite2-ASN.mmdb";
        assert_eq!(
            extract(&archive(&[tar::EntryType::Regular]), name).unwrap(),
            b"abc"
        );
        assert!(
            extract(
                &archive(&[tar::EntryType::Regular, tar::EntryType::Regular]),
                name
            )
            .is_err()
        );
        assert!(extract(&archive(&[tar::EntryType::Symlink]), name).is_err());
        assert!(extract(&archive(&[tar::EntryType::Regular]), "missing.mmdb").is_err());
    }
}
