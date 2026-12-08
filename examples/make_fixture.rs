//! Generate synthetic MMDBs for local verification and benchmarking.

use std::{
    env, fs,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use mmdb_writer::{MetadataPointers, Value, Writer};
use streamera_geoip_format::{ASN_DB, CITY_DB, COUNTRY_DB};

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let path = args
        .next()
        .context("usage: make_fixture <new-directory> <pairs>")?;
    let pairs: u32 = args
        .next()
        .and_then(|s| s.into_string().ok())
        .context("missing prefix pairs")?
        .parse()?;
    ensure!(
        (1..=600_000).contains(&pairs) && args.next().is_none(),
        "expected 1 to 600000 prefix pairs"
    );
    let path = Path::new(&path);
    fs::create_dir(path)?;
    for (name, kind) in [
        (COUNTRY_DB, "GeoLite2-Country"),
        (CITY_DB, "GeoLite2-City"),
        (ASN_DB, "GeoLite2-ASN"),
    ] {
        let mut writer = Writer::builder(kind)
            .description(&[("en", "Synthetic development fixture")])
            .build_epoch(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
            .metadata_pointers(MetadataPointers::Disabled)
            .build();
        for n in 0..pairs {
            let v4 = IpNet::V4(Ipv4Net::new(Ipv4Addr::from(0x0a00_0000 + n * 32), 27)?);
            let v6 = IpNet::V6(Ipv6Net::new(
                Ipv6Addr::from(
                    0x2001_0db8_0000_0000_0000_0000_0000_0000u128 + (u128::from(n) << 64),
                ),
                64,
            )?);
            let country = || Value::map([("iso_code", if n % 2 == 0 { "AL" } else { "PL" })]);
            let row = match name {
                COUNTRY_DB => Value::map([("country", country())]),
                CITY_DB => Value::map([
                    ("country", country()),
                    ("city", Value::map([("geoname_id", n % 8192 + 1)])),
                ]),
                _ => Value::map([
                    ("autonomous_system_number", Value::U32(64512 + n % 1024)),
                    (
                        "autonomous_system_organization",
                        Value::from(format!("Fixture AS {}", n % 1024)),
                    ),
                ]),
            };
            writer.insert_value(v4, row.clone())?;
            writer.insert_value(v6, row)?;
        }
        writer.write_to(fs::File::create_new(path.join(name))?)?;
    }
    Ok(())
}
