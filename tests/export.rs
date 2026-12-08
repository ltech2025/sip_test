use std::{
    fs::{self, File},
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{Duration, UNIX_EPOCH},
};

use mmdb_writer::{MetadataPointers, Writer};
use serde_json::{Value, json};
use streamera_geoip_format::{
    ASN_DB, CATALOG_FILE, CITY_DB, COUNTRY_DB, Catalog, Evidence, ISP_DB, Isp, MANIFEST_FILE,
    Source, assemble_manifest, read_file, verify_export,
};

fn write_mmdb(path: &Path, kind: &str, entries: &[(&str, Value)]) {
    let mut writer = Writer::builder(kind)
        .description(&[("en", "Test fixture")])
        .build_epoch(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        .metadata_pointers(MetadataPointers::Disabled)
        .build();
    for (cidr, row) in entries {
        writer
            .insert_value(cidr.parse::<ipnet::IpNet>().unwrap(), fixture_value(row))
            .unwrap();
    }
    writer.write_to(File::create_new(path).unwrap()).unwrap();
}

fn fixture_value(value: &Value) -> mmdb_writer::Value {
    match value {
        Value::Object(fields) => mmdb_writer::Value::map(
            fields
                .iter()
                .map(|(key, value)| (key.clone(), fixture_value(value))),
        ),
        Value::String(value) => mmdb_writer::Value::from(value.as_str()),
        Value::Number(value) => {
            mmdb_writer::Value::U32(u32::try_from(value.as_u64().unwrap()).unwrap())
        }
        _ => panic!("fixture value has no MMDB encoding here"),
    }
}

fn cli(args: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_streamera-geoip-builder"))
        .args(args)
        .output()
        .unwrap()
}

fn fixture(dir: &Path) {
    fs::create_dir(dir).unwrap();
    write_mmdb(
        &dir.join(COUNTRY_DB),
        "GeoLite2-Country",
        &[("198.51.100.0/24", json!({"country":{"iso_code":"AL"}}))],
    );
    write_mmdb(
        &dir.join(CITY_DB),
        "GeoLite2-City",
        &[(
            "198.51.100.0/24",
            json!({"country":{"iso_code":"AL"},"city":{"geoname_id":1}}),
        )],
    );
    let asn = |n, name| json!({"autonomous_system_number":n,"autonomous_system_organization":name});
    write_mmdb(
        &dir.join(ASN_DB),
        "GeoLite2-ASN",
        &[
            ("198.51.100.0/24", asn(64512, "Example AS")),
            ("198.51.100.64/26", asn(64512, "Example  AS")),
            ("198.51.100.128/25", asn(64513, "Second AS")),
            ("2001:db8::/32", asn(64512, "Example AS")),
            ("2001:db8:ffff::/48", asn(64514, "Unknown")),
        ],
    );
}

fn build(dir: &Path, exports: &Path, config: Option<&Path>) -> PathBuf {
    fs::create_dir_all(exports).unwrap();
    let mut args = vec![Path::new("build"), dir, exports];
    args.extend(config);
    let result = cli(&args);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    exports.join(String::from_utf8(result.stdout).unwrap().trim())
}

fn lookup(output: &Path, address: &str) -> Option<Isp> {
    let source = fs::read(output.join(ISP_DB)).unwrap();
    let reader = maxminddb::Reader::from_source(source).unwrap();
    reader
        .lookup(address.parse::<IpAddr>().unwrap())
        .unwrap()
        .decode()
        .unwrap()
}

#[test]
fn cli_builds_dual_stack_with_asn_fallback_and_is_reproducible() {
    let work = tempfile::tempdir().unwrap();
    let input = work.path().join("inputs");
    fixture(&input);
    let x = build(&input, &work.path().join("one"), None);
    let y = build(&input, &work.path().join("two"), None);
    assert_eq!(x.file_name(), y.file_name());
    assert_eq!(
        fs::read(x.join(ISP_DB)).unwrap(),
        fs::read(y.join(ISP_DB)).unwrap()
    );
    assert_eq!(
        fs::read(x.join(MANIFEST_FILE)).unwrap(),
        fs::read(y.join(MANIFEST_FILE)).unwrap()
    );
    for file in [COUNTRY_DB, CITY_DB, ASN_DB] {
        assert_eq!(
            fs::read(x.join(file)).unwrap(),
            fs::read(input.join(file)).unwrap()
        );
    }
    let v4 = lookup(&x, "198.51.100.4").unwrap();
    assert_eq!(
        (v4.asn, v4.label.as_str(), v4.evidence),
        (64512, "Example AS", Evidence::AsOrganization)
    );
    assert_eq!(lookup(&x, "198.51.100.144").unwrap().asn, 64513);
    assert_eq!(lookup(&x, "2001:db8::1").unwrap().label, "Example AS");
    assert_eq!(
        lookup(&x, "::ffff:198.51.100.4").unwrap().label,
        "Example AS"
    );
    assert!(lookup(&x, "2001:db8:ffff::1").is_none());
    assert!(lookup(&x, "203.0.113.1").is_none());
    let catalog: Catalog =
        serde_json::from_slice(&fs::read(x.join(CATALOG_FILE)).unwrap()).unwrap();
    assert_eq!(catalog.entries[0].coverage.ipv4_addresses, 128);
    assert_eq!(
        catalog.entries[2].coverage.ipv6_addresses,
        "1208925819614629174706176"
    );
    assert!(cli(&[Path::new("verify"), &x]).status.success());
    assert!(
        !cli(&[Path::new("verify"), &x, Path::new("public")])
            .status
            .success()
    );
}

#[test]
fn authorized_enrichment_has_strict_precedence_and_license_scope() {
    use std::io::Write as _;
    let work = tempfile::tempdir().unwrap();
    let input = work.path().join("inputs");
    fixture(&input);
    let supplements = input.join("enrichment");
    fs::create_dir(&supplements).unwrap();
    fs::write(
        supplements.join("ripe-asnames.txt"),
        "64512 EXAMPLE-AS - RIPE Network, NL\n",
    )
    .unwrap();
    for registry in ["ripencc", "arin", "apnic", "lacnic", "afrinic"] {
        fs::write(
            supplements.join(format!("delegated-{registry}.txt")),
            format!("{registry}|AL|asn|64512|1|20261208|assigned|opaque\n"),
        )
        .unwrap();
    }
    fs::write(supplements.join("peeringdb-net.json"), br#"{"data":[{"asn":64512,"name":"PDB Network","website":"https://www.example.org","info_types":["NSP","Content"]}]}"#).unwrap();
    fs::write(supplements.join("verified-isp.json"), br#"[{"prefix":"198.51.100.0/25","isp":"Verified A"},{"prefix":"198.51.100.64/26","isp":"Verified B"}]"#).unwrap();
    for (name, data) in [
        ("ripe-aut-num.gz", "aut-num: AS64513\norg: EXAMPLE-RIPE\n"),
        (
            "ripe-organisation.gz",
            "organisation: EXAMPLE-RIPE\nabuse-mailbox: hostmaster@second.example\n",
        ),
        ("apnic-aut-num.gz", "aut-num: AS64513\norg: EXAMPLE-APNIC\n"),
        (
            "apnic-organisation.gz",
            "organisation: EXAMPLE-APNIC\nabuse-mailbox: noc@apnic.example\n",
        ),
        (
            "afrinic-whois.gz",
            "aut-num: AS64514\nabuse-mailbox: noc@afrinic.example\n",
        ),
    ] {
        let file = File::create(supplements.join(name)).unwrap();
        let mut gzip = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        gzip.write_all(data.as_bytes()).unwrap();
        gzip.finish().unwrap();
    }
    let grant = json!({"authorization":"SYNTHETIC-TEST","distribution":"customers"});
    let sources = [
        "ripe_asnames",
        "ripe_delegated",
        "arin_delegated",
        "apnic_delegated",
        "lacnic_delegated",
        "afrinic_delegated",
        "peeringdb",
        "ripe_whois",
        "apnic_whois",
        "afrinic_whois",
        "verified_isp",
    ]
    .into_iter()
    .map(|id| (id.to_owned(), grant.clone()))
    .collect::<serde_json::Map<_, _>>();
    let config = work.path().join("config.json");
    fs::write(
        &config,
        serde_json::to_vec(&json!({"geolite": grant,"sources":sources})).unwrap(),
    )
    .unwrap();
    let x = build(&input, &work.path().join("export"), Some(&config));
    assert_eq!(lookup(&x, "198.51.100.4").unwrap().label, "Verified A");
    assert_eq!(lookup(&x, "198.51.100.64").unwrap().label, "Verified B");
    assert_eq!(
        lookup(&x, "2001:db8::1").unwrap().source,
        Source::RipeAsnames
    );
    let catalog: Catalog =
        serde_json::from_slice(&fs::read(x.join(CATALOG_FILE)).unwrap()).unwrap();
    let row = &catalog.entries[0];
    assert_eq!(
        row.registration_country.as_ref().unwrap().source,
        Source::RipeDelegated
    );
    assert_eq!(row.domain.as_ref().unwrap().value, "example.org");
    assert_eq!(
        row.network_type.as_ref().unwrap().value,
        "content, network_service_provider"
    );
    assert_eq!(
        catalog.entries[1].domain.as_ref().unwrap().value,
        "second.example"
    );
    assert_eq!(
        catalog.entries[2].domain.as_ref().unwrap().source,
        Source::AfrinicWhois
    );
    assert!(
        cli(&[Path::new("verify"), &x, Path::new("customers")])
            .status
            .success()
    );
    assert!(
        !cli(&[Path::new("verify"), &x, Path::new("public")])
            .status
            .success()
    );
    // An enabled missing source or exact-prefix conflict aborts before publication.
    let outputs = work.path().join("rejected");
    fs::create_dir(&outputs).unwrap();
    fs::write(
        supplements.join("verified-isp.json"),
        br#"[{"prefix":"198.51.100.0/25","isp":"A"},{"prefix":"198.51.100.0/25","isp":"B"}]"#,
    )
    .unwrap();
    let args = [Path::new("build"), &input, &outputs, &config];
    assert!(!cli(&args).status.success());
    fs::remove_file(supplements.join("verified-isp.json")).unwrap();
    assert!(!cli(&args).status.success());
    assert_eq!(fs::read_dir(&outputs).unwrap().count(), 0);
}

#[test]
fn rejects_wrong_edition_bad_city_oversized_inputs_and_invalid_exports() {
    let work = tempfile::tempdir().unwrap();
    let input = work.path().join("inputs");
    let exports = work.path().join("exports");
    fixture(&input);
    let x = build(&input, &exports, None);
    let sources = verify_export(&x).unwrap().sources;
    let mut catalogue: Catalog =
        serde_json::from_slice(&fs::read(x.join(CATALOG_FILE)).unwrap()).unwrap();
    catalogue.entries[0].organization.as_mut().unwrap().value = "Fabricated name".into();
    fs::write(
        x.join(CATALOG_FILE),
        serde_json::to_vec(&catalogue).unwrap(),
    )
    .unwrap();
    assert!(verify_export(&x).is_err());
    assert!(assemble_manifest(&x, sources).is_err());
    assert!(!cli(&[Path::new("verify"), &x]).status.success());
    let args = [Path::new("build"), &input, &exports];
    fs::remove_file(input.join(CITY_DB)).unwrap();
    write_mmdb(
        &input.join(CITY_DB),
        "GeoLite2-City",
        &[("198.51.100.0/24", json!({"country":{"iso_code":"AL"}}))],
    );
    assert!(!cli(&args).status.success());
    fs::copy(input.join(COUNTRY_DB), input.join(CITY_DB)).unwrap();
    assert!(!cli(&args).status.success());
    File::options()
        .write(true)
        .open(input.join(ASN_DB))
        .unwrap()
        .set_len(128 * 1024 * 1024 + 1)
        .unwrap();
    assert!(!cli(&args).status.success());
    assert_eq!(fs::read_dir(&exports).unwrap().count(), 1);
}

#[test]
fn protected_input_rejects_link_and_enforces_byte_boundary() {
    let work = tempfile::tempdir().unwrap();
    let file = work.path().join("regular");
    let link = work.path().join("link");
    fs::write(&file, b"1234").unwrap();
    assert_eq!(read_file(&file, 4).unwrap(), b"1234");
    assert!(read_file(&file, 3).is_err());
    fs::hard_link(&file, &link).unwrap();
    assert!(read_file(&link, 4).is_err());
    #[cfg(unix)]
    {
        let symlink = work.path().join("symlink");
        std::os::unix::fs::symlink(&file, &symlink).unwrap();
        assert!(read_file(&symlink, 4).is_err());
    }
}
