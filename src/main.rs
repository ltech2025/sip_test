mod acquire;
mod build;
mod enrichment;

use std::{env, ffi::OsString, path::Path, process::ExitCode};

use anyhow::{Result, bail, ensure};
use streamera_geoip_format::{Distribution, verify_export};

use enrichment::{Policy, permits_public};

const HELP: &str = "STREAMERA GeoIP Builder

  streamera-geoip-builder acquire <new-input-dir> [--public]
  streamera-geoip-builder build   <input-dir> <export-root> [--public|--local-enrichment]
  streamera-geoip-builder verify  <generation-dir> [internal|customers|public]
";

fn main() -> ExitCode {
    match run(env::args_os().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("GeoIP: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<OsString>) -> Result<()> {
    match (args.first().and_then(|arg| arg.to_str()), args.len()) {
        (None | Some("--help" | "-h"), 0..=1) => print!("{HELP}"),
        (Some("acquire"), 2..=3) => {
            let policy = match args.get(2) {
                None => Policy::Internal,
                Some(flag) if flag == "--public" => Policy::Public,
                _ => bail!("{HELP}"),
            };
            acquire::acquire(Path::new(&args[1]), policy)?;
        }
        (Some("build"), 3..=4) => {
            let policy = match args.get(3) {
                None => Policy::Internal,
                Some(flag) if flag == "--public" => Policy::Public,
                Some(flag) if flag == "--local-enrichment" => Policy::LocalEnrichment,
                _ => bail!("{HELP}"),
            };
            let generation = build::build(Path::new(&args[1]), Path::new(&args[2]), policy)?;
            println!("{generation}");
        }
        (Some("verify"), 2..=3) => {
            let scope = match args.get(2).map(|arg| arg.to_str()) {
                None | Some(Some("internal")) => Distribution::Internal,
                Some(Some("customers")) => Distribution::Customers,
                Some(Some("public")) => Distribution::Public,
                _ => bail!("invalid export distribution scope"),
            };
            let manifest = verify_export(Path::new(&args[1]))?;
            ensure!(
                manifest.permits(scope),
                "export source policy does not cover the requested distribution"
            );
            if scope == Distribution::Public {
                ensure!(
                    permits_public(&manifest.sources),
                    "export is outside the public source policy"
                );
            }
            println!("{}", manifest.generation);
        }
        _ => bail!("{HELP}"),
    }
    Ok(())
}
