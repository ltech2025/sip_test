mod acquire;
mod build;
mod enrichment;

use std::{env, ffi::OsString, path::Path, process::ExitCode};

use anyhow::{Result, bail, ensure};
use streamera_geoip_format::{Distribution, verify_export};

use enrichment::Config;

const HELP: &str = "STREAMERA GeoIP Builder

  streamera-geoip-builder acquire <new-input-dir> [source-config.json]
  streamera-geoip-builder build   <input-dir> <export-root> [source-config.json]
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
    let paths = |arg| args.get(arg).map(Path::new);
    match (args.first().and_then(|arg| arg.to_str()), args.len()) {
        (None | Some("--help" | "-h"), 0..=1) => print!("{HELP}"),
        (Some("acquire"), 2..=3) => acquire::acquire(Path::new(&args[1]), Config::load(paths(2))?)?,
        (Some("build"), 3..=4) => {
            let generation = build::build(
                Path::new(&args[1]),
                Path::new(&args[2]),
                Config::load(paths(3))?,
            )?;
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
                "export source authorizations do not cover the requested distribution"
            );
            println!("{}", manifest.generation);
        }
        _ => bail!("{HELP}"),
    }
    Ok(())
}
