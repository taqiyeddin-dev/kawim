use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

/// kawim — See Beyond the Binary.
///
/// Behavioral contract diffing for closed-source binaries: inspect a
/// binary's exported symbols, extract a YAML behavioral contract, and
/// verify a newer binary against that contract. Initial MVP, not the
/// final product (see README.md).
#[derive(Parser)]
#[command(name = "kawim", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List the exported symbols of a binary (ELF, PE, or Mach-O).
    Inspect {
        /// Path to the binary (.so, .dll, .dylib, executable, ...).
        path: PathBuf,
        /// Only show symbols whose name contains this text (case-sensitive).
        #[arg(long, value_name = "TEXT")]
        filter: Option<String>,
        /// Emit machine-readable JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Extract a YAML behavioral contract from a binary.
    ///
    /// The contract is a deterministic snapshot (no timestamps, no
    /// absolute paths) of exported symbols, GNU versions, sizes, and
    /// immediate constants from x86/x86-64 disassembly.
    Extract {
        /// Path to the binary (.so, .dll, .dylib, executable, ...).
        path: PathBuf,
        /// Write the contract to this file instead of stdout.
        #[arg(long, short, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Only include symbols whose name contains this text.
        /// Extract the full contract for `verify`.
        #[arg(long, value_name = "TEXT")]
        filter: Option<String>,
    },
    /// Verify a binary against a previously extracted contract.
    ///
    /// Exit codes: 0 = no breaking changes, 2 = breaking changes
    /// found, 1 = error. Address-only changes are ignored.
    Verify {
        /// Path to the newer binary to check.
        path: PathBuf,
        /// Contract YAML produced by `kawim extract`.
        #[arg(long, value_name = "CONTRACT.yaml")]
        against: PathBuf,
        /// Report format.
        #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
        format: ReportFormat,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ReportFormat {
    Text,
    Markdown,
    Json,
}

/// Write text to stdout through a locked handle, treating a closed
/// pipe (e.g. `kawim inspect libc.so.6 | head`) as success rather
/// than panicking the way `println!` would on EPIPE.
fn write_stdout(text: &str) -> Result<()> {
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let result = out.write_all(text.as_bytes()).and_then(|()| out.flush());
    match result {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn run() -> Result<u8> {
    let cli = Cli::parse();
    match cli.command {
        Command::Inspect { path, filter, json } => {
            let report = kawim::inspect(&path, filter.as_deref())?;
            let text = if json {
                format!("{}\n", serde_json::to_string_pretty(&report)?)
            } else {
                let mut text = format!("{} ({})\n", report.file, report.format);
                text.push_str(&format!("{} exported symbol(s)\n", report.count));
                for s in &report.symbols {
                    let version = match &s.version {
                        // @@ = default version, @ = compatibility version.
                        Some(v) if s.default_version => format!("@@{v}"),
                        Some(v) => format!("@{v}"),
                        None => String::new(),
                    };
                    let arch = match &s.arch {
                        Some(a) => format!(" [{a}]"),
                        None => String::new(),
                    };
                    text.push_str(&format!(
                        "  {:#018x}  {:>8}  {:<8} {:<6} {}{}{}\n",
                        s.address, s.size, s.kind, s.binding, s.name, version, arch
                    ));
                }
                text
            };
            write_stdout(&text)?;
            Ok(0)
        }
        Command::Extract {
            path,
            output,
            filter,
        } => {
            let contract = kawim::extract(&path, filter.as_deref())?;
            let yaml = contract.to_yaml()?;
            match output {
                Some(output) => {
                    std::fs::write(&output, yaml)
                        .with_context(|| format!("cannot write '{}'", output.display()))?;
                    eprintln!(
                        "wrote contract for {} symbol(s) to {}",
                        contract.symbols.len(),
                        output.display()
                    );
                }
                None => write_stdout(&yaml)?,
            }
            Ok(0)
        }
        Command::Verify {
            path,
            against,
            format,
        } => {
            let yaml = std::fs::read_to_string(&against)
                .with_context(|| format!("cannot read contract '{}'", against.display()))?;
            let contract = kawim::parse_contract(&yaml)
                .with_context(|| format!("invalid contract '{}'", against.display()))?;
            let report = kawim::verify(&path, &contract)?;
            let text = match format {
                ReportFormat::Text => kawim::render_verify_text(&report),
                ReportFormat::Markdown => kawim::render_verify_markdown(&report),
                ReportFormat::Json => format!("{}\n", serde_json::to_string_pretty(&report)?),
            };
            write_stdout(&text)?;
            // CI-friendly: breaking changes are a distinct exit code,
            // not a generic error.
            Ok(if report.has_breaking() { 2 } else { 0 })
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
