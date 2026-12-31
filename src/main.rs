use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

/// kawim — See Beyond the Binary.
///
/// Behavioral contract diffing for closed-source binaries: inspect a
/// binary's exported symbols, extract a YAML behavioral contract, and
/// verify a newer binary against that contract. When DWARF or PDB
/// debug info is present, function signatures are extracted and diffed.
/// Not the final product (see README.md).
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
        /// Also extract function signatures from debug info
        /// (DWARF for ELF/Mach-O, PDB for PE).
        #[arg(long)]
        signatures: bool,
        /// DWARF source: a .dSYM bundle or a separate ELF/Mach-O
        /// file carrying DWARF. Default: embedded DWARF, then a
        /// discovered separate debug file (.gnu_debuglink /
        /// build-id in standard locations), then a sibling
        /// <file>.dSYM.
        #[arg(long, value_name = "PATH")]
        debug_info: Option<PathBuf>,
        /// Additional root to search for separate debug files
        /// (.build-id layout and mirrored paths), repeatable,
        /// searched in the order given before /usr/lib/debug.
        #[arg(long = "debug-dir", value_name = "DIR")]
        debug_dirs: Vec<PathBuf>,
        /// Do not search standard locations for a separate debug
        /// file (.gnu_debuglink / build-id). For
        /// machine-independent contracts in CI.
        #[arg(long = "no-debug-discovery")]
        no_debug_discovery: bool,
        /// PDB file for PE binaries, verified against the binary's
        /// CodeView GUID/age. Default: a same-stem sibling PDB.
        #[arg(long, value_name = "FILE")]
        pdb: Option<PathBuf>,
    },
    /// Extract a YAML behavioral contract from a binary.
    ///
    /// The contract is a deterministic snapshot (no timestamps, no
    /// absolute paths) of exported symbols, GNU versions, sizes,
    /// immediate constants from x86/x86-64 disassembly, and function
    /// signatures when DWARF/PDB debug info is present.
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
        /// DWARF source: a .dSYM bundle or a separate ELF/Mach-O
        /// file carrying DWARF. Default: embedded DWARF, then a
        /// discovered separate debug file (.gnu_debuglink /
        /// build-id in standard locations), then a sibling
        /// <file>.dSYM.
        #[arg(long, value_name = "PATH")]
        debug_info: Option<PathBuf>,
        /// Additional root to search for separate debug files
        /// (.build-id layout and mirrored paths), repeatable,
        /// searched in the order given before /usr/lib/debug.
        #[arg(long = "debug-dir", value_name = "DIR")]
        debug_dirs: Vec<PathBuf>,
        /// Do not search standard locations for a separate debug
        /// file (.gnu_debuglink / build-id). For
        /// machine-independent contracts in CI.
        #[arg(long = "no-debug-discovery")]
        no_debug_discovery: bool,
        /// PDB file for PE binaries, verified against the binary's
        /// CodeView GUID/age. Default: a same-stem sibling PDB.
        #[arg(long, value_name = "FILE")]
        pdb: Option<PathBuf>,
        /// Declare an aggregate type public/observable
        /// (repeatable): its layout changes are breaking.
        #[arg(long = "public-type", value_name = "NAME")]
        public_types: Vec<String>,
        /// Declare an aggregate type internal (repeatable):
        /// excluded from layout diffing.
        #[arg(long = "suppress-type", value_name = "NAME")]
        suppressed_types: Vec<String>,
    },
    /// Verify a binary against a previously extracted contract.
    ///
    /// Exit codes: 0 = no breaking changes in the checked
    /// surface, 2 = breaking changes found or verdict UNVERIFIED
    /// (a recorded surface could not be checked at all), 1 =
    /// error. Address-only changes are ignored.
    Verify {
        /// Path to the newer binary to check.
        path: PathBuf,
        /// Contract YAML produced by `kawim extract`.
        #[arg(long, value_name = "CONTRACT.yaml")]
        against: PathBuf,
        /// Report format.
        #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
        format: ReportFormat,
        /// DWARF source for the newer binary: a .dSYM bundle or a
        /// separate ELF/Mach-O file carrying DWARF. Default:
        /// embedded DWARF, then a discovered separate debug file
        /// (.gnu_debuglink / build-id in standard locations).
        #[arg(long, value_name = "PATH")]
        debug_info: Option<PathBuf>,
        /// Additional root to search for the newer binary's
        /// separate debug file (.build-id layout and mirrored
        /// paths), repeatable, searched in the order given
        /// before /usr/lib/debug.
        #[arg(long = "debug-dir", value_name = "DIR")]
        debug_dirs: Vec<PathBuf>,
        /// Do not search standard locations for the newer
        /// binary's separate debug file (.gnu_debuglink /
        /// build-id).
        #[arg(long = "no-debug-discovery")]
        no_debug_discovery: bool,
        /// PDB file for PE binaries, verified against the binary's
        /// CodeView GUID/age. Default: a same-stem sibling PDB.
        #[arg(long, value_name = "FILE")]
        pdb: Option<PathBuf>,
        /// Treat signatures that cannot be verified in the new
        /// binary (stripped, missing debug info, unresolved types)
        /// as breaking instead of suspicious.
        #[arg(long)]
        strict_signatures: bool,
        /// Fail if the new binary's signature coverage is below
        /// this percentage (0-100).
        #[arg(long, value_name = "0-100", allow_hyphen_values = true)]
        min_signature_coverage: Option<String>,
        /// Strict noexcept mode: any C++ function whose noexcept
        /// is neither recorded in debug info nor proven by
        /// unwind/LSDA evidence, on either side, makes the
        /// verdict UNVERIFIED (exit 2). By default the verdict
        /// instead states the unproven C++ counts explicitly and
        /// stays exit 0, because most exported C++ functions in
        /// real libraries carry no noexcept evidence at all.
        #[arg(long)]
        strict_noexcept: bool,
        /// Verify-time override: declare an aggregate type
        /// public/observable (repeatable).
        #[arg(long = "public-type", value_name = "NAME")]
        public_types: Vec<String>,
        /// Verify-time override: declare an aggregate type
        /// internal (repeatable).
        #[arg(long = "suppress-type", value_name = "NAME")]
        suppressed_types: Vec<String>,
    },
    /// Behavioral witnesses: execute old and new binaries in
    /// child harness processes and report proven behavioral
    /// differences. Opt-in; `verify` never executes anything.
    /// Linux only in this version. The harness is not a sandbox:
    /// target code runs as the same user with full filesystem
    /// and network access; only run binaries you trust.
    ///
    /// Exit codes: 0 = no witness found within budget (coverage,
    /// not proof of compatibility), 2 = breaking, proven by a
    /// behavioral witness, 1 = error.
    Witness {
        /// Path to the older binary.
        #[arg(long, value_name = "PATH")]
        old: PathBuf,
        /// Path to the newer binary.
        #[arg(long, value_name = "PATH")]
        new: PathBuf,
        /// Witness only this symbol (repeatable).
        #[arg(long = "symbol", value_name = "NAME")]
        symbols: Vec<String>,
        /// Witness all common exported functions.
        #[arg(long)]
        all: bool,
        /// Max inputs tried per symbol (at least 1).
        #[arg(long, default_value_t = 64)]
        budget: usize,
        /// PRNG seed for the randomized input tail.
        #[arg(long, default_value_t = 0x6b6177696d)]
        seed: u64,
        /// Per-call timeout in milliseconds (at least 1).
        #[arg(long, default_value_t = 250)]
        timeout: u64,
        /// Probe signature-less symbols as single-integer-arg.
        #[arg(long)]
        unsafe_probe: bool,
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

/// Write a line to stderr, ignoring a closed pipe instead of
/// panicking the way `eprintln!` would on EPIPE (audit item 27).
fn write_stderr(text: &str) {
    let stderr = io::stderr();
    let mut out = stderr.lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.write_all(b"\n");
}

fn run() -> Result<u8> {
    // Hidden harness mode for `witness`: loads one target library
    // and answers call requests. Never user-facing.
    let raw: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if raw
        .get(1)
        .map(|a| a == "__witness-harness")
        .unwrap_or(false)
    {
        let library = raw
            .get(2)
            .ok_or_else(|| anyhow::anyhow!("harness needs a library path"))?;
        kawim::witness_harness_main(std::path::Path::new(library))?;
        return Ok(0);
    }
    let cli = Cli::parse();
    match cli.command {
        Command::Inspect {
            path,
            filter,
            json,
            signatures,
            debug_info,
            debug_dirs,
            no_debug_discovery,
            pdb,
        } => {
            let options = kawim::ExtractOptions {
                debug_info,
                debug_dirs,
                debug_discovery: !no_debug_discovery,
                pdb,
                public_types: Vec::new(),
                suppressed_types: Vec::new(),
            };
            let report =
                kawim::inspect_with_options(&path, filter.as_deref(), signatures, &options)?;
            if let Some(info) = &report.debug_info {
                for warning in &info.warnings {
                    write_stderr(&format!("warning: {}", kawim::sanitize_terminal(warning)));
                }
            }
            for note in &report.transient_notes {
                write_stderr(&format!("note: {}", kawim::sanitize_terminal(note)));
            }
            let text = if json {
                format!("{}\n", serde_json::to_string_pretty(&report)?)
            } else {
                let mut text = format!(
                    "{} ({})\n",
                    kawim::sanitize_terminal(&report.file),
                    kawim::sanitize_terminal(&report.format)
                );
                text.push_str(&format!("{} exported symbol(s)\n", report.count));
                if let Some(debug_info) = &report.debug_info {
                    let debug_note = if debug_info.kind == "none" {
                        "no debug info".to_string()
                    } else {
                        format!(
                            "debug info: {}, {}",
                            kawim::sanitize_terminal(&debug_info.kind),
                            kawim::sanitize_terminal(&debug_info.origin)
                        )
                    };
                    text.push_str(&format!(
                        "Signatures: {}/{} exported functions ({}); layouts {}/{} aggregates resolved; noexcept recorded for {}/{}, proven for {}/{} functions\n",
                        debug_info.signatures,
                        debug_info.functions,
                        debug_note,
                        debug_info.layouts_resolved,
                        debug_info.aggregates,
                        debug_info.noexcept_known,
                        debug_info.signatures,
                        debug_info.noexcept_proven,
                        debug_info.functions
                    ));
                }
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
                        s.address,
                        s.size,
                        kawim::sanitize_terminal(&s.kind),
                        kawim::sanitize_terminal(&s.binding),
                        kawim::sanitize_terminal(&s.name),
                        kawim::sanitize_terminal(&version),
                        kawim::sanitize_terminal(&arch)
                    ));
                    if let Some(sig) = &s.signature {
                        text.push_str(&format!(
                            "      {} [{} via {}]\n",
                            kawim::sanitize_terminal(&sig.display()),
                            kawim::sanitize_terminal(&sig.source),
                            kawim::sanitize_terminal(&sig.matched_by)
                        ));
                    }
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
            debug_info,
            debug_dirs,
            no_debug_discovery,
            pdb,
            public_types,
            suppressed_types,
        } => {
            let options = kawim::ExtractOptions {
                debug_info,
                debug_dirs,
                debug_discovery: !no_debug_discovery,
                pdb,
                public_types,
                suppressed_types,
            };
            let contract = kawim::extract_with_options(&path, filter.as_deref(), &options)?;
            if let Some(info) = &contract.source.debug_info {
                for warning in &info.warnings {
                    write_stderr(&format!("warning: {}", kawim::sanitize_terminal(warning)));
                }
            }
            for note in &contract.transient_notes {
                write_stderr(&format!("note: {}", kawim::sanitize_terminal(note)));
            }
            let yaml = contract.to_yaml()?;
            match output {
                Some(output) => {
                    kawim::write_contract_atomic(&output, &yaml)?;
                    let coverage = kawim::contract_coverage(&contract);
                    let debug_note = match &contract.source.debug_info {
                        Some(info) if info.kind != "none" => {
                            format!(" (debug info: {}, {})", info.kind, info.origin)
                        }
                        _ => " (no debug info)".to_string(),
                    };
                    let layouts = kawim::contract_layout_coverage(&contract);
                    let noexcept = kawim::contract_noexcept_coverage(&contract);
                    write_stderr(&format!(
                        "wrote contract for {} symbol(s) to {}; signatures for {}/{} exported functions; layouts {}/{} aggregates resolved; noexcept recorded for {}/{}{}",
                        contract.symbols.len(),
                        kawim::sanitize_terminal(&output.display().to_string()),
                        coverage.signatures,
                        coverage.functions,
                        layouts.resolved,
                        layouts.aggregates,
                        noexcept.signatures,
                        noexcept.functions,
                        debug_note
                    ));
                }
                None => write_stdout(&yaml)?,
            }
            Ok(0)
        }
        Command::Verify {
            path,
            against,
            format,
            debug_info,
            debug_dirs,
            no_debug_discovery,
            pdb,
            strict_signatures,
            min_signature_coverage,
            strict_noexcept,
            public_types,
            suppressed_types,
        } => {
            let min_signature_coverage = match min_signature_coverage {
                None => None,
                Some(value) => Some(value.parse::<u8>().ok().filter(|v| *v <= 100).ok_or_else(
                    || {
                        anyhow::anyhow!(
                            "invalid --min-signature-coverage value '{value}': expected an integer percentage from 0 to 100"
                        )
                    },
                )?),
            };
            let options = kawim::ExtractOptions {
                debug_info,
                debug_dirs,
                debug_discovery: !no_debug_discovery,
                pdb,
                public_types: Vec::new(),
                suppressed_types: Vec::new(),
            };
            let verify_options = kawim::VerifyOptions {
                strict_signatures,
                min_signature_coverage,
                strict_noexcept,
                public_types,
                suppressed_types,
            };
            // Bounded read on the opened handle; special files and
            // oversized contracts are rejected, never read unbounded.
            let contract = kawim::load_contract(&against)?;
            let report =
                kawim::verify_with_all_options(&path, &contract, &options, &verify_options)?;
            for note in &report.transient_notes {
                write_stderr(&format!("note: {}", kawim::sanitize_terminal(note)));
            }
            let text = match format {
                ReportFormat::Text => kawim::render_verify_text(&report),
                ReportFormat::Markdown => kawim::render_verify_markdown(&report),
                ReportFormat::Json => format!("{}\n", serde_json::to_string_pretty(&report)?),
            };
            write_stdout(&text)?;
            // CI-friendly: breaking changes are a distinct exit code,
            // not a generic error.
            Ok(report.exit_code())
        }
        Command::Witness {
            old,
            new,
            symbols,
            all,
            budget,
            seed,
            timeout,
            unsafe_probe,
            format,
        } => {
            write_stderr(&format!(
                "witness: executing {} and {} in child harness processes (not a sandbox: same user, full filesystem/network access)",
                kawim::sanitize_terminal(&old.display().to_string()),
                kawim::sanitize_terminal(&new.display().to_string())
            ));
            let options = kawim::WitnessOptions {
                symbols,
                all,
                budget,
                seed,
                timeout_ms: timeout,
                unsafe_probe,
            };
            let report = kawim::witness(&old, &new, &options)?;
            let text = match format {
                ReportFormat::Json => format!("{}\n", serde_json::to_string_pretty(&report)?),
                ReportFormat::Markdown => kawim::render_witness_markdown(&report),
                ReportFormat::Text => kawim::render_witness_text(&report),
            };
            write_stdout(&text)?;
            Ok(report.exit_code())
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            write_stderr(&format!(
                "error: {}",
                kawim::sanitize_terminal(&format!("{err:#}"))
            ));
            ExitCode::FAILURE
        }
    }
}
