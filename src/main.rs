use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use orgctx::standards::Standards;
use orgctx::{check, instructions, mcp, naming};
use plansentry::finding::Severity;
use std::path::PathBuf;
use std::process::ExitCode;

/// One file with the organization's Azure standards, used by AI assistants and pipelines.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// The standards file
    #[arg(long, global = true, default_value = "standards.yaml", env = "ORGCTX_STANDARDS")]
    standards: PathBuf,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check that the standards file is valid
    Validate,
    /// Write the AI instruction file (e.g. .github/copilot-instructions.md, AGENTS.md)
    Instructions {
        /// Output file; default stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// The name a resource must get
    Name {
        /// ARM resource type, e.g. Microsoft.Storage/storageAccounts
        resource_type: String,
        #[arg(long)]
        app: String,
        #[arg(long)]
        env: String,
        #[arg(long)]
        location: Option<String>,
    },
    /// Check a Bicep what-if result against the standards
    Check {
        /// JSON from `az deployment group what-if ... --no-pretty-print`
        whatif: PathBuf,
        /// Environment the deployment targets
        #[arg(long)]
        env: String,
        #[arg(short, long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Run the MCP server on stdio for AI assistants
    Mcp,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    /// Azure DevOps logging commands
    Azure,
}

fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    let s = Standards::load(&cli.standards)?;
    match cli.command {
        Cmd::Validate => println!(
            "{}: valid ({} environments, {} naming rules, {} modules)",
            cli.standards.display(),
            s.environments.len(),
            s.naming.types.len(),
            s.modules.len()
        ),
        Cmd::Instructions { out } => {
            let text = instructions::render(&s);
            match out {
                Some(p) => {
                    if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                        std::fs::create_dir_all(dir)?;
                    }
                    std::fs::write(&p, text).with_context(|| format!("writing {}", p.display()))?;
                    println!("wrote {}", p.display());
                }
                None => print!("{text}"),
            }
        }
        Cmd::Name { resource_type, app, env, location } => println!("{}", naming::suggest(&s, &resource_type, &app, &env, location.as_deref())?),
        Cmd::Check { whatif, env, format } => {
            let bytes = std::fs::read(&whatif).with_context(|| format!("reading {}", whatif.display()))?;
            let set = plansentry::input::parse(&bytes, plansentry::input::InputKind::Whatif, false)?;
            let findings = check::check(&s, &set, &env)?;
            match format {
                Format::Json => println!("{}", serde_json::to_string_pretty(&findings)?),
                Format::Text | Format::Azure => {
                    for f in &findings {
                        if matches!(format, Format::Azure) {
                            let level = if f.severity >= Severity::High { "error" } else { "warning" };
                            println!("##vso[task.logissue type={level}]{} {}: [{}] {}", f.severity.label(), f.address, f.rule, f.message);
                        } else {
                            println!("{:<9} {}\n          [{}] {}\n", f.severity.label(), f.address, f.rule, f.message);
                        }
                    }
                    println!("{} violation(s) of {} standards in {env}.", findings.len(), s.organization);
                }
            }
            if findings.iter().any(|f| f.severity >= Severity::High) {
                return Ok(ExitCode::from(2));
            }
        }
        Cmd::Mcp => mcp::serve(&s)?,
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("orgctx: error: {e:#}");
            ExitCode::from(1)
        }
    }
}
