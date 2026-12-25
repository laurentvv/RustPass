//! `rp` — short name of `rustpass-cli`: same arguments, output and exit codes.

#[path = "rustpass-cli.rs"]
mod cli;

fn main() -> std::process::ExitCode {
    cli::main()
}
