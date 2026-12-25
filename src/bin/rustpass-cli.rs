//! `rustpass-cli` — Drop-in `keepassxc-cli` compatible KDBX 3.1 & 4.0 command-line tool.

use clap::Parser;
use rustpass::cli::{CliCommand, CliRoot, VaultOpenArgs};
use rustpass::crypto::kdf::{MasterCredentials, calibrate_argon2id};
use rustpass::crypto::keyfile::write_new_keyfile;
use rustpass::error::{Result, RustPassError, assert_safe_output_path};
use rustpass::generator::{DicewareOptions, estimate_password};
use rustpass::health::analyze_database;
use rustpass::io::{ExportFormat, export_database, import_csv_into, import_keepass_xml};
use rustpass::model::{
    Attachment, Database, Entry, Group, KdbxVersion, KdfConfig, ProtectedString,
};
use rustpass::reference::profile::{
    self, ApprovedBinding, Profile, ProfileStore, ProjectStatus, plain_path,
};
use rustpass::reference::{self, CheckStatus, inject};
use rustpass::runner;
use rustpass::search::search_database;
use rustpass::session::{self, Refusal, Session};
use rustpass::timestamp::Timestamp;
use rustpass::totp::TotpConfig;
use rustpass::totp::migration as otp_migration;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, IsTerminal, Stdin, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

pub(crate) fn main() -> ExitCode {
    // The deeply nested `clap` derive over this large command set plus unoptimized
    // debug frames overflow the default 1 MiB Windows main-thread stack; run the
    // whole CLI on a comfortably sized thread (release builds are unaffected).
    let worker = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(cli_main)
        .expect("spawn rustpass-cli worker thread");
    match worker.join() {
        Ok(code) => code,
        Err(_) => ExitCode::FAILURE,
    }
}

fn cli_main() -> ExitCode {
    let command = match CliRoot::parse().command {
        CliCommand::Run {
            open,
            env_file,
            manifest,
            profile,
            profile_store,
            no_masking,
            command,
        } => {
            let options = RunOptions {
                open,
                env_file,
                manifest,
                profile,
                store: profile_store,
                mask: !no_masking,
                command,
            };
            let code = run_program(options).unwrap_or_else(|(code, message)| {
                eprintln!("Error: {message}");
                code
            });
            // Windows exit codes do not fit in `ExitCode`. No secret is left in memory here.
            std::process::exit(code);
        }
        command => command,
    };
    match run(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Buffered reader over `stdin` so multi-prompt piped commands (`db-create -p`, `add -p`, `merge`)
/// consume consecutive lines cleanly without losing buffered bytes.
struct PromptReader {
    is_tty: bool,
    /// Whether a password was taken from a pipe, whose rest is then lost for other programs.
    read_from_pipe: bool,
    reader: BufReader<Stdin>,
}

impl PromptReader {
    fn new() -> Self {
        let stdin = std::io::stdin();
        let is_tty = stdin.is_terminal();
        Self {
            is_tty,
            read_from_pipe: false,
            reader: BufReader::new(stdin),
        }
    }

    fn read_secret(&mut self, prompt: &str, quiet: bool) -> Result<Zeroizing<String>> {
        if self.is_tty {
            if !quiet {
                eprint!("{prompt}");
                let _ = std::io::stderr().flush();
            }
            let pw = rpassword::read_password().map_err(RustPassError::Io)?;
            Ok(Zeroizing::new(pw))
        } else {
            let first = !std::mem::replace(&mut self.read_from_pipe, true);
            let mut line = Zeroizing::new(String::new());
            let n = self.reader.read_line(&mut line)?;
            if n == 0 && line.is_empty() {
                // A closed stdin must not silently become an empty master password.
                return Err(RustPassError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF while reading password from stdin",
                )));
            }
            while line.ends_with('\n') || line.ends_with('\r') {
                line.pop();
            }
            // Windows PowerShell on a UTF-8 console starts what it pipes with a byte order mark.
            if first && line.starts_with('\u{feff}') {
                line.drain(..'\u{feff}'.len_utf8());
            }
            Ok(line)
        }
    }

    /// Asks a question whose answer is not a secret.
    fn read_answer(&mut self, prompt: &str) -> Result<String> {
        print!("{prompt}");
        std::io::stdout().flush()?;
        let mut line = String::new();
        if self.reader.read_line(&mut line)? == 0 {
            // Without someone to answer, nothing gets approved.
            return Err(RustPassError::InvalidArgument(
                "input ended before the end of the setup; nothing was written".into(),
            ));
        }
        Ok(line.trim().to_string())
    }

    fn read_confirmed_secret(&mut self, label: &str, quiet: bool) -> Result<Zeroizing<String>> {
        let first = self.read_secret(&format!("Enter {label}: "), quiet)?;
        if self.is_tty {
            let second = self.read_secret(&format!("Repeat {label}: "), quiet)?;
            if *first != *second {
                return Err(RustPassError::InvalidArgument(
                    "Passwords do not match".to_string(),
                ));
            }
        } else {
            // In piped mode (`printf "pw\npw\n" | keepassxc-cli db-create -p ...`), consume an
            // optional confirmation line if present and matching, or error if non-empty & different.
            let mut second = Zeroizing::new(String::new());
            let n = self.reader.read_line(&mut second)?;
            if n > 0 {
                while second.ends_with('\n') || second.ends_with('\r') {
                    second.pop();
                }
                if !second.is_empty() && *second != *first {
                    return Err(RustPassError::InvalidArgument(
                        "Passwords do not match".to_string(),
                    ));
                }
            }
        }
        Ok(first)
    }

    fn unlock_vault(
        &mut self,
        open: &VaultOpenArgs,
        db_path: &Path,
    ) -> Result<(Database, MasterCredentials)> {
        if open.yubikey.is_some() {
            return Err(RustPassError::UnsupportedFeature(
                "Hardware YubiKey challenge-response (-y/--yubikey) is outside clean-room scope"
                    .to_string(),
            ));
        }

        let pw_opt = if open.no_password {
            None
        } else {
            let prompt = format!("Enter password to unlock {}: ", plain_path(db_path));
            let secret = self.read_secret(&prompt, open.quiet)?;
            Some(secret.as_str().to_string())
        };

        let creds = MasterCredentials::new(pw_opt, open.key_file.as_deref())?;
        let db = Database::open(db_path, &creds)
            .map_err(|e| e.with_context(format!("opening {}", plain_path(db_path))))?;
        Ok((db, creds))
    }
}

/// Valid session of this shell, or why the one it names cannot be used.
fn current_session() -> Option<std::result::Result<Session, Refusal>> {
    let token = Zeroizing::new(std::env::var(session::TOKEN_VARIABLE).ok()?);
    if token.trim().is_empty() {
        return None;
    }
    let dir = session::default_directory()?;
    Some(session::open(&dir, &token, Timestamp::now().unix_seconds()))
}

/// Opens `path` with the session, when there is one for it.
fn open_with_session(path: &Path) -> Option<std::result::Result<Database, String>> {
    let opened = current_session()?.and_then(|session| {
        if session.is_for(path) {
            Ok(session)
        } else {
            Err(Refusal::OtherDatabase)
        }
    });
    let session = match opened {
        Ok(session) => session,
        Err(refusal) => return Some(Err(refusal.to_string())),
    };
    let credentials = MasterCredentials::from_composite_key(session.composite_key());
    Some(match Database::open(path, &credentials) {
        Ok(db) if db.root.uuid == session.database_id() => Ok(db),
        Ok(_) => Err(Refusal::OtherDatabase.to_string()),
        Err(e) => Err(format!("the session no longer opens the database: {e}")),
    })
}

impl PromptReader {
    /// Opens a database that will not be saved: with the session of this shell, or by asking.
    fn unlock_for_reading(&mut self, open: &VaultOpenArgs, path: &Path) -> Result<Database> {
        // What is typed on the command line wins over the session.
        let typed = open.no_password || open.key_file.is_some() || open.yubikey.is_some();
        match (!typed).then(|| open_with_session(path)).flatten() {
            Some(Ok(db)) => return Ok(db),
            Some(Err(reason)) if !open.quiet => eprintln!("Note: {reason}"),
            _ => {}
        }
        Ok(self.unlock_vault(open, path)?.0)
    }
}

/// Database given on the command line, or else the one of the profile.
fn database_or_profile(database: Option<PathBuf>, profile: Option<&Profile>) -> Result<PathBuf> {
    database
        .or_else(|| profile.map(|p| p.database.clone()))
        .ok_or_else(|| RustPassError::InvalidArgument("missing database".into()))
}

/// Number of matches offered for one variable.
const MAX_SUGGESTIONS: usize = 5;

/// Loads the approvals of `name` for the project that owns `env_file`.
fn load_profile(store_path: Option<PathBuf>, env_file: &Path, name: &str) -> Result<Profile> {
    let store = ProfileStore::load(&profile_store_path(store_path)?)?;
    let project = profile::project_dir(env_file)?;
    store.find(&project, name).cloned().ok_or_else(|| {
        RustPassError::InvalidArgument(format!(
            "no profile '{name}' for this project; run: rustpass-cli init --profile {name} <database>"
        ))
    })
}

fn profile_store_path(explicit: Option<PathBuf>) -> Result<PathBuf> {
    explicit
        .or_else(ProfileStore::default_path)
        .ok_or_else(|| RustPassError::InvalidArgument("no user configuration directory".into()))
}

fn read_text(path: &Path) -> Result<String> {
    std::fs::read_to_string(path)
        .map_err(|e| RustPassError::Io(e).with_context(format!("reading {}", path.display())))
}

/// Fails when `db` is not the database the user approved for `profile`.
fn ensure_approved_database(profile: &Profile, db: &Database, path: &Path) -> Result<()> {
    if profile.database_id == db.root.uuid {
        return Ok(());
    }
    Err(RustPassError::InvalidArgument(format!(
        "{} is not the database approved for this profile; run init again to use it",
        path.display()
    )))
}

/// Describes the profiles of the project that owns `env_file`; opens no database.
fn project_status(
    env_file: &Path,
    only: Option<&str>,
    store: Option<PathBuf>,
) -> Result<ProjectStatus> {
    let project = profile::project_dir(env_file)?;
    let bindings = if env_file.exists() {
        match reference::parse_env_file(&read_text(env_file)?) {
            Ok(bindings) => Some(bindings),
            Err(reference::EnvFileError::Empty) => Some(Vec::new()),
            Err(e) => {
                return Err(RustPassError::InvalidArgument(format!(
                    "{}: {e}",
                    env_file.display()
                )));
            }
        }
    } else {
        None
    };
    let example = project.join(profile::DEFAULT_EXAMPLE_FILE);
    let expected = if example.exists() {
        profile::example_names(&read_text(&example)?)
    } else {
        Vec::new()
    };
    let store = ProfileStore::load(&profile_store_path(store)?)?;
    let assigned = bindings.as_deref().unwrap_or_default();
    let session = current_session().and_then(std::result::Result::ok);
    let profiles: Vec<_> = store
        .of_project(&project)
        .filter(|p| only.is_none_or(|name| p.name == name))
        .map(|p| {
            let mut status = p.status(assigned, &expected);
            status.unlocked = session
                .as_ref()
                .is_some_and(|s| s.is_for(&p.database) && s.database_id() == p.database_id);
            status
        })
        .collect();
    if let Some(name) = only
        && profiles.is_empty()
    {
        return Err(RustPassError::InvalidArgument(format!(
            "no profile '{name}' for this project"
        )));
    }
    Ok(ProjectStatus {
        version: 1,
        variables: bindings.map(|b| b.len()),
        session_expires: session
            .and_then(|s| Timestamp::from_unix_seconds(s.expires()))
            .map(Timestamp::iso8601),
        profiles,
        project,
    })
}

fn print_status(status: &ProjectStatus, env_file: &Path) {
    println!("Project   {}", plain_path(&status.project));
    match status.variables {
        Some(count) => println!("Env file  {} (variables: {count})", env_file.display()),
        None => println!("Env file  {} (not found)", env_file.display()),
    }
    match status.session_expires {
        Some(ref end) => println!("Session   open until {end}"),
        None => println!("Session   none"),
    }
    if status.profiles.is_empty() {
        println!("No profile yet; run: rustpass-cli init <database>");
    }
    for profile in &status.profiles {
        let state = match (profile.database_found, profile.unlocked) {
            (false, _) => " (not found)",
            (true, true) => " (unlocked)",
            (true, false) => " (locked)",
        };
        println!("\nProfile {}", profile.name);
        println!("  Database  {}{state}", plain_path(&profile.database));
        println!(
            "  {} approved, {} unapproved, {} unbound",
            profile.approved,
            profile.unapproved.len(),
            profile.unbound.len()
        );
        for (names, code) in [
            (&profile.unapproved, CheckStatus::Unapproved.code()),
            (&profile.unbound, CheckStatus::Unbound.code()),
        ] {
            for name in names {
                println!("  {code}  {name}");
            }
        }
    }
}

/// Options of `rustpass-cli run`.
struct RunOptions {
    open: VaultOpenArgs,
    env_file: PathBuf,
    manifest: Option<PathBuf>,
    profile: String,
    store: Option<PathBuf>,
    mask: bool,
    command: Vec<std::ffi::OsString>,
}

/// Checks everything, then runs the program. The error holds the exit code to use.
fn run_program(options: RunOptions) -> std::result::Result<i32, (i32, String)> {
    let refused = |e: RustPassError| (runner::REFUSED, e.to_string());
    let mut prompts = PromptReader::new();
    let variables = approved_variables(&mut prompts, &options).map_err(refused)?;
    let short: Vec<&str> = variables
        .iter()
        .filter(|v| v.protected && v.value.len() < runner::SHORTEST_MASKED)
        .map(|v| v.name.as_str())
        .collect();
    if options.mask && !short.is_empty() {
        eprintln!("Note: too short to be masked: {}", short.join(", "));
    }
    let launch = runner::Launch {
        command: options.command,
        mask: options.mask,
        no_input: prompts.read_from_pipe,
    };
    drop(prompts);
    runner::launch(&launch, variables)
}

/// Values for the program. The database is closed again when this returns.
fn approved_variables(
    prompts: &mut PromptReader,
    options: &RunOptions,
) -> Result<Vec<runner::Variable>> {
    let manifest = options.manifest.as_deref().map(read_manifest).transpose()?;
    let bindings = read_bindings(&options.env_file)?;
    let problems = runner::refused_names(&bindings);
    if !problems.is_empty() {
        return Err(RustPassError::InvalidArgument(problems.join("\n  ")));
    }
    let profile = load_profile(options.store.clone(), &options.env_file, &options.profile)?;
    let db = prompts.unlock_for_reading(&options.open, &profile.database)?;
    ensure_approved_database(&profile, &db, &profile.database)?;
    runner::environment(&db, &bindings, manifest.as_ref(), &profile).map_err(|results| {
        let lines: Vec<String> = results
            .iter()
            .map(|r| format!("\n  {}  {}", r.name, r.status.code()))
            .collect();
        RustPassError::InvalidArgument(format!(
            "variables not ready, nothing was started:{}",
            lines.concat()
        ))
    })
}

/// Refuses an output that would replace the template, or any file without `--force`.
fn check_new_file(out: &Path, template: &Path, force: bool) -> Result<()> {
    let refused = |why: &str| {
        let message = format!("{} {why}", out.display());
        Err(RustPassError::InvalidArgument(message))
    };
    // A broken symbolic link does not "exist", but it is there.
    if out.symlink_metadata().is_err() {
        return Ok(());
    }
    if out.is_dir() {
        return refused("is a directory");
    }
    if out.canonicalize().ok() == template.canonicalize().ok() {
        return refused("is the template itself");
    }
    if !force {
        return refused("already exists; use --force to replace it");
    }
    Ok(())
}

/// Writes `bytes` for the owner only, whole or not at all.
fn write_plaintext(out: &Path, bytes: &[u8], force: bool) -> Result<()> {
    let writing = |e: RustPassError| e.with_context(format!("writing {}", out.display()));
    if !force {
        return session::write_private(out, bytes).map_err(writing);
    }
    let mut name = out.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let temporary = out.with_file_name(name);
    session::write_private(&temporary, bytes).map_err(writing)?;
    std::fs::rename(&temporary, out).map_err(|e| {
        let _ = std::fs::remove_file(&temporary);
        writing(RustPassError::Io(e))
    })
}

fn read_manifest(path: &Path) -> Result<reference::manifest::ProjectManifest> {
    reference::manifest::parse_manifest(&read_text(path)?)
        .map_err(|e| RustPassError::InvalidArgument(format!("{}: {e}", path.display())))
}

fn read_bindings(path: &Path) -> Result<Vec<reference::EnvBinding>> {
    reference::parse_env_file(&read_text(path)?)
        .map_err(|e| RustPassError::InvalidArgument(format!("{}: {e}", path.display())))
}

/// Options of `rustpass-cli init`.
struct InitOptions {
    open: VaultOpenArgs,
    example: Option<PathBuf>,
    env_file: PathBuf,
    profile: String,
    store: Option<PathBuf>,
    database: PathBuf,
}

/// Maps the variables of a project to fields and records the user's approval outside of it.
///
/// Nothing is written before the final confirmation, and no field value is ever displayed.
fn run_init(prompts: &mut PromptReader, options: InitOptions) -> Result<()> {
    let InitOptions {
        open,
        example,
        env_file,
        profile: profile_name,
        store,
        database,
    } = options;
    if !profile::valid_profile_name(&profile_name) {
        return Err(RustPassError::InvalidArgument(
            "a profile name uses letters, digits, '-' and '_' only".into(),
        ));
    }

    // Everything that can fail without the master password is checked first.
    let project = profile::project_dir(&env_file)?;
    let env_text = if env_file.exists() {
        read_text(&env_file)?
    } else {
        String::new()
    };
    let bindings = match reference::parse_env_file(&env_text) {
        Ok(bindings) => bindings,
        Err(reference::EnvFileError::Empty) => Vec::new(),
        Err(e) => {
            return Err(RustPassError::InvalidArgument(format!(
                "{}: {e}",
                env_file.display()
            )));
        }
    };
    let default_example = project.join(profile::DEFAULT_EXAMPLE_FILE);
    let example = example.or_else(|| default_example.exists().then_some(default_example));
    let mut names = match example {
        Some(ref path) if path.extension().is_some_and(|e| e == "toml") => {
            reference::manifest::parse_manifest(&read_text(path)?)
                .map_err(|e| RustPassError::InvalidArgument(format!("{}: {e}", path.display())))?
                .variables
                .into_iter()
                .map(|v| v.name)
                .collect()
        }
        Some(ref path) => profile::example_names(&read_text(path)?),
        None => Vec::new(),
    };
    for binding in &bindings {
        if !names.contains(&binding.name) {
            names.push(binding.name.clone());
        }
    }
    if names.is_empty() {
        return Err(RustPassError::InvalidArgument(format!(
            "no variable to map: add names to {} or pass --from <FILE>",
            profile::DEFAULT_EXAMPLE_FILE
        )));
    }
    let store_path = profile_store_path(store)?;
    let mut store = ProfileStore::load(&store_path)?;
    let database = database.canonicalize().map_err(|e| {
        RustPassError::Io(e).with_context(format!("locating {}", database.display()))
    })?;

    let db = prompts.unlock_for_reading(&open, &database)?;
    let previous = store
        .find(&project, &profile_name)
        .filter(|p| p.database_id == db.root.uuid);
    let mut approved = BTreeMap::new();
    let mut review: Vec<(String, String)> = Vec::new();
    println!("Profile {profile_name}: {} variables", names.len());

    for name in &names {
        let current = bindings.iter().find(|b| &b.name == name);
        if let (Some(binding), Some(profile)) = (current, previous) {
            let report =
                reference::check_bindings(&db, std::slice::from_ref(binding), Some(profile));
            let status = report.results[0].status;
            if matches!(status, CheckStatus::Ok | CheckStatus::Empty) {
                println!("\n{name}  already approved");
                approved.insert(name.clone(), profile.bindings[name].clone());
                continue;
            }
        }
        println!("\n{name}");
        if let Some(binding) = choose_reference(prompts, &db, name, current)? {
            review.push((name.clone(), binding.reference.clone()));
            approved.insert(name.clone(), binding);
        }
    }

    println!("\n{} of {} variables mapped", approved.len(), names.len());
    if review.is_empty() {
        println!("Nothing new to approve");
        return Ok(());
    }
    println!("To approve for profile {profile_name}:");
    for (name, reference) in &review {
        println!("  {name}  ->  {reference}");
    }
    let question = format!("Write {} and approve? [y/N] ", env_file.display());
    let answer = prompts.read_answer(&question)?;
    if !matches!(answer.to_lowercase().as_str(), "y" | "yes") {
        println!("Cancelled, nothing was written");
        return Ok(());
    }

    // Only assignments that differ are rewritten.
    review.retain(|(name, reference)| {
        !bindings
            .iter()
            .any(|b| &b.name == name && &b.value == reference)
    });
    if !review.is_empty() {
        profile::write_atomic(&env_file, &profile::update_env_text(&env_text, &review))?;
    }
    store.insert(Profile {
        project,
        name: profile_name.clone(),
        database,
        database_id: db.root.uuid,
        bindings: approved,
    });
    store.save(&store_path)?;
    println!("Approved. Next: rustpass-cli check --profile {profile_name}");
    println!(
        "Keep {} out of Git: references reveal entry names",
        env_file.display()
    );
    Ok(())
}

/// Asks for the field that supplies `name`; `None` when the user skips the variable.
fn choose_reference(
    prompts: &mut PromptReader,
    db: &Database,
    name: &str,
    current: Option<&reference::EnvBinding>,
) -> Result<Option<ApprovedBinding>> {
    // The file may hold a literal secret instead of a reference: never echo that.
    let current = current.map(|b| (b, profile::approve(db, &b.value)));
    let usable = match current {
        Some((_, Ok(ref binding))) => {
            println!("  in the file: {} (not approved yet)", binding.reference);
            Some(binding.clone())
        }
        Some((_, Err(status))) => {
            println!("  in the file: {}", status.code());
            None
        }
        None => None,
    };
    let mut offered = profile::suggest_references(db, name, MAX_SUGGESTIONS);
    loop {
        for (index, reference) in offered.iter().enumerate() {
            println!("  {}) {reference}", index + 1);
        }
        let enter = if usable.is_some() { "keep" } else { "skip" };
        let answer = prompts.read_answer(&format!(
            "  Number, words to search, rp:// reference, or Enter to {enter}: "
        ))?;
        if answer.is_empty() {
            return Ok(usable);
        }
        let chosen = if let Ok(number) = answer.parse::<usize>() {
            match number.checked_sub(1).and_then(|i| offered.get(i)) {
                Some(reference) => reference.clone(),
                None => {
                    println!("  No such number");
                    continue;
                }
            }
        } else if answer
            .get(..reference::SCHEME.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(reference::SCHEME))
        {
            answer
        } else {
            offered = profile::search_references(db, &answer, MAX_SUGGESTIONS);
            if offered.is_empty() {
                println!("  No matching field");
            }
            continue;
        };
        match profile::approve(db, &chosen) {
            Ok(binding) => return Ok(Some(binding)),
            Err(status) => println!("  {}", status.code()),
        }
    }
}

fn run(command: CliCommand) -> Result<()> {
    let mut prompts = PromptReader::new();

    match command {
        CliCommand::Close => Ok(()),

        // It needs its own exit codes, so `cli_main` handles it.
        CliCommand::Run { .. } => unreachable!(),

        CliCommand::Read {
            open,
            profile,
            env_file,
            profile_store,
            no_newline,
            reference,
            database,
        } => {
            // What was typed may be a secret pasted by mistake: errors never repeat it.
            let refused = |status: CheckStatus| {
                RustPassError::InvalidArgument(format!(
                    "cannot read this reference: {}",
                    status.code()
                ))
            };
            reference::parse_reference(&reference).map_err(|e| refused(e.into()))?;
            let profile = profile
                .map(|name| load_profile(profile_store, &env_file, &name))
                .transpose()?;
            let database = database_or_profile(database, profile.as_ref())?;
            let db = prompts.unlock_for_reading(&open, &database)?;
            if let Some(ref profile) = profile {
                ensure_approved_database(profile, &db, &database)?;
            }
            let value = reference::read_reference(&db, &reference).map_err(refused)?;
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(value.as_bytes())?;
            if !no_newline {
                stdout.write_all(b"\n")?;
            }
            stdout.flush()?;
            Ok(())
        }

        CliCommand::Inject {
            open,
            env_file,
            profile,
            profile_store,
            out,
            force,
            template,
        } => {
            let text = read_text(&template)?;
            if let Some(ref out) = out {
                check_new_file(out, &template, force)?;
            }
            let profile = load_profile(profile_store, &env_file, &profile)?;
            let db = prompts.unlock_for_reading(&open, &profile.database)?;
            ensure_approved_database(&profile, &db, &profile.database)?;
            let rendered = inject::render(&db, &profile, &text).map_err(|problems| {
                let lines: Vec<String> = problems
                    .iter()
                    .map(|p| format!("\n  line {}  {}", p.line, p.status.code()))
                    .collect();
                RustPassError::InvalidArgument(format!(
                    "references not ready, nothing was written:{}",
                    lines.concat()
                ))
            })?;
            drop(db);
            let Some(out) = out else {
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(rendered.as_bytes())?;
                stdout.flush()?;
                return Ok(());
            };
            write_plaintext(&out, rendered.as_bytes(), force)?;
            if !open.quiet {
                eprintln!(
                    "{} holds secrets in plaintext: keep it out of Git and delete it after use",
                    out.display()
                );
            }
            Ok(())
        }

        CliCommand::Unlock {
            open,
            profile,
            env_file,
            profile_store,
            minutes,
            database,
        } => {
            if std::io::stdout().is_terminal() {
                return Err(RustPassError::InvalidArgument(format!(
                    "the token must go to the shell, not to the screen:\n  \
                     sh, bash, zsh   export {0}=\"$(rustpass-cli unlock vault.kdbx)\"\n  \
                     PowerShell      $env:{0} = rustpass-cli unlock vault.kdbx",
                    session::TOKEN_VARIABLE
                )));
            }
            let profile = profile
                .map(|name| load_profile(profile_store, &env_file, &name))
                .transpose()?;
            let database = database_or_profile(database, profile.as_ref())?;
            let (db, credentials) = prompts.unlock_vault(&open, &database)?;
            if let Some(ref profile) = profile {
                ensure_approved_database(profile, &db, &database)?;
            }
            let dir = session::default_directory().ok_or_else(|| {
                RustPassError::InvalidArgument("no private directory for the session".into())
            })?;
            let key = credentials.composite_key()?;
            let now = Timestamp::now().unix_seconds();
            let token = session::create(&dir, &database, db.root.uuid, &key, minutes, now)?;
            println!("{}", *token);
            if !open.quiet {
                eprintln!("Session open for {minutes} min; end it with: rustpass-cli lock");
            }
            Ok(())
        }

        CliCommand::Lock => {
            let ended = session::default_directory()
                .map(|dir| session::end_all(&dir))
                .transpose()?
                .unwrap_or_default();
            println!("Sessions ended: {ended}");
            Ok(())
        }

        CliCommand::Status {
            env_file,
            profile,
            profile_store,
            json,
        } => {
            let status = project_status(&env_file, profile.as_deref(), profile_store)?;
            if json {
                let out = serde_json::to_string_pretty(&status)
                    .map_err(|e| RustPassError::InvalidArgument(e.to_string()))?;
                println!("{out}");
            } else {
                print_status(&status, &env_file);
            }
            Ok(())
        }

        CliCommand::Check {
            open,
            env_file,
            manifest,
            profile,
            profile_store,
            json,
            database,
        } => {
            // Validate manifest and env file before prompting for the master password.
            let parsed_manifest = manifest.as_deref().map(read_manifest).transpose()?;
            let bindings = read_bindings(&env_file)?;
            let profile = profile
                .map(|name| load_profile(profile_store, &env_file, &name))
                .transpose()?;
            let database = database_or_profile(database, profile.as_ref())?;
            let db = prompts.unlock_for_reading(&open, &database)?;
            if let Some(ref profile) = profile {
                ensure_approved_database(profile, &db, &database)?;
            }
            let approvals = profile.as_ref();
            let report = match parsed_manifest {
                Some(ref m) => {
                    reference::manifest::check_with_manifest(&db, m, &bindings, approvals)
                }
                None => reference::check_bindings(&db, &bindings, approvals),
            };
            drop(db);

            if json {
                let out = serde_json::to_string_pretty(&report)
                    .map_err(|e| RustPassError::InvalidArgument(e.to_string()))?;
                println!("{out}");
            } else {
                let width = report
                    .results
                    .iter()
                    .map(|r| r.name.len())
                    .max()
                    .unwrap_or(0);
                for r in &report.results {
                    println!("{:<width$}  {}", r.name, r.status.code());
                }
                println!(
                    "{} of {} variables ready",
                    report.ready_count(),
                    report.results.len()
                );
            }
            if report.ok {
                Ok(())
            } else {
                Err(RustPassError::InvalidArgument(format!(
                    "{} of {} variables not ready",
                    report.results.len() - report.ready_count(),
                    report.results.len()
                )))
            }
        }

        CliCommand::Init {
            open,
            from,
            env_file,
            profile,
            profile_store,
            database,
        } => run_init(
            &mut prompts,
            InitOptions {
                open,
                example: from,
                env_file,
                profile,
                store: profile_store,
                database,
            },
        ),

        CliCommand::Docs {
            manifest,
            output,
            check,
        } => {
            let mtext = std::fs::read_to_string(&manifest).map_err(|e| {
                RustPassError::Io(e).with_context(format!("reading {}", manifest.display()))
            })?;
            let parsed = reference::manifest::parse_manifest(&mtext).map_err(|e| {
                RustPassError::InvalidArgument(format!("{}: {e}", manifest.display()))
            })?;
            let table = reference::manifest::render_markdown_docs(&parsed);

            match output {
                None => {
                    if check {
                        return Err(RustPassError::InvalidArgument(
                            "--check requires --output <FILE>".to_string(),
                        ));
                    }
                    print!("{table}");
                    Ok(())
                }
                Some(path) => {
                    let existing = if path.exists() {
                        std::fs::read_to_string(&path).map_err(|e| {
                            RustPassError::Io(e).with_context(format!("reading {}", path.display()))
                        })?
                    } else {
                        String::new()
                    };
                    let expected = if existing.is_empty() {
                        table
                    } else {
                        reference::manifest::sync_markdown_document(&existing, &table)
                    };
                    if check {
                        let norm = |s: &str| s.replace("\r\n", "\n");
                        if norm(&existing) == norm(&expected) {
                            println!("{} is up to date", path.display());
                            Ok(())
                        } else {
                            Err(RustPassError::InvalidArgument(format!(
                                "{} is out of date with {}",
                                path.display(),
                                manifest.display()
                            )))
                        }
                    } else {
                        std::fs::write(&path, expected).map_err(|e| {
                            RustPassError::Io(e).with_context(format!("writing {}", path.display()))
                        })?;
                        Ok(())
                    }
                }
            }
        }

        CliCommand::Generate {
            quiet: _,
            gen_flags,
        } => {
            let pw = gen_flags.into_options().generate()?;
            println!("{}", pw.as_str());
            Ok(())
        }

        CliCommand::Diceware {
            quiet: _,
            words,
            word_list,
        } => {
            let opts = DicewareOptions {
                word_count: words,
                separator: " ".to_string(),
                capitalize: false,
                include_number: false,
                wordlist_path: word_list,
            };
            let (phrase, _) = opts.generate()?;
            println!("{}", phrase.as_str());
            Ok(())
        }

        CliCommand::Estimate {
            quiet,
            advanced,
            password,
        } => {
            let pw_buf = match password {
                Some(p) => {
                    if !quiet {
                        eprintln!(
                            "Warning: password passed on the command line is stored in shell \
                             history; prefer letting the tool prompt."
                        );
                    }
                    Zeroizing::new(p)
                }
                None => prompts.read_secret("Enter password to estimate: ", quiet)?,
            };
            let est = estimate_password(&pw_buf);
            println!(
                "Length {}   Entropy {:.2} bits   Rating: {}",
                est.length,
                est.entropy_bits,
                est.level.label_en()
            );
            if advanced {
                println!(
                    "Estimated offline crack time (10^10 H/s): {}",
                    est.crack_time_display
                );
                for w in est.warnings {
                    println!("Warning: {w}");
                }
            }
            Ok(())
        }

        CliCommand::DbCreate {
            quiet,
            set_key_file,
            legacy_key_file,
            set_password,
            decryption_time,
            kdbx3,
            database,
        } => {
            let kf_path = set_key_file.or(legacy_key_file);
            if let Some(ref kf) = kf_path
                && !kf.exists()
            {
                write_new_keyfile(kf, false)?;
            }

            let pw_opt = if set_password || kf_path.is_none() {
                let pw = prompts.read_confirmed_secret("password to encrypt database", quiet)?;
                Some(pw.as_str().to_string())
            } else {
                None
            };

            validate_decryption_time(decryption_time)?;
            let stem = database
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Passwords");
            let mut db = Database::new(stem);
            if kdbx3 {
                db.version = KdbxVersion::V3_1;
                db.kdf = KdfConfig::AesKdf {
                    rounds: decryption_time.unwrap_or(1000) * 100,
                    seed: [0u8; 32],
                };
            } else if let Some(ms) = decryption_time {
                db.kdf = calibrate_argon2id(ms)?;
            }

            let creds = MasterCredentials::new(pw_opt, kf_path.as_deref())?;
            db.save_atomic(&database, &creds)?;
            if !quiet {
                eprintln!("Successfully created database {}", database.display());
            }
            Ok(())
        }

        CliCommand::DbInfo { open, database } => {
            let (db, _) = prompts.unlock_vault(&open, &database)?;
            println!("Format version: {}", db.version.label());
            println!(
                "Name: {}",
                if db.meta.database_name.is_empty() {
                    &db.root.name
                } else {
                    &db.meta.database_name
                }
            );
            println!("Description: {}", db.meta.database_description);
            println!("Cipher: {}", db.cipher.name());
            println!("KDF: {}", db.kdf.summary());
            println!(
                "Compression: {}",
                if db.compression_gzip { "GZip" } else { "None" }
            );
            println!("Groups: {}", db.root.total_group_count());
            println!("Entries: {}", db.root.total_entry_count());
            println!(
                "Recycle bin: {}",
                if db.meta.recycle_bin_enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            );
            Ok(())
        }

        CliCommand::DbEdit {
            open,
            set_key_file,
            set_password,
            unset_key_file,
            unset_password,
            database,
        } => {
            let (mut db, mut creds) = prompts.unlock_vault(&open, &database)?;
            if unset_password {
                creds.password = None;
            } else if set_password {
                let new_pw = prompts.read_confirmed_secret("new password", open.quiet)?;
                creds.password = Some(ProtectedString::new(new_pw.as_str()));
            }

            if unset_key_file {
                creds.keyfile_path = None;
                creds.keyfile_key = None;
            } else if let Some(ref kf) = set_key_file {
                if !kf.exists() {
                    write_new_keyfile(kf, false)?;
                }
                let updated = MasterCredentials::new(
                    creds.password.as_ref().map(|p| p.as_str().to_string()),
                    Some(kf),
                )?;
                creds = updated;
            }

            let _ = creds.composite_key()?;
            db.meta.master_key_changed = Timestamp::now();
            db.save_atomic(&database, &creds)?;
            Ok(())
        }

        CliCommand::Ls {
            open,
            recursive,
            flatten,
            database,
            group,
        } => {
            let (db, _) = prompts.unlock_vault(&open, &database)?;
            let target_group = db.resolve_group(group.as_deref().unwrap_or("/"))?;
            print_group_ls(target_group, "", 0, recursive, flatten);
            Ok(())
        }

        CliCommand::Show {
            open,
            totp,
            attributes,
            show_protected,
            all,
            show_attachments,
            database,
            entry,
        } => {
            let (db, _) = prompts.unlock_vault(&open, &database)?;
            let target = db.resolve_entry(&entry)?;

            if totp {
                let cfg = TotpConfig::from_entry(target)?;
                let (code, _) = cfg.generate_now()?;
                println!("{code}");
                return Ok(());
            }

            if !attributes.is_empty() {
                for attr in &attributes {
                    if attr.eq_ignore_ascii_case("totp") {
                        let cfg = TotpConfig::from_entry(target)?;
                        let (code, _) = cfg.generate_now()?;
                        println!("{code}");
                    } else if let Some(val) = target.get_attribute(attr) {
                        println!("{val}");
                    } else {
                        println!();
                    }
                }
                return Ok(());
            }

            let mask_or = |val: &str, is_secret: bool| -> String {
                if is_secret && !show_protected {
                    "PROTECTED".to_string()
                } else {
                    val.to_string()
                }
            };

            println!("Title: {}", target.title);
            println!("UserName: {}", target.username);
            println!("Password: {}", mask_or(target.password.as_str(), true));
            println!("URL: {}", target.url);
            println!("Notes: {}", target.notes);
            if all {
                println!("UUID: {}", target.uuid);
                println!("Tags: {}", target.tags.join(", "));
                if let Some(ref otp) = target.otp {
                    println!("otp: {}", mask_or(otp.as_str(), true));
                }
                for ca in &target.custom_attributes {
                    println!("{}: {}", ca.key, mask_or(ca.value.as_str(), ca.protected));
                }
            }
            if show_attachments || all {
                for att in &target.attachments {
                    println!("Attachment: {} ({} bytes)", att.name, att.data.len());
                }
            }
            Ok(())
        }

        CliCommand::Add {
            open,
            username,
            url,
            notes,
            totp,
            password_prompt,
            generate,
            gen_flags,
            database,
            entry,
        } => {
            let (mut db, creds) = prompts.unlock_vault(&open, &database)?;
            let mut new_entry = Entry::new("");
            if let Some(u) = username {
                new_entry.username = u;
            }
            if let Some(u) = url {
                new_entry.url = u;
            }
            if let Some(n) = notes {
                new_entry.notes = n;
            }
            if let Some(t) = totp {
                let cfg = TotpConfig::parse(&t)?;
                new_entry.otp = Some(ProtectedString::new(cfg.to_otpauth_uri()));
            }
            if generate {
                new_entry.password = gen_flags.into_options().generate()?;
            } else if password_prompt {
                let pw =
                    prompts.read_secret(&format!("Enter password for {entry}: "), open.quiet)?;
                new_entry.password = ProtectedString::new(pw.as_str());
            }

            db.add_entry_at_path(&entry, new_entry)?;
            db.save_atomic(&database, &creds)?;
            Ok(())
        }

        CliCommand::Edit {
            open,
            username,
            url,
            notes,
            title,
            totp,
            password_prompt,
            generate,
            gen_flags,
            database,
            entry,
        } => {
            let (mut db, creds) = prompts.unlock_vault(&open, &database)?;
            let history_max = db.meta.history_max_items;
            let target = db.resolve_entry_mut(&entry)?;
            target.push_history_snapshot(history_max);

            if let Some(t) = title {
                target.title = t;
            }
            if let Some(u) = username {
                target.username = u;
            }
            if let Some(u) = url {
                target.url = u;
            }
            if let Some(n) = notes {
                target.notes = n;
            }
            if let Some(t) = totp {
                if t.is_empty() {
                    target.otp = None;
                } else {
                    let cfg = TotpConfig::parse(&t)?;
                    target.otp = Some(ProtectedString::new(cfg.to_otpauth_uri()));
                }
            }
            if generate {
                target.password = gen_flags.into_options().generate()?;
            } else if password_prompt {
                let pw = prompts
                    .read_secret(&format!("Enter new password for {entry}: "), open.quiet)?;
                target.password = ProtectedString::new(pw.as_str());
            }
            target.times.touch_modified();

            db.save_atomic(&database, &creds)?;
            Ok(())
        }

        CliCommand::Rm {
            open,
            database,
            entry,
        } => {
            let (mut db, creds) = prompts.unlock_vault(&open, &database)?;
            let uuid = db.resolve_entry(&entry)?.uuid;
            db.delete_entry_by_uuid(uuid, false)?;
            db.save_atomic(&database, &creds)?;
            Ok(())
        }

        CliCommand::Mv {
            open,
            database,
            entry,
            group,
        } => {
            let (mut db, creds) = prompts.unlock_vault(&open, &database)?;
            db.move_entry(&entry, &group)?;
            db.save_atomic(&database, &creds)?;
            Ok(())
        }

        CliCommand::Mkdir {
            open,
            database,
            group,
        } => {
            let (mut db, creds) = prompts.unlock_vault(&open, &database)?;
            let _ = db.mkdir_p(&group);
            db.save_atomic(&database, &creds)?;
            Ok(())
        }

        CliCommand::Rmdir {
            open,
            database,
            group,
        } => {
            let (mut db, creds) = prompts.unlock_vault(&open, &database)?;
            db.remove_group(&group)?;
            db.save_atomic(&database, &creds)?;
            Ok(())
        }

        CliCommand::Search {
            open,
            database,
            term,
        } => {
            let (db, _) = prompts.unlock_vault(&open, &database)?;
            for (path, _) in search_database(&db, &term, false) {
                println!("{path}");
            }
            Ok(())
        }

        CliCommand::OtpImport {
            open,
            src,
            group,
            database,
        } => {
            let (mut db, creds) = prompts.unlock_vault(&open, &database)?;
            let uri = if src.trim().starts_with("otpauth-migration://") {
                src.clone()
            } else {
                std::fs::read_to_string(&src)
                    .map_err(|e| RustPassError::from(e).with_context(format!("reading {}", src)))?
                    .trim()
                    .to_string()
            };
            let payload = otp_migration::parse_migration_uri(&uri)?;
            if payload.entries.is_empty() {
                return Err(RustPassError::InvalidArgument(
                    "Migration payload contains no OTP entries".to_string(),
                ));
            }
            let _ = db.mkdir_p(&group);
            let mut imported = 0usize;
            let mut skipped = 0usize;
            for otp in &payload.entries {
                let cfg = otp.to_totp_config();
                let title = if cfg.issuer.is_empty() {
                    if otp.name.is_empty() {
                        "Imported OTP".to_string()
                    } else {
                        otp.name.clone()
                    }
                } else {
                    cfg.issuer.clone()
                };
                let mut entry = Entry::new(title);
                entry.username = cfg.account.clone();
                entry.notes = format!(
                    "Imported from Google Authenticator ({}{})",
                    if otp.hotp { "HOTP" } else { "TOTP" },
                    if otp.hotp {
                        format!(", counter {}", otp.counter.unwrap_or(0))
                    } else {
                        String::new()
                    }
                );
                entry.otp = Some(ProtectedString::new(cfg.to_otpauth_uri()));
                entry.tags.push("otp-import".to_string());
                match db.add_entry_at_path(&format!("{group}/{}", entry.title), entry) {
                    Ok(_) => imported += 1,
                    Err(_) => skipped += 1, // duplicate title inside the group
                }
            }
            db.save_atomic(&database, &creds)?;
            if !open.quiet {
                println!(
                    "Imported {imported} OTP entries into group '{group}' ({} skipped as duplicates)",
                    skipped
                );
            }
            Ok(())
        }

        CliCommand::Analyze {
            open,
            hibp,
            okon: _,
            export_csv,
            export_html,
            database,
        } => {
            let (db, _) = prompts.unlock_vault(&open, &database)?;
            let report = analyze_database(&db, hibp.as_deref())?;
            if let Some(path) = export_csv {
                std::fs::write(&path, rustpass::health::export_audit_csv(&report)).map_err(
                    |e| RustPassError::from(e).with_context(format!("writing {}", path.display())),
                )?;
                if !open.quiet {
                    eprintln!("Wrote audit CSV to {}", path.display());
                }
            }
            if let Some(path) = export_html {
                std::fs::write(&path, rustpass::health::export_audit_html(&report)).map_err(
                    |e| RustPassError::from(e).with_context(format!("writing {}", path.display())),
                )?;
                if !open.quiet {
                    eprintln!("Wrote audit HTML to {}", path.display());
                }
            }
            println!(
                "Vault Security Score: {}/100 ({} entries, avg {:.1} bits)",
                report.health_score, report.total_entries, report.average_entropy_bits
            );
            println!(
                "Weak: {} | Reused: {} | Expired: {} | HTTP: {} | HIBP Breached: {} | TOTP: {}",
                report.weak_count,
                report.reused_count,
                report.expired_count,
                report.http_count,
                report.hibp_count,
                report.totp_enabled_count
            );
            for f in &report.findings {
                println!(
                    "[{}] {} — {}: {}",
                    f.kind.severity(),
                    f.entry_path,
                    f.kind.label_en(),
                    f.detail
                );
            }
            Ok(())
        }

        CliCommand::Export {
            open,
            format,
            database,
        } => {
            let (db, _) = prompts.unlock_vault(&open, &database)?;
            let fmt = ExportFormat::parse(&format)?;
            let out = export_database(&db, fmt)?;
            print!("{out}");
            Ok(())
        }

        CliCommand::Import {
            quiet,
            set_key_file,
            legacy_key_file,
            set_password,
            decryption_time,
            xml,
            database,
        } => {
            let kf_path = set_key_file.or(legacy_key_file);
            if let Some(ref kf) = kf_path
                && !kf.exists()
            {
                write_new_keyfile(kf, false)?;
            }
            let pw_opt = if set_password || kf_path.is_none() {
                let pw = prompts.read_confirmed_secret("password to encrypt database", quiet)?;
                Some(pw.as_str().to_string())
            } else {
                None
            };

            validate_decryption_time(decryption_time)?;
            let raw = std::fs::read_to_string(&xml).map_err(|e| {
                RustPassError::from(e).with_context(format!("reading {}", xml.display()))
            })?;
            let is_csv = xml
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("csv"));
            let mut db = if is_csv {
                let mut d = Database::new("Imported");
                let _ = import_csv_into(&mut d, &raw)?;
                d
            } else {
                import_keepass_xml(&raw)?
            };

            if let Some(ms) = decryption_time {
                db.kdf = calibrate_argon2id(ms)?;
            }
            let creds = MasterCredentials::new(pw_opt, kf_path.as_deref())?;
            db.save_atomic(&database, &creds)?;
            Ok(())
        }

        CliCommand::Merge {
            open,
            same_credentials,
            key_file_from,
            no_password_from,
            dry_run,
            yubikey_from,
            database,
            database2,
        } => {
            if yubikey_from.is_some() {
                return Err(RustPassError::UnsupportedFeature(
                    "Hardware YubiKey challenge-response is outside clean-room scope".to_string(),
                ));
            }
            let (mut dst_db, dst_creds) = prompts.unlock_vault(&open, &database)?;
            let src_db = if same_credentials {
                Database::open(&database2, &dst_creds)
                    .map_err(|e| e.with_context(format!("opening {}", database2.display())))?
            } else {
                let src_open = VaultOpenArgs {
                    quiet: open.quiet,
                    key_file: key_file_from,
                    no_password: no_password_from,
                    yubikey: None,
                };
                let (d, _) = prompts.unlock_vault(&src_open, &database2)?;
                d
            };

            let report = dst_db.merge_from(&src_db, dry_run);
            if !open.quiet {
                println!(
                    "Merge summary: +{} added, ~{} updated, +{} groups, -{} deleted",
                    report.entries_added.len(),
                    report.entries_updated.len(),
                    report.groups_added.len(),
                    report.items_deleted
                );
            }
            if !dry_run {
                dst_db.save_atomic(&database, &dst_creds)?;
            }
            Ok(())
        }

        CliCommand::AttachmentImport {
            open,
            force,
            database,
            entry,
            attachment_name,
            import_file,
        } => {
            let (mut db, creds) = prompts.unlock_vault(&open, &database)?;
            let data = std::fs::read(&import_file).map_err(|e| {
                RustPassError::from(e).with_context(format!("reading {}", import_file.display()))
            })?;
            let target = db.resolve_entry_mut(&entry)?;
            if let Some(existing) = target
                .attachments
                .iter_mut()
                .find(|a| a.name == attachment_name)
            {
                if !force {
                    return Err(RustPassError::InvalidArgument(format!(
                        "Attachment '{attachment_name}' already exists (pass -f/--force to overwrite)"
                    )));
                }
                existing.data = data;
            } else {
                target.attachments.push(Attachment {
                    name: attachment_name,
                    data,
                    protected: true,
                });
            }
            target.times.touch_modified();
            db.save_atomic(&database, &creds)?;
            Ok(())
        }

        CliCommand::AttachmentExport {
            open,
            stdout,
            database,
            entry,
            attachment_name,
            export_file,
        } => {
            let (db, _) = prompts.unlock_vault(&open, &database)?;
            let target = db.resolve_entry(&entry)?;
            let att = target
                .attachments
                .iter()
                .find(|a| a.name == attachment_name)
                .ok_or_else(|| {
                    RustPassError::InvalidArgument(format!(
                        "Attachment '{attachment_name}' not found on entry '{entry}'"
                    ))
                })?;

            if stdout {
                let mut out = std::io::stdout().lock();
                out.write_all(&att.data)?;
                out.flush()?;
                return Ok(());
            }

            let Some(out_path) = export_file else {
                // Default safely into current directory with Zip-Slip path traversal protection!
                let cwd = std::env::current_dir()?;
                let safe = assert_safe_output_path(&cwd, &att.name)?;
                std::fs::write(safe, &att.data)?;
                return Ok(());
            };
            // Also guard against malicious attachment names when `out_path` is an existing directory
            if out_path.is_dir() {
                let safe = assert_safe_output_path(&out_path, &att.name)?;
                std::fs::write(safe, &att.data)?;
            } else {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out_path, &att.data)?;
            }
            Ok(())
        }

        CliCommand::AttachmentRm {
            open,
            database,
            entry,
            name,
        } => {
            let (mut db, creds) = prompts.unlock_vault(&open, &database)?;
            let target = db.resolve_entry_mut(&entry)?;
            let before = target.attachments.len();
            target.attachments.retain(|a| a.name != name);
            if target.attachments.len() == before {
                return Err(RustPassError::InvalidArgument(format!(
                    "Attachment '{name}' not found on entry '{entry}'"
                )));
            }
            target.times.touch_modified();
            db.save_atomic(&database, &creds)?;
            Ok(())
        }

        CliCommand::Clip {
            open,
            attribute,
            totp,
            best_match,
            database,
            entry,
            timeout,
        } => {
            let (db, _) = prompts.unlock_vault(&open, &database)?;
            let target = if let Ok(exact) = db.resolve_entry(&entry) {
                exact
            } else if best_match {
                let hits = search_database(&db, &entry, false);
                if hits.len() == 1 {
                    hits[0].1
                } else {
                    return Err(RustPassError::EntryNotFound(format!(
                        "Ambiguous or missing match for '{entry}' ({} matches)",
                        hits.len()
                    )));
                }
            } else {
                return Err(RustPassError::EntryNotFound(entry));
            };

            let secret = if totp || attribute.eq_ignore_ascii_case("totp") {
                let cfg = TotpConfig::from_entry(target)?;
                Zeroizing::new(cfg.generate_now()?.0)
            } else {
                let val = target.get_attribute(&attribute).ok_or_else(|| {
                    RustPassError::InvalidArgument(format!("Attribute '{attribute}' not found"))
                })?;
                Zeroizing::new(val.to_string())
            };

            let mut clipboard = arboard::Clipboard::new()
                .map_err(|e| RustPassError::Clipboard(format!("open clipboard: {e}")))?;
            clipboard
                .set_text(secret.as_str())
                .map_err(|e| RustPassError::Clipboard(format!("write clipboard: {e}")))?;

            let secs = timeout.unwrap_or(0);
            if secs > 0 {
                if !open.quiet {
                    eprintln!("Copied {attribute} to clipboard. Clearing in {secs} seconds…");
                }
                std::thread::sleep(std::time::Duration::from_secs(secs));
                if let Ok(curr) = clipboard.get_text()
                    && curr == secret.as_str()
                {
                    let _ = clipboard.clear();
                }
            }
            Ok(())
        }

        CliCommand::Open { open, database } => {
            let (db, _) = prompts.unlock_vault(&open, &database)?;
            let name = if db.meta.database_name.is_empty() {
                &db.root.name
            } else {
                &db.meta.database_name
            };
            // Read the REPL through the same BufReader used for the unlock prompt:
            // a fresh stdin handle would miss commands already buffered by the
            // unlock read (`printf 'pw\nls\n' | rustpass-cli open db.kdbx`).
            loop {
                if !open.quiet {
                    eprint!("{name}> ");
                    let _ = std::io::stderr().flush();
                }
                let mut line = String::new();
                if prompts.reader.read_line(&mut line)? == 0 {
                    break;
                }
                let cmd = line.trim();
                if cmd.is_empty() {
                    continue;
                }
                if matches!(cmd, "exit" | "quit" | "close") {
                    break;
                }
                if cmd == "ls" {
                    print_group_ls(&db.root, "", 0, true, true);
                } else if let Some(q) = cmd.strip_prefix("search ") {
                    for (p, _) in search_database(&db, q.trim(), false) {
                        println!("{p}");
                    }
                } else if let Some(e_name) = cmd.strip_prefix("show ") {
                    match db.resolve_entry(e_name.trim()) {
                        Ok(ent) => {
                            println!("Title: {}", ent.title);
                            println!("UserName: {}", ent.username);
                            println!("URL: {}", ent.url);
                        }
                        Err(err) => eprintln!("{err}"),
                    }
                } else {
                    println!("Commands: ls | search <term> | show <entry> | close | quit");
                }
            }
            Ok(())
        }
    }
}

fn print_group_ls(group: &Group, prefix: &str, depth: usize, recursive: bool, flatten: bool) {
    let indent = if flatten {
        String::new()
    } else {
        "  ".repeat(depth)
    };

    for child in &group.children {
        let child_path = if prefix.is_empty() {
            format!("{}/", child.name)
        } else {
            format!("{prefix}{}/", child.name)
        };
        if flatten {
            println!("{child_path}");
        } else {
            println!("{indent}{}/", child.name);
        }
        if recursive {
            print_group_ls(child, &child_path, depth + 1, true, flatten);
        }
    }

    for entry in &group.entries {
        if flatten {
            println!("{prefix}{}", entry.title);
        } else {
            println!("{indent}{}", entry.title);
        }
    }
}

/// Validates the `--decryption-time` flag (100..=5000 ms, as documented in help).
fn validate_decryption_time(ms: Option<u64>) -> Result<()> {
    if let Some(ms) = ms
        && !(100..=5000).contains(&ms)
    {
        return Err(RustPassError::InvalidArgument(
            "--decryption-time must be within 100..=5000 ms".to_string(),
        ));
    }
    Ok(())
}
