//! Runs a program with approved values in its environment (`rustpass-cli run`).
//!
//! The rules and their reasons are in `docs/security-run-inject.md`. Everything is checked before
//! the program starts, and values reach it through its environment only.

use crate::model::Database;
use crate::reference::manifest::{ProjectManifest, check_with_manifest};
use crate::reference::profile::Profile;
use crate::reference::{CheckResult, CheckStatus, EnvBinding, check_bindings, resolve_protected};
use crate::session::TOKEN_VARIABLE;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use zeroize::Zeroizing;

/// Exit code when RustPass refuses to start the program.
pub const REFUSED: i32 = 125;
/// Exit code when the program was found but could not start.
pub const NOT_STARTED: i32 = 126;
/// Exit code when the program was not found.
pub const NOT_FOUND: i32 = 127;

/// Text shown instead of a protected value.
pub const CONCEALED: &str = "<concealed by RustPass>";

/// Shorter values are not masked: they would hide half of the output.
pub const SHORTEST_MASKED: usize = 4;

/// Names that change how programs load code, find commands or start a shell.
const REFUSED_NAMES: &[&str] = &[
    "BASHOPTS",
    "BASH_ENV",
    "BROWSER",
    "CDPATH",
    "CLASSPATH",
    "COMSPEC",
    "EDITOR",
    "ENV",
    "GCONV_PATH",
    "HOME",
    "IFS",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "PAGER",
    "PATH",
    "PATHEXT",
    "PROMPT_COMMAND",
    "PS4",
    "PSMODULEPATH",
    "RUBYLIB",
    "RUBYOPT",
    "RUSTC",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC_WRAPPER",
    "SHELL",
    "SHELLOPTS",
    "SYSTEMROOT",
    "USERPROFILE",
    "VISUAL",
    "WINDIR",
    "ZDOTDIR",
    "_JAVA_OPTIONS",
];

/// Families of such names.
const REFUSED_PREFIXES: &[&str] = &[
    "BASH_FUNC_",
    "CORECLR_",
    "COR_",
    "DOTNET_",
    "DYLD_",
    "GIT_",
    "LD_",
    "NODE_",
    "NPM_CONFIG_",
    "PERL",
    "PYTHON",
    "RUSTPASS_",
];

/// Names of a refused family that only hold data and are often set by projects.
const ALLOWED_NAMES: &[&str] = &[
    "DOTNET_ENVIRONMENT",
    "GIT_PASSWORD",
    "GIT_TOKEN",
    "GIT_USERNAME",
    "NODE_AUTH_TOKEN",
    "NODE_ENV",
];

/// Whether giving a value to `name` could take control of a program.
#[must_use]
pub fn is_refused_name(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    let name = name.as_str();
    !ALLOWED_NAMES.contains(&name)
        && (REFUSED_NAMES.contains(&name) || REFUSED_PREFIXES.iter().any(|p| name.starts_with(p)))
}

/// Why `bindings` cannot make an environment, whatever the database holds.
#[must_use]
pub fn refused_names(bindings: &[EnvBinding]) -> Vec<String> {
    let mut problems = Vec::new();
    for (index, binding) in bindings.iter().enumerate() {
        let name = &binding.name;
        if is_refused_name(name) {
            problems.push(format!("{name}: this name can take control of programs"));
        }
        let twin = bindings[..index]
            .iter()
            .find(|b| b.name.eq_ignore_ascii_case(name));
        if let Some(twin) = twin {
            problems.push(format!("{name}: differs from {} only by case", twin.name));
        }
    }
    problems
}

/// One variable ready for the program.
pub struct Variable {
    /// Variable name.
    pub name: String,
    /// Its value.
    pub value: Zeroizing<String>,
    /// Whether the database marks the field as protected.
    pub protected: bool,
}

/// Values of every variable, or the ones that are not ready.
///
/// # Errors
/// Returns each variable that prevents the start with its status. No value is ever part of it.
pub fn environment(
    db: &Database,
    bindings: &[EnvBinding],
    manifest: Option<&ProjectManifest>,
    profile: &Profile,
) -> Result<Vec<Variable>, Vec<CheckResult>> {
    // The manifest can only ask for more: what it does not declare is still checked.
    let mut results = Vec::new();
    if let Some(manifest) = manifest {
        results = check_with_manifest(db, manifest, bindings, Some(profile)).results;
    }
    for result in check_bindings(db, bindings, Some(profile)).results {
        if !results.iter().any(|r| r.name == result.name) {
            results.push(result);
        }
    }
    let mut variables = Vec::new();
    for binding in bindings {
        let Some(result) = results.iter_mut().find(|r| r.name == binding.name) else {
            continue;
        };
        if result.status != CheckStatus::Ok {
            continue;
        }
        match resolve_protected(db, &binding.name, &binding.value, profile) {
            Ok((value, _)) if value.contains('\0') => result.status = CheckStatus::InvalidValue,
            Ok((value, protected)) => variables.push(Variable {
                name: binding.name.clone(),
                value: Zeroizing::new(value.to_string()),
                protected,
            }),
            Err(status) => result.status = status,
        }
    }
    results.retain(|r| !matches!(r.status, CheckStatus::Ok | CheckStatus::OptionalUnset));
    if results.is_empty() {
        Ok(variables)
    } else {
        Err(results)
    }
}

/// Replaces secrets in a stream read piece by piece.
pub struct Masker<'a> {
    secrets: &'a [Zeroizing<Vec<u8>>],
    /// End of what was read, which may be the beginning of a secret.
    pending: Zeroizing<Vec<u8>>,
}

impl<'a> Masker<'a> {
    /// Masks each of `secrets`, none of which is empty.
    #[must_use]
    pub fn new(secrets: &'a [Zeroizing<Vec<u8>>]) -> Self {
        Self {
            secrets,
            pending: Zeroizing::default(),
        }
    }

    /// Takes the next piece and returns what can already be shown. `last` flushes the rest.
    pub fn next(&mut self, piece: &[u8], last: bool) -> Vec<u8> {
        self.pending.extend_from_slice(piece);
        let data = std::mem::take(&mut *self.pending);
        let data = Zeroizing::new(data);
        let mut shown = Vec::with_capacity(data.len());
        let mut at = 0;
        while at < data.len() {
            let Some(length) = self.match_at(&data[at..], last) else {
                break;
            };
            if length == 0 {
                shown.push(data[at]);
                at += 1;
                continue;
            }
            // Secrets can overlap: hide everything that belongs to any of them.
            let (mut next, mut end, mut complete) = (at + 1, at + length, true);
            while next < end {
                match self.match_at(&data[next..], last) {
                    Some(length) => end = end.max(next + length),
                    None => complete = false,
                }
                next += 1;
            }
            if !complete {
                break;
            }
            shown.extend_from_slice(CONCEALED.as_bytes());
            at = end;
        }
        self.pending.extend_from_slice(&data[at..]);
        shown
    }

    /// Length of the longest secret at the start of `data`, 0 if there is none, or `None` when
    /// more data could make a longer match.
    fn match_at(&self, data: &[u8], last: bool) -> Option<usize> {
        let mut longest = 0;
        for secret in self.secrets {
            if data.starts_with(secret) {
                longest = longest.max(secret.len());
            } else if !last && secret.starts_with(data) {
                return None;
            }
        }
        Some(longest)
    }
}

/// Copies `from` to `to`, masking `secrets`, until either side closes.
fn pump(mut from: impl Read, mut to: impl Write, secrets: &[Zeroizing<Vec<u8>>]) {
    let mut masker = Masker::new(secrets);
    let mut buffer = Zeroizing::new([0u8; 8192]);
    loop {
        let read = match from.read(buffer.as_mut_slice()) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(read) => read,
            Err(_) => 0,
        };
        let shown = masker.next(&buffer[..read], read == 0);
        // Dropping `from` tells the program that nobody reads its output any more.
        if to.write_all(&shown).and_then(|()| to.flush()).is_err() || read == 0 {
            return;
        }
    }
}

/// What to start, and how its input and output are connected.
pub struct Launch {
    /// The program and its arguments, as typed.
    pub command: Vec<OsString>,
    /// Hide protected values in its output.
    pub mask: bool,
    /// Leave its input closed: the password was read from there.
    pub no_input: bool,
}

/// Starts the program with `variables` added to the environment, and returns its exit code.
///
/// # Errors
/// Returns the exit code to use and a message when the program did not start.
pub fn launch(launch: &Launch, variables: Vec<Variable>) -> Result<i32, (i32, String)> {
    let Some((program, arguments)) = launch.command.split_first() else {
        return Err((REFUSED, "no program to run".into()));
    };
    let mut command = Command::new(program);
    command.args(arguments).env_remove(TOKEN_VARIABLE);
    for variable in &variables {
        command.env(&variable.name, variable.value.as_str());
    }
    if launch.no_input {
        command.stdin(Stdio::null());
    }
    let secrets: Vec<Zeroizing<Vec<u8>>> = variables
        .iter()
        .filter(|v| launch.mask && v.protected && v.value.len() >= SHORTEST_MASKED)
        .map(|v| Zeroizing::new(v.value.as_bytes().to_vec()))
        .collect();
    drop(variables);

    let failed = |e: &std::io::Error| {
        let program = program.to_string_lossy();
        if e.kind() != std::io::ErrorKind::NotFound {
            return (NOT_STARTED, format!("cannot start {program}: {e}"));
        }
        let hint = if cfg!(windows) {
            " (a script needs its extension, such as npm.cmd)"
        } else {
            ""
        };
        (NOT_FOUND, format!("{program} was not found{hint}"))
    };

    if secrets.is_empty() {
        // Nothing to watch: on Unix the program takes the place of RustPass.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            return Err(failed(&command.exec()));
        }
        #[cfg(not(unix))]
        return wait(start(&mut command).map_err(|e| failed(&e))?, &[]);
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    wait(start(&mut command).map_err(|e| failed(&e))?, &secrets)
}

/// Starts the program. Ctrl+C reaches it too, and it decides how to stop: RustPass stays until
/// then, to pass on the last lines and the exit code. The program does not inherit this handler.
fn start(command: &mut Command) -> std::io::Result<Child> {
    let _ = ctrlc::set_handler(|| {});
    command.spawn()
}

fn wait(mut child: Child, secrets: &[Zeroizing<Vec<u8>>]) -> Result<i32, (i32, String)> {
    let (out, err) = (child.stdout.take(), child.stderr.take());
    let status = std::thread::scope(|scope| {
        if let Some(out) = out {
            scope.spawn(move || pump(out, std::io::stdout(), secrets));
        }
        if let Some(err) = err {
            scope.spawn(move || pump(err, std::io::stderr(), secrets));
        }
        child.wait()
    });
    status
        .map(exit_code)
        .map_err(|e| (NOT_STARTED, format!("cannot follow the program: {e}")))
}

fn exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    status.code().unwrap_or(NOT_STARTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mask(secrets: &[&str], text: &str, size: usize) -> String {
        let secrets: Vec<_> = secrets
            .iter()
            .map(|s| Zeroizing::new(s.as_bytes().to_vec()))
            .collect();
        let mut masker = Masker::new(&secrets);
        let mut out = Vec::new();
        for piece in text.as_bytes().chunks(size) {
            out.extend(masker.next(piece, false));
        }
        out.extend(masker.next(&[], true));
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn secrets_are_masked_wherever_the_reads_are_cut() {
        const C: &str = CONCEALED;
        for (secrets, text, expected) in [
            (vec!["s3cret"], "a s3cret b", format!("a {C} b")),
            (vec!["s3cret"], "s3crets3cret", format!("{C}{C}")),
            (vec!["s3cret"], "s3cre s3s3cret", format!("s3cre s3{C}")),
            (vec!["s3cret"], "ends with s3cre", "ends with s3cre".into()),
            // The longest one wins, and an overlap leaves no visible rest.
            (vec!["abcd", "abcdef"], "abcdef abcdx", format!("{C} {C}x")),
            (vec!["abcd", "abcdef"], "xabcde", format!("x{C}e")),
            (vec!["abcd", "cdefg"], "-abcdefg-", format!("-{C}-")),
            (vec!["abcd", "cdefg"], "-abcdef-", format!("-{C}ef-")),
            (vec!["aaaa"], "aaaaaa", C.to_string()),
            (vec!["clé\nde feu"], "la clé\nde feu !", format!("la {C} !")),
        ] {
            for size in 1..=text.len() {
                assert_eq!(mask(&secrets, text, size), expected, "{text} by {size}");
            }
        }
    }

    #[test]
    fn what_cannot_be_a_secret_is_shown_at_once() {
        let secrets = [Zeroizing::new(b"s3cret".to_vec())];
        let mut masker = Masker::new(&secrets);
        assert_eq!(masker.next(b"Password: ", false), b"Password: ");
        assert_eq!(masker.next(b"yes", false), b"ye", "the s may start one");
        assert_eq!(masker.next(b"!", false), b"s!");
    }

    #[test]
    fn names_that_control_programs_are_refused() {
        for name in [
            "PATH",
            "Path",
            "LD_PRELOAD",
            "dyld_insert_libraries",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "BASH_ENV",
            "GIT_SSH_COMMAND",
            "RUSTPASS_SESSION",
            "PERL5OPT",
            "DOTNET_STARTUP_HOOKS",
        ] {
            assert!(is_refused_name(name), "{name}");
        }
        for name in [
            "GRAFANA_TOKEN",
            "DATABASE_URL",
            "NODE_ENV",
            "NODE_AUTH_TOKEN",
            "GIT_TOKEN",
            "GITHUB_TOKEN",
            "PATH_TO_MODEL",
            "LDAP_PASSWORD",
            "ENVIRONMENT",
        ] {
            assert!(!is_refused_name(name), "{name}");
        }
        let binding = |name: &str| EnvBinding {
            name: name.into(),
            value: String::new(),
            line: 1,
        };
        assert!(refused_names(&[binding("TOKEN"), binding("TOKENS")]).is_empty());
        let problems = refused_names(&[binding("Token"), binding("TOKEN"), binding("PATH")]);
        assert_eq!(problems.len(), 2, "{problems:?}");
    }
}
