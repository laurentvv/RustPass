# Security review: `unlock`, `run` and `inject`

Written on 2026-12-25, before the code. It says what these commands protect, what they cannot
protect, and which designs were refused. A change that contradicts this page starts by changing it.

## What is new

Until now RustPass only gave a value to the person who asked for it. These commands go further:

| Command | New exposure |
| --- | --- |
| `unlock` | The key of a database stays usable, for a limited time, without typing the password |
| `run` | Field values enter the environment of a program RustPass did not write |
| `inject` | Field values enter a stream, or a file when asked |

## Who is trusted

- **Trusted:** the user, the account they are logged in with, the approvals in the user's
  configuration directory, the program the user types after `--`.
- **Not trusted:** the checkout. `.env.rp`, `.env.example`, the manifest and templates can change
  with a `git pull`. They may ask for a value; only a local approval grants it.
- **Out of reach:** a hostile program that already runs under the same account, or an
  administrator. It can read the keyboard, the memory and the environment of other programs. No
  design below pretends to stop it.

## Sessions

`unlock` asks for the password once and creates a session made of two halves:

- a **token** (session number and 256-bit random key), printed for the shell to keep in
  `RUSTPASS_SESSION`;
- a **file** in a private directory of the user, holding the composite key of the database
  encrypted with XChaCha20-Poly1305 under that random key.

Neither half opens anything alone. The database path, its identifier, the creation time and the
expiry are authenticated with the ciphertext, so they cannot be edited.

| Rule | Reason |
| --- | --- |
| The token is never written to disk, a log or an error message | It is the key |
| `unlock` refuses to print the token on a terminal | It would stay in the scrollback |
| 30 minutes by default, 12 hours at most, never extended by use | A forgotten shell closes itself |
| One session opens one database: same path, same root identifier | A token must not follow a swapped file |
| An altered, expired, ended or foreign session is never used | The password is asked again, and the reason is shown |
| A clock set back before the creation time ends the session | Otherwise it could be kept alive |
| Sessions only serve commands that read | Saving still needs the credentials themselves |
| `-k` or `--no-password` on the command line ignores the session | What is typed wins |
| `lock` deletes the file of every session and needs no token | It must work from any shell |

**Accepted.** Every program started from that shell inherits the token, as with other password
manager CLIs. `run` removes it from the program it starts; the shell itself cannot. The composite
key opens every copy of the database that has the same password, older backups included. A change
of the master password makes it useless for the new file.

**Refused.**

- *Background agent:* a process to authenticate, update and stop, for the same exposure to
  programs of the same account.
- *Key in a file without a token,* even with strict permissions: a copied profile or backup would
  be enough.
- *Storing the password* rather than the composite key: people reuse passwords.
- *Storing the transformed key,* which would skip Argon2: every save changes it, and losing it is
  no less serious.

## `run`

Order of work: read the env file and the approvals, check the names, open the database, check
every variable, close the database, then start the program. Any failure stops before the start.

| Rule | Reason |
| --- | --- |
| A profile is required (`dev` when none is named), and its database is the only one used | A checkout must not pick a database, and `prod` is never a fallback |
| Every variable must be approved and `OK`, or optional in a manifest | A half-configured program is worse than none |
| The program and its arguments come from the command line only, after `--` | No file can name a command |
| No shell is involved | Nothing in a value or a name is interpreted |
| Values travel in the environment of the child only | Arguments are visible to every account |
| Names that change how programs load code or find commands are refused (`PATH`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `PYTHONPATH`, `BASH_ENV`, `GIT_SSH_COMMAND`...), as are names starting with `RUSTPASS_` | An approval grants a value to a program, not control of it |
| Names that differ only by case are refused on every system | Windows would silently keep one |
| A value holding a NUL character is refused | It cannot be passed whole |
| Values of protected fields are masked in the output of the program | A stack trace often prints the environment |

RustPass uses its own exit codes when the program did not run: 125 for a refusal, 126 when the
program cannot be started, 127 when it is not found. Otherwise the code is that of the program;
on Unix, 128 plus the signal number when a signal ended it.

**Masking is a safety net, not a barrier.** It finds the exact bytes of a value, across the
boundaries of reads. It does not find a value that the program encoded, cut, or wrote elsewhere.
Values under four bytes are not masked, because half the output would be; `run` says which. A
masked program writes to a pipe, so it may drop colors or prompts: `--no-masking` gives it the
terminal back.

**Accepted.** The program, and what it starts, can read, log or send the values: approving a
mapping does not make a repository, a Compose file or a script trustworthy. On most systems other
programs of the same account can read the environment. The operating system keeps copies of it
that RustPass cannot erase. `docker compose up` stores values in the configuration of containers.

**Refused.**

- *Temporary env files:* they survive a crash and get backed up.
- *Placeholders in arguments:* visible in process lists.
- *`run` without approvals,* even with a full path to the database: the env file would decide.
- *Asking for an approval inside `run`:* a question in the way gets a reflex answer. `init` shows
  the whole list, away from the program.

## `inject`

`inject` copies a template and replaces each `{{ rp://... }}`.

| Rule | Reason |
| --- | --- |
| A reference is replaced only if the profile approves that exact text for some variable, and the entry is still the approved one | The template belongs to the checkout |
| Other braces are left as they are | Templates of other tools use them too |
| One failure and nothing is written, not even the beginning | A partial file looks complete |
| Inserted values are not searched for references | A value must not call another |
| Standard output by default; a file only with `--out` | Plaintext on disk is a decision |
| `--out` refuses a file that exists, unless `--force`; it never accepts the template itself | Nothing is lost silently |
| The file is created readable by its owner only on Unix | On Windows it takes the permissions of its folder |

**Accepted.** Values are inserted as they are. RustPass does not know the format of the file, so a
quote or a line break in a value can change the meaning of a YAML or JSON file. The file stays in
plaintext until the user deletes it.

**Refused.** Conditions, loops, defaults and functions: a template language is a program from the
checkout.

## Sources

- [`op run`](https://www.1password.dev/cli/reference/commands/run), read on 2026-12-25: masking of
  standard output and error by default, `--no-masking`, precedence of env files over the shell.
- [`chacha20poly1305` 0.11](https://docs.rs/chacha20poly1305/0.11.0): XChaCha20-Poly1305 with
  associated data and a random 192-bit nonce.
- The proposal and the questions in [issue 5](https://github.com/laurentvv/RustPass/issues/5).
