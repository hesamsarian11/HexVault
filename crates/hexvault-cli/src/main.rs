//! HexVault command line. The password is never accepted as an argument.
//!
//! `HEXVAULT_PASSWORD` is available for scripts. It is visible to other
//! processes owned by the same user. Prefer the prompt.

#![allow(clippy::too_many_lines)]

use clap::{Args, Parser, Subcommand};
use hexvault_core::{
    copy_to_clipboard, create_vault, export_file, generate_password, import_file, is_internal,
    open_vault, put_note, put_password, put_record, read_note, read_password, read_record, search,
    security_report, update_note, CoreError, KdfParams, Note, ObjectKind, ObjectView,
    PasswordFields, RecordField, RecordFields,
};
use hexvault_storage::{export_package, import_package, inspect_structure, StoreError};
use hexvault_web::{serve, WebConfig};
use serde_json::{json, Value};
use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

const ABOUT: &str = "\
Local encrypted vault for files, notes, passwords, and records.

The password is never a command-line argument. Type it at the prompt, or set
HEXVAULT_PASSWORD for a script. That variable is visible to other processes
on this machine. Package passwords use HEXVAULT_PACKAGE_PASSWORD.
Entry passwords use HEXVAULT_ENTRY_PASSWORD. A replacement vault password uses
HEXVAULT_NEW_PASSWORD.

There is no password recovery. Encryption does not hide vault size or KDF
parameters, and it does not protect an unlocked vault from the operating system.
";

#[derive(Parser)]
#[command(name = "hexvault", version, about = "Local encrypted vault", long_about = ABOUT)]
struct Cli {
    /// Print machine-readable JSON on stdout. Secrets still appear when you asked to show them.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create, inspect, or change the password of a vault directory
    Vault {
        #[command(subcommand)]
        command: VaultCmd,
    },
    /// Import, list, export, and delete files
    File {
        #[command(subcommand)]
        command: FileCmd,
    },
    /// Store and read notes
    Note {
        #[command(subcommand)]
        command: NoteCmd,
    },
    /// Store, reveal, or generate passwords
    Password {
        #[command(subcommand)]
        command: PasswordCmd,
    },
    /// Store structured records
    Record {
        #[command(subcommand)]
        command: RecordCmd,
    },
    /// Copy objects into or out of a password-protected package
    Package {
        #[command(subcommand)]
        command: PackageCmd,
    },
    /// Check structure, and optionally decrypt every object to verify hashes
    Doctor(DoctorArgs),
    /// Show what the header reveals and what HexVault does not protect
    Security {
        #[command(subcommand)]
        command: SecurityCmd,
    },
    /// Start the local web API. Default bind is loopback.
    Web(WebArgs),
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Create a new directory vault
    Create {
        path: PathBuf,
        #[arg(long, default_value = "")]
        label: String,
        #[command(flatten)]
        kdf: KdfFlags,
        /// Chunk size in KiB. Default is 1024 (1 MiB). Allowed range is 64 to 4096.
        #[arg(long, default_value_t = 1024)]
        chunk_kib: u32,
    },
    /// Public header only. Does not ask for the password.
    Info { path: PathBuf },
    /// Replace the password. The old password is required. There is no recovery path.
    Passwd {
        path: PathBuf,
        #[command(flatten)]
        kdf: KdfFlags,
    },
}

#[derive(Subcommand)]
enum FileCmd {
    Import {
        vault: PathBuf,
        path: PathBuf,
        #[arg(long, default_value = "")]
        folder: String,
        #[arg(long, default_value = "")]
        tags: String,
    },
    List {
        vault: PathBuf,
        #[arg(long, default_value = "")]
        query: String,
    },
    Export {
        vault: PathBuf,
        id: String,
        dest: PathBuf,
    },
    Delete {
        vault: PathBuf,
        id: String,
        /// Best-effort overwrite of ciphertext files. Does not cover SSDs or snapshots.
        #[arg(long)]
        erase: bool,
    },
}

#[derive(Subcommand)]
enum NoteCmd {
    Add {
        vault: PathBuf,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        folder: String,
        #[arg(long, default_value = "")]
        tags: String,
        #[arg(long)]
        body_file: Option<PathBuf>,
    },
    List {
        vault: PathBuf,
        #[arg(long, default_value = "")]
        query: String,
    },
    Show {
        vault: PathBuf,
        id: String,
    },
    Edit {
        vault: PathBuf,
        id: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        folder: String,
        #[arg(long, default_value = "")]
        tags: String,
        #[arg(long)]
        body_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum PasswordCmd {
    Add {
        vault: PathBuf,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        username: String,
        #[arg(long, default_value = "")]
        url: String,
        #[arg(long, default_value = "")]
        notes: String,
        #[arg(long, default_value = "")]
        folder: String,
        #[arg(long, default_value = "")]
        tags: String,
        /// Generate the secret instead of prompting for HEXVAULT_ENTRY_PASSWORD.
        #[arg(long)]
        generate: bool,
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
    },
    List {
        vault: PathBuf,
        #[arg(long, default_value = "")]
        query: String,
    },
    Show {
        vault: PathBuf,
        id: String,
        /// Copy to wl-copy or xclip. The clipboard is not a secure boundary.
        #[arg(long)]
        copy: bool,
        #[arg(long, default_value_t = 20)]
        clear_after: u64,
    },
    /// Print a generated password. Nothing is stored.
    Generate {
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
    },
}

#[derive(Subcommand)]
enum RecordCmd {
    Add {
        vault: PathBuf,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        folder: String,
        #[arg(long, default_value = "")]
        tags: String,
        /// Searchable field, as key=value. Repeat the flag.
        #[arg(long = "field")]
        fields: Vec<String>,
        /// Hidden field, as key=value. The value is not stored in searchable metadata.
        #[arg(long = "secret")]
        secrets: Vec<String>,
    },
    List {
        vault: PathBuf,
        #[arg(long, default_value = "")]
        query: String,
    },
    Show {
        vault: PathBuf,
        id: String,
    },
}

#[derive(Subcommand)]
enum PackageCmd {
    Export {
        vault: PathBuf,
        dest: PathBuf,
        /// Limit the package to these object ids. Repeat the flag. Default is every object.
        #[arg(long = "id")]
        ids: Vec<String>,
        #[command(flatten)]
        kdf: KdfFlags,
    },
    Import {
        vault: PathBuf,
        path: PathBuf,
    },
}

#[derive(Args)]
struct DoctorArgs {
    path: PathBuf,
    /// Decrypt every object and check its SHA-256. Requires the vault password.
    #[arg(long)]
    verify: bool,
}

#[derive(Subcommand)]
enum SecurityCmd {
    /// Public header, plus known limitations. Does not unlock the vault.
    Status { path: PathBuf },
}

#[derive(Args)]
struct WebArgs {
    #[arg(long)]
    data_dir: PathBuf,
    #[arg(long, default_value = "127.0.0.1:7878")]
    bind: String,
    /// Required when --bind is not a loopback address.
    #[arg(long)]
    allow_remote: bool,
    #[arg(long, default_value_t = 15)]
    session_minutes: u64,
    /// Directory with the built web interface (`web/dist` after `npm run build`).
    /// Without it, only the API is served.
    #[arg(long, env = "HEXVAULT_UI_DIR")]
    ui_dir: Option<PathBuf>,
}

#[derive(Args, Clone)]
struct KdfFlags {
    /// Argon2id memory in MiB. The floor is 19. The default for a new vault is 64.
    #[arg(long, default_value_t = 64)]
    kdf_memory_mib: u32,
    /// Argon2id iterations. The floor is 2. The default is 3.
    #[arg(long, default_value_t = 3)]
    kdf_t: u32,
}

enum CliError {
    Core(CoreError),
    Usage(String),
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(err) => write!(f, "{err}"),
            Self::Usage(msg) => write!(f, "{msg}"),
        }
    }
}

impl From<CoreError> for CliError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl From<StoreError> for CliError {
    fn from(value: StoreError) -> Self {
        Self::Core(CoreError::from(value))
    }
}

impl From<std::io::Error> for CliError {
    fn from(value: std::io::Error) -> Self {
        Self::Core(CoreError::Store(StoreError::Io(value)))
    }
}

impl CliError {
    fn code(&self) -> u8 {
        match self {
            Self::Core(err) => err.exit_code(),
            Self::Usage(_) => 1,
        }
    }
}

fn main() -> ExitCode {
    match dispatch(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("hexvault: {err}");
            ExitCode::from(err.code())
        }
    }
}

fn dispatch(cli: Cli) -> Result<(), CliError> {
    let json_mode = cli.json;
    match cli.command {
        Cmd::Vault { command } => match command {
            VaultCmd::Create {
                path,
                label,
                kdf,
                chunk_kib,
            } => cmd_create(json_mode, &path, &label, &kdf, chunk_kib),
            VaultCmd::Info { path } => cmd_info(json_mode, &path),
            VaultCmd::Passwd { path, kdf } => cmd_passwd(json_mode, &path, &kdf),
        },
        Cmd::File { command } => match command {
            FileCmd::Import {
                vault,
                path,
                folder,
                tags,
            } => {
                let mut opened = open_vault(
                    &vault,
                    secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
                )?;
                let view = import_file(&mut opened, &path, &folder, split_tags(&tags))?;
                print_view(json_mode, &view, "imported");
                Ok(())
            }
            FileCmd::List { vault, query } => {
                list_kind(json_mode, &vault, ObjectKind::File, &query)
            }
            FileCmd::Export { vault, id, dest } => {
                let opened = open_vault(
                    &vault,
                    secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
                )?;
                let n = export_file(&opened, &id, &dest)?;
                emit(
                    json_mode,
                    json!({"id": id, "bytes": n, "dest": dest}),
                    &format!("wrote {n} bytes"),
                );
                Ok(())
            }
            FileCmd::Delete { vault, id, erase } => delete_one(json_mode, &vault, &id, erase),
        },
        Cmd::Note { command } => match command {
            NoteCmd::Add {
                vault,
                title,
                folder,
                tags,
                body_file,
            } => {
                let body = read_text(body_file.as_deref())?;
                let mut opened = open_vault(
                    &vault,
                    secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
                )?;
                let view = put_note(
                    &mut opened,
                    &Note {
                        title,
                        body,
                        folder,
                        tags: split_tags(&tags),
                    },
                )?;
                print_view(json_mode, &view, "stored note");
                Ok(())
            }
            NoteCmd::List { vault, query } => {
                list_kind(json_mode, &vault, ObjectKind::Note, &query)
            }
            NoteCmd::Show { vault, id } => {
                let opened = open_vault(
                    &vault,
                    secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
                )?;
                let note = read_note(&opened, &id)?;
                emit(
                    json_mode,
                    json!({"id": id, "title": note.title, "folder": note.folder, "tags": note.tags, "body": note.body}),
                    &format!("{}\n\n{}", note.title, note.body),
                );
                Ok(())
            }
            NoteCmd::Edit {
                vault,
                id,
                title,
                folder,
                tags,
                body_file,
            } => {
                let body = read_text(body_file.as_deref())?;
                let mut opened = open_vault(
                    &vault,
                    secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
                )?;
                let view = update_note(
                    &mut opened,
                    &id,
                    &Note {
                        title,
                        body,
                        folder,
                        tags: split_tags(&tags),
                    },
                )?;
                print_view(json_mode, &view, "updated note");
                Ok(())
            }
        },
        Cmd::Password { command } => match command {
            PasswordCmd::Add {
                vault,
                title,
                username,
                url,
                notes,
                folder,
                tags,
                generate,
                length,
                no_symbols,
            } => {
                let mut entry_password = if generate {
                    generate_password(length, !no_symbols)?.password
                } else {
                    secret("Entry password", "HEXVAULT_ENTRY_PASSWORD", true)?
                };
                let mut opened = open_vault(
                    &vault,
                    secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
                )?;
                let mut fields = PasswordFields {
                    title,
                    username,
                    password: entry_password.to_string(),
                    url,
                    notes,
                    totp: String::new(),
                    folder,
                    tags: split_tags(&tags),
                };
                let view = put_password(&mut opened, &fields)?;
                fields.password.zeroize();
                entry_password.zeroize();
                print_view(json_mode, &view, "stored password");
                Ok(())
            }
            PasswordCmd::List { vault, query } => {
                list_kind(json_mode, &vault, ObjectKind::Password, &query)
            }
            PasswordCmd::Show {
                vault,
                id,
                copy,
                clear_after,
            } => {
                let opened = open_vault(
                    &vault,
                    secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
                )?;
                let secret_value = read_password(&opened, &id)?;
                let clip = if copy {
                    Some(copy_to_clipboard(
                        secret_value.password.as_str(),
                        clear_after,
                    )?)
                } else {
                    None
                };
                emit(
                    json_mode,
                    json!({
                        "id": id,
                        "title": secret_value.title,
                        "username": secret_value.username,
                        "password": secret_value.password.as_str(),
                        "url": secret_value.url,
                        "notes": secret_value.notes.as_str(),
                        "clipboard": clip.as_ref().map(|c| c.limitation.clone()),
                    }),
                    &format!(
                        "{}\nusername: {}\npassword: {}\nurl: {}\n{}\n{}",
                        secret_value.title,
                        secret_value.username,
                        secret_value.password.as_str(),
                        secret_value.url,
                        secret_value.notes.as_str(),
                        clip.map(|c| format!("clipboard via {} — {}", c.tool, c.limitation))
                            .unwrap_or_default()
                    ),
                );
                Ok(())
            }
            PasswordCmd::Generate { length, no_symbols } => {
                let generated = generate_password(length, !no_symbols)?;
                emit(
                    json_mode,
                    json!({"password": generated.password.as_str(), "length": generated.length, "symbols": generated.symbols}),
                    generated.password.as_str(),
                );
                Ok(())
            }
        },
        Cmd::Record { command } => match command {
            RecordCmd::Add {
                vault,
                title,
                folder,
                tags,
                fields,
                secrets,
            } => {
                let mut parsed = Vec::new();
                for field in fields {
                    parsed.push(parse_field(&field, false)?);
                }
                for field in secrets {
                    parsed.push(parse_field(&field, true)?);
                }
                let mut opened = open_vault(
                    &vault,
                    secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
                )?;
                let view = put_record(
                    &mut opened,
                    &RecordFields {
                        title,
                        folder,
                        tags: split_tags(&tags),
                        fields: parsed,
                    },
                )?;
                print_view(json_mode, &view, "stored record");
                Ok(())
            }
            RecordCmd::List { vault, query } => {
                list_kind(json_mode, &vault, ObjectKind::Record, &query)
            }
            RecordCmd::Show { vault, id } => {
                let opened = open_vault(
                    &vault,
                    secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
                )?;
                let record = read_record(&opened, &id)?;
                emit(
                    json_mode,
                    json!({"id": id, "title": record.title, "folder": record.folder, "tags": record.tags, "fields": record.fields}),
                    &format!("{}{}", record.title, fields_text(&record.fields)),
                );
                Ok(())
            }
        },
        Cmd::Package { command } => match command {
            PackageCmd::Export {
                vault,
                dest,
                ids,
                kdf,
            } => {
                let opened = open_vault(
                    &vault,
                    secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
                )?;
                let package_pw = secret("Package password", "HEXVAULT_PACKAGE_PASSWORD", true)?;
                if dest.exists() {
                    return Err(CliError::Usage("destination already exists".into()));
                }
                let mut file = File::create(&dest)?;
                let selected = if ids.is_empty() {
                    None
                } else {
                    Some(ids.as_slice())
                };
                let n = export_package(
                    &opened,
                    &mut file,
                    package_pw.as_bytes(),
                    kdf_params(&kdf)?,
                    selected,
                )?;
                file.sync_all()?;
                emit(
                    json_mode,
                    json!({"objects": n, "dest": dest, "protection": "password"}),
                    &format!(
                        "wrote a password-protected package with {n} objects. It is not anonymous."
                    ),
                );
                Ok(())
            }
            PackageCmd::Import { vault, path } => {
                let mut opened = open_vault(
                    &vault,
                    secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
                )?;
                let package_pw = secret("Package password", "HEXVAULT_PACKAGE_PASSWORD", false)?;
                let mut file = File::open(path)?;
                let views = import_package(&mut opened, &mut file, package_pw.as_bytes())?;
                emit(
                    json_mode,
                    json!({"imported": views.len(), "objects": views.iter().map(view_json).collect::<Vec<_>>()}),
                    &format!("imported {} objects", views.len()),
                );
                Ok(())
            }
        },
        Cmd::Doctor(args) => {
            if args.verify {
                let opened = open_vault(
                    &args.path,
                    secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
                )?;
                let report = opened.doctor(true)?;
                print_doctor(json_mode, &report);
            } else {
                let report = inspect_structure(&args.path)?;
                print_doctor(json_mode, &report);
            }
            Ok(())
        }
        Cmd::Security { command } => match command {
            SecurityCmd::Status { path } => {
                let report = security_report(None, &path)?;
                emit(
                    json_mode,
                    json!({
                        "locked": report.locked,
                        "format_version": report.format_version,
                        "vault_id": report.vault_id,
                        "chunk_size": report.chunk_size,
                        "kdf_alg": report.kdf_alg,
                        "kdf_version": report.kdf_version,
                        "m_cost_kib": report.m_cost_kib,
                        "t_cost": report.t_cost,
                        "p_cost": report.p_cost,
                        "slot_kinds": report.slot_kinds,
                        "limitations": report.limitations,
                    }),
                    &format!(
                        "locked: {}\nformat: {}\nvault id: {}\nchunks: {} bytes\n{} {} memory={} KiB time={} lanes={}\nslots: {}\n\n{}",
                        report.locked,
                        report.format_version,
                        report.vault_id,
                        report.chunk_size,
                        report.kdf_alg,
                        report.kdf_version,
                        report.m_cost_kib,
                        report.t_cost,
                        report.p_cost,
                        report.slot_kinds.join(", "),
                        report.limitations.join("\n")
                    ),
                );
                Ok(())
            }
        },
        Cmd::Web(args) => cmd_web(args),
    }
}

fn cmd_create(
    json_mode: bool,
    path: &Path,
    label: &str,
    flags: &KdfFlags,
    chunk_kib: u32,
) -> Result<(), CliError> {
    let password = secret("Vault password", "HEXVAULT_PASSWORD", true)?;
    let vault = create_vault(
        path,
        password.as_bytes(),
        label,
        kdf_params(flags)?,
        chunk_bytes(chunk_kib)?,
    )?;
    let info = vault.public_info();
    emit(
        json_mode,
        json!({
            "created": true,
            "path": path,
            "vault_id": info.vault_id,
            "chunk_size": info.chunk_size,
            "m_cost_kib": info.m_cost_kib,
            "t_cost": info.t_cost,
            "recovery": false
        }),
        &format!(
            "created {}\nid {}\nArgon2id memory={} KiB time={} lanes={}\nchunk {} bytes\nThere is no password recovery.",
            path.display(),
            info.vault_id,
            info.m_cost_kib,
            info.t_cost,
            info.p_cost,
            info.chunk_size
        ),
    );
    Ok(())
}

fn cmd_info(json_mode: bool, path: &Path) -> Result<(), CliError> {
    let report = security_report(None, path)?;
    emit(
        json_mode,
        json!({
            "format_version": report.format_version,
            "vault_id": report.vault_id,
            "chunk_size": report.chunk_size,
            "kdf_alg": report.kdf_alg,
            "m_cost_kib": report.m_cost_kib,
            "t_cost": report.t_cost,
            "p_cost": report.p_cost,
            "slot_kinds": report.slot_kinds
        }),
        &format!(
            "{}\nformat {} · {} · {} KiB · t={} · p={} · chunk {}",
            report.vault_id,
            report.format_version,
            report.kdf_alg,
            report.m_cost_kib,
            report.t_cost,
            report.p_cost,
            report.chunk_size
        ),
    );
    Ok(())
}

fn cmd_passwd(json_mode: bool, path: &Path, flags: &KdfFlags) -> Result<(), CliError> {
    let current = secret("Current password", "HEXVAULT_PASSWORD", false)?;
    let mut vault = open_vault(path, current.as_bytes())?;
    let next = secret("New password", "HEXVAULT_NEW_PASSWORD", true)?;
    vault.change_password(next.as_bytes(), kdf_params(flags)?)?;
    emit(
        json_mode,
        json!({"changed": true, "recovery": false}),
        "password changed. The previous password no longer opens this vault.",
    );
    Ok(())
}

fn cmd_web(args: WebArgs) -> Result<(), CliError> {
    if args.session_minutes == 0 || args.session_minutes > 24 * 60 {
        return Err(CliError::Usage("session minutes must be 1 to 1440".into()));
    }
    let addr: SocketAddr = args.bind.parse().map_err(|_| {
        CliError::Usage("bind must be an ip:port, for example 127.0.0.1:7878".into())
    })?;
    if !addr.ip().is_loopback() && !args.allow_remote {
        return Err(CliError::Usage(
            "refusing a non-loopback bind without --allow-remote. Every client that can connect is trusted.".into(),
        ));
    }
    std::fs::create_dir_all(&args.data_dir)?;
    if let Some(dir) = &args.ui_dir {
        if !dir.join("index.html").is_file() {
            return Err(CliError::Usage(format!(
                "no index.html in {}. Build the interface first: npm run build in web/",
                dir.display()
            )));
        }
        eprintln!("hexvault: interface on http://{addr}");
    }
    eprintln!("hexvault: API on http://{addr}");
    eprintln!("hexvault: this process is the trust boundary. The browser is not.");
    if !addr.ip().is_loopback() {
        eprintln!("hexvault: remote bind is enabled. Anything that can reach this port can present a password.");
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| CliError::Usage(err.to_string()))?;
    rt.block_on(serve(
        WebConfig {
            data_dir: args.data_dir,
            session_ttl: Duration::from_secs(args.session_minutes * 60),
            ui_dir: args.ui_dir,
        },
        addr,
    ))
    .map_err(CliError::Usage)?;
    Ok(())
}

fn list_kind(json_mode: bool, vault: &Path, kind: ObjectKind, query: &str) -> Result<(), CliError> {
    let opened = open_vault(
        vault,
        secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
    )?;
    let all: Vec<ObjectView> = opened
        .list(Some(kind))
        .into_iter()
        .filter(|view| !is_internal(view))
        .collect();
    let matched: Vec<ObjectView> = if query.is_empty() {
        all
    } else {
        search(&all, query, Some(kind))
            .into_iter()
            .cloned()
            .collect()
    };
    let lines = matched
        .iter()
        .map(|v| {
            format!(
                "{}  {:8}  {:>10}  {}",
                v.id,
                v.kind.as_str(),
                v.size,
                v.name
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    emit(
        json_mode,
        json!({"objects": matched.iter().map(view_json).collect::<Vec<_>>()}),
        if lines.is_empty() { "(none)" } else { &lines },
    );
    Ok(())
}

fn delete_one(json_mode: bool, vault: &Path, id: &str, erase: bool) -> Result<(), CliError> {
    let mut opened = open_vault(
        vault,
        secret("Vault password", "HEXVAULT_PASSWORD", false)?.as_bytes(),
    )?;
    opened.delete(id, erase)?;
    emit(
        json_mode,
        json!({
            "deleted": true,
            "id": id,
            "erase": erase,
            "note": "The wrapped key is removed. Overwrite is best-effort and does not cover SSDs, snapshots, or backups."
        }),
        "deleted. The wrapped data key is gone. Overwrite, if requested, is best-effort.",
    );
    Ok(())
}

fn print_view(json_mode: bool, view: &ObjectView, human: &str) {
    emit(
        json_mode,
        view_json(view),
        &format!("{human}\n{}  {}", view.id, view.name),
    );
}

fn print_doctor(json_mode: bool, report: &hexvault_storage::DoctorReport) {
    emit(
        json_mode,
        json!({
            "header_ok": report.header_ok,
            "unlocked": report.unlocked,
            "object_count": report.object_count,
            "missing_chunks": report.missing_chunks,
            "hash_mismatches": report.hash_mismatches,
            "orphan_dirs": report.orphan_dirs,
            "issues": report.issues
        }),
        &format!(
            "header_ok={} unlocked={} objects={} missing_chunks={} hash_mismatches={}\n{}",
            report.header_ok,
            report.unlocked,
            report.object_count,
            report.missing_chunks,
            report.hash_mismatches,
            report.issues.join("\n")
        ),
    );
}

fn view_json(view: &ObjectView) -> Value {
    json!({
        "id": view.id,
        "kind": view.kind.as_str(),
        "name": view.name,
        "folder": view.folder,
        "tags": view.tags,
        "mime": view.mime,
        "size": view.size,
        "sha256": view.sha256
    })
}

fn fields_text(fields: &[RecordField]) -> String {
    let mut out = String::new();
    for field in fields {
        out.push('\n');
        out.push_str(&field.key);
        out.push_str(": ");
        out.push_str(&field.value);
        if field.sensitive {
            out.push_str("  (not searchable)");
        }
    }
    out
}

fn emit(json_mode: bool, value: Value, human: &str) {
    if json_mode {
        println!("{value}");
    } else if !human.is_empty() {
        println!("{human}");
    }
}

fn kdf_params(flags: &KdfFlags) -> Result<KdfParams, CliError> {
    let params = KdfParams {
        m_cost_kib: flags.kdf_memory_mib.saturating_mul(1024),
        t_cost: flags.kdf_t,
        p_cost: 1,
    };
    params.validate().map_err(|_| {
        CliError::Usage("KDF parameters are outside the allowed range (19–1024 MiB, t=2–10)".into())
    })?;
    Ok(params)
}

fn chunk_bytes(kib: u32) -> Result<u32, CliError> {
    let bytes = kib
        .checked_mul(1024)
        .ok_or_else(|| CliError::Usage("chunk size overflow".into()))?;
    if !(64 * 1024..=4 * 1024 * 1024).contains(&bytes) {
        return Err(CliError::Usage("chunk size must be 64 to 4096 KiB".into()));
    }
    Ok(bytes)
}

fn split_tags(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

fn parse_field(raw: &str, sensitive: bool) -> Result<RecordField, CliError> {
    let (key, value) = raw
        .split_once('=')
        .ok_or_else(|| CliError::Usage("a field must be key=value".into()))?;
    if key.is_empty() {
        return Err(CliError::Usage("a field key cannot be empty".into()));
    }
    Ok(RecordField {
        key: key.to_string(),
        value: value.to_string(),
        sensitive,
    })
}

fn secret(label: &str, env_key: &str, confirm: bool) -> Result<Zeroizing<String>, CliError> {
    if let Ok(value) = std::env::var(env_key) {
        eprintln!("hexvault: using {env_key}. Other processes on this machine can read it.");
        check_secret(&value)?;
        return Ok(Zeroizing::new(value));
    }
    if !io::stdin().is_terminal() {
        return Err(CliError::Usage(format!(
            "no terminal for the password prompt; set {env_key}"
        )));
    }
    let mut first = rpassword::prompt_password(format!("{label}: ")).map_err(CliError::from)?;
    if confirm {
        let mut second = rpassword::prompt_password("Repeat password: ").map_err(CliError::from)?;
        let same = first == second;
        second.zeroize();
        if !same {
            first.zeroize();
            return Err(CliError::Usage("passwords did not match".into()));
        }
    }
    check_secret(&first)?;
    Ok(Zeroizing::new(first))
}

fn check_secret(value: &str) -> Result<(), CliError> {
    if value.len() < 10 || value.len() > 1024 {
        return Err(CliError::Usage(
            "password must be 10 to 1024 bytes. That is a length floor, not a strength score."
                .into(),
        ));
    }
    Ok(())
}

fn read_text(path: Option<&Path>) -> Result<String, CliError> {
    const MAX: u64 = 8 * 1024 * 1024;
    let bytes = if let Some(path) = path {
        read_capped(path, MAX)?
    } else if std::env::var_os("HEXVAULT_PASSWORD").is_some() && !io::stdin().is_terminal() {
        read_reader(&mut io::stdin(), MAX)?
    } else if io::stdin().is_terminal() {
        eprintln!("Text. Finish with Ctrl-D.");
        read_reader(&mut io::stdin(), MAX)?
    } else {
        return Err(CliError::Usage(
            "pass --body-file, or pipe the text while HEXVAULT_PASSWORD is set".into(),
        ));
    };
    String::from_utf8(bytes).map_err(|_| CliError::Usage("text is not UTF-8".into()))
}

fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, CliError> {
    let file = File::open(path)?;
    read_reader(file, max)
}

fn read_reader(reader: impl Read, max: u64) -> Result<Vec<u8>, CliError> {
    let mut limited = reader.take(max.saturating_add(1));
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(CliError::Usage(
            "text is larger than 8 MiB; import it as a file".into(),
        ));
    }
    Ok(buf)
}
