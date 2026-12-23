//! CLI parsing + panel configuration (installer contract, docs/INSTALL.md).
//!
//! Config file is a small TOML subset, parsed by hand (no extra dependency):
//! `[section]` headers, `key = "string" | 'string' | integer | boolean`,
//! `#` comments. Unknown sections/keys are ignored for forward compatibility.
//!
//! Precedence: built-in defaults < config file < environment variables.
//! Relative paths are resolved against the process working directory
//! (the installer writes absolute paths everywhere).
use std::collections::HashMap;
use std::path::PathBuf;

pub const USAGE: &str = "\
AZARAKHSH — panel backend

USAGE:
    vireon [--version | --help]
    vireon serve        [--config PATH]
    vireon migrate      [--config PATH]
    vireon create-admin [--config PATH] --username NAME
                        (password from VIREON_ADMIN_PASSWORD env var)
    vireon backup       [--config PATH] --output FILE
    vireon restore      [--config PATH] --input FILE

With no arguments, `serve` runs with environment/default settings.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Serve { config: Option<PathBuf> },
    Migrate { config: Option<PathBuf> },
    CreateAdmin { config: Option<PathBuf>, username: String },
    Backup { config: Option<PathBuf>, output: PathBuf },
    Restore { config: Option<PathBuf>, input: PathBuf },
    Version,
    Help,
}

/// Parse argv (without argv[0]). Flags accept `--flag value` and `--flag=value`.
pub fn parse_args(args: &[String]) -> Result<Command, String> {
    if args.is_empty() {
        return Ok(Command::Serve { config: None });
    }
    match args[0].as_str() {
        "--version" | "-V" | "version" => return Ok(Command::Version),
        "--help" | "-h" | "help" => return Ok(Command::Help),
        _ => {}
    }
    let sub = args[0].as_str();
    if !["serve", "migrate", "create-admin", "backup", "restore"].contains(&sub) {
        return Err(format!("unknown command: {sub}"));
    }
    let mut config: Option<PathBuf> = None;
    let mut username: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut input: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        let (flag, inline_val) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let take_value = |i: &mut usize| -> Result<String, String> {
            if let Some(v) = &inline_val {
                if v.is_empty() { return Err(format!("missing value for {flag}")); }
                return Ok(v.clone());
            }
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--config" => config = Some(PathBuf::from(take_value(&mut i)?)),
            "--username" => username = Some(take_value(&mut i)?),
            "--output" => output = Some(PathBuf::from(take_value(&mut i)?)),
            "--input" => input = Some(PathBuf::from(take_value(&mut i)?)),
            "--help" | "-h" => return Ok(Command::Help),
            other => return Err(format!("unknown flag for {sub}: {other}")),
        }
        i += 1;
    }
    match sub {
        "serve" => Ok(Command::Serve { config }),
        "migrate" => Ok(Command::Migrate { config }),
        "create-admin" => Ok(Command::CreateAdmin {
            config,
            username: username.ok_or("create-admin requires --username NAME")?,
        }),
        "backup" => Ok(Command::Backup {
            config,
            output: output.ok_or("backup requires --output FILE")?,
        }),
        "restore" => Ok(Command::Restore {
            config,
            input: input.ok_or("restore requires --input FILE")?,
        }),
        _ => unreachable!(),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TomlVal {
    Str(String),
    Int(i64),
    Bool(bool),
}

/// Strip a trailing `#` comment that is not inside quotes.
fn strip_comment(line: &str) -> &str {
    let mut in_str: Option<char> = None;
    let mut prev = '\0';
    for (idx, ch) in line.char_indices() {
        match in_str {
            Some(q) => {
                if ch == q && prev != '\\' { in_str = None; }
            }
            None => match ch {
                '"' | '\'' => in_str = Some(ch),
                '#' => return line[..idx].trim_end(),
                _ => {}
            },
        }
        prev = ch;
    }
    line.trim_end()
}

fn parse_value(raw: &str, line_no: usize) -> Result<TomlVal, String> {
    let v = raw.trim();
    if let Some(rest) = v.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        loop {
            match chars.next() {
                None => return Err(format!("line {line_no}: unterminated string")),
                Some('"') => {
                    if chars.as_str().trim().is_empty() {
                        return Ok(TomlVal::Str(out));
                    }
                    return Err(format!("line {line_no}: trailing characters after string"));
                }
                Some('\\') => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some(other) => return Err(format!("line {line_no}: unsupported escape \\{other}")),
                    None => return Err(format!("line {line_no}: unterminated string")),
                },
                Some(ch) => out.push(ch),
            }
        }
    }
    if let Some(rest) = v.strip_prefix('\'') {
        return match rest.strip_suffix('\'') {
            Some(inner) if !inner.contains('\'') => Ok(TomlVal::Str(inner.to_string())),
            _ => Err(format!("line {line_no}: unterminated literal string")),
        };
    }
    match v {
        "true" => return Ok(TomlVal::Bool(true)),
        "false" => return Ok(TomlVal::Bool(false)),
        _ => {}
    }
    let cleaned: String = v.chars().filter(|c| *c != '_').collect();
    cleaned.parse::<i64>()
        .map(TomlVal::Int)
        .map_err(|_| format!("line {line_no}: unsupported value: {v}"))
}

/// Parse the TOML subset into section -> key -> value.
pub fn parse_toml(text: &str) -> Result<HashMap<String, HashMap<String, TomlVal>>, String> {
    let mut out: HashMap<String, HashMap<String, TomlVal>> = HashMap::new();
    let mut section = String::new();
    for (n, raw_line) in text.lines().enumerate() {
        let line_no = n + 1;
        let line = strip_comment(raw_line).trim();
        if line.is_empty() { continue; }
        if let Some(rest) = line.strip_prefix('[') {
            let name = rest.strip_suffix(']')
                .ok_or_else(|| format!("line {line_no}: malformed section header"))?
                .trim();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
                return Err(format!("line {line_no}: invalid section name: {name}"));
            }
            section = name.to_string();
            out.entry(section.clone()).or_default();
            continue;
        }
        let (key, value) = line.split_once('=')
            .ok_or_else(|| format!("line {line_no}: expected key = value"))?;
        let key = key.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || "_-".contains(c)) {
            return Err(format!("line {line_no}: invalid key: {key}"));
        }
        let val = parse_value(value, line_no)?;
        out.entry(section.clone()).or_default().insert(key.to_string(), val);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: String,
    pub port: u16,
    /// True when the port came from the config file or the environment
    /// (as opposed to the built-in default). `serve` only falls back to the
    /// DB-stored `panel_port` setting when this is false.
    pub port_explicit: bool,
    pub frontend_dir: Option<PathBuf>,
    pub db_path: PathBuf,
    pub data_dir: Option<PathBuf>,
    pub backup_dir: PathBuf,
    pub log_dir: Option<PathBuf>,
    pub log_file: Option<PathBuf>,
    /// Server key file for DB secret encryption at rest (installer:
    /// /etc/vireon/secret.key). The CLI wires it into
    /// VIREON_SECRET_FILE unless the environment sets a key itself;
    /// see secrets.rs. Session/subscription tokens stay random+hashed.
    pub secret_file: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            bind: "127.0.0.1".into(),
            port: 8080,
            port_explicit: false,
            frontend_dir: None,
            db_path: PathBuf::from("vireon.db"),
            data_dir: None,
            backup_dir: PathBuf::from("backups"),
            log_dir: None,
            log_file: None,
            secret_file: None,
            config_path: None,
        }
    }
}

impl Config {
    pub fn listen_addr(&self) -> String {
        if self.bind.contains(':') && !self.bind.starts_with('[') {
            format!("[{}]:{}", self.bind, self.port) // bare IPv6
        } else {
            format!("{}:{}", self.bind, self.port)
        }
    }

    fn toml_str(map: &HashMap<String, HashMap<String, TomlVal>>, section: &str, key: &str)
        -> Result<Option<String>, String>
    {
        match map.get(section).and_then(|s| s.get(key)) {
            None => Ok(None),
            Some(TomlVal::Str(s)) => Ok(Some(s.clone())),
            Some(_) => Err(format!("config [{section}] {key} must be a string")),
        }
    }

    /// Resolve defaults < TOML map < env map. Pure for unit tests.
    pub fn resolve(
        toml: Option<&HashMap<String, HashMap<String, TomlVal>>>,
        env: &HashMap<String, String>,
        config_path: Option<PathBuf>,
    ) -> Result<Config, String> {
        let mut cfg = Config { config_path, ..Config::default() };
        let mut db_explicit = false;
        let mut backup_explicit = false;

        if let Some(map) = toml {
            if let Some(v) = Self::toml_str(map, "panel", "bind")? { cfg.bind = v; }
            if let Some(v) = map.get("panel").and_then(|s| s.get("port")) {
                match v {
                    TomlVal::Int(p) if (1..=65535).contains(p) => {
                        cfg.port = *p as u16;
                        cfg.port_explicit = true;
                    }
                    _ => return Err("config [panel] port must be an integer in 1..=65535".into()),
                }
            }
            if let Some(v) = Self::toml_str(map, "panel", "frontend_dir")? {
                cfg.frontend_dir = Some(PathBuf::from(v));
            }
            if let Some(v) = Self::toml_str(map, "database", "path")? {
                cfg.db_path = PathBuf::from(v);
                db_explicit = true;
            }
            if let Some(v) = Self::toml_str(map, "paths", "data_dir")? {
                cfg.data_dir = Some(PathBuf::from(v));
            }
            if let Some(v) = Self::toml_str(map, "paths", "backup_dir")? {
                cfg.backup_dir = PathBuf::from(v);
                backup_explicit = true;
            }
            if let Some(v) = Self::toml_str(map, "paths", "log_dir")? {
                cfg.log_dir = Some(PathBuf::from(v));
            }
            if let Some(v) = Self::toml_str(map, "paths", "secret_file")? {
                cfg.secret_file = Some(PathBuf::from(v));
            }
        }

        let env_get = |keys: &[&str]| -> Option<String> {
            keys.iter().find_map(|k| env.get(*k)).filter(|v| !v.is_empty()).cloned()
        };
        // VIREON_BIND is the legacy "host:port" form; VIREON_PANEL_BIND is host-only.
        if let Some(v) = env_get(&["VIREON_PANEL_BIND"]) {
            cfg.bind = v;
        } else if let Some(v) = env_get(&["VIREON_BIND"]) {
            if let Ok(addr) = v.parse::<std::net::SocketAddr>() {
                cfg.bind = addr.ip().to_string();
                cfg.port = addr.port();
                cfg.port_explicit = true;
            } else {
                cfg.bind = v;
            }
        }
        if let Some(v) = env_get(&["VIREON_PANEL_PORT"]) {
            cfg.port = v.trim().parse::<u16>()
                .map_err(|_| format!("VIREON_PANEL_PORT is not a valid port: {v}"))?;
            if cfg.port == 0 { return Err("VIREON_PANEL_PORT must be in 1..=65535".into()); }
            cfg.port_explicit = true;
        }
        if let Some(v) = env_get(&["VIREON_DB", "VIREON_DATABASE_PATH"]) {
            cfg.db_path = PathBuf::from(v);
            db_explicit = true;
        }
        if let Some(v) = env_get(&["VIREON_BACKUP_DIR"]) {
            cfg.backup_dir = PathBuf::from(v);
            backup_explicit = true;
        }
        if let Some(v) = env_get(&["VIREON_DATA_DIR"]) {
            cfg.data_dir = Some(PathBuf::from(v));
        }
        if let Some(v) = env_get(&["VIREON_FRONTEND_DIR", "VIREON_STATIC_DIR"]) {
            cfg.frontend_dir = if v == "none" { None } else { Some(PathBuf::from(v)) };
        }
        if let Some(v) = env_get(&["VIREON_LOG_DIR"]) {
            cfg.log_dir = Some(PathBuf::from(v));
        }
        if let Some(v) = env_get(&["VIREON_SECRET_FILE"]) {
            cfg.secret_file = Some(PathBuf::from(v));
        }

        // Derive unset paths from data_dir (config or env).
        if let Some(data) = cfg.data_dir.clone() {
            if !db_explicit { cfg.db_path = data.join("vireon.db"); }
            if !backup_explicit { cfg.backup_dir = data.join("backups"); }
        }
        cfg.log_file = match env_get(&["VIREON_LOG_FILE"]) {
            Some(v) => Some(PathBuf::from(v)),
            None => cfg.log_dir.as_ref().map(|d| d.join("vireon.log")),
        };
        if cfg.bind.trim().is_empty() { return Err("panel bind address is empty".into()); }
        Ok(cfg)
    }

    /// Load from an explicit `--config` path (must exist), else from
    /// `$VIREON_CONFIG` when it points at an existing file, else defaults.
    /// Environment variables always override the file.
    pub fn load(config_path: Option<PathBuf>) -> Result<Config, String> {
        let env: HashMap<String, String> = std::env::vars().collect();
        let (path, required) = match config_path {
            Some(p) => (Some(p), true),
            None => (env.get("VIREON_CONFIG").filter(|v| !v.is_empty()).map(PathBuf::from), false),
        };
        let (toml, used_path) = match &path {
            Some(p) if p.is_file() => {
                let text = std::fs::read_to_string(p)
                    .map_err(|e| format!("cannot read config {}: {e}", p.display()))?;
                let parsed = parse_toml(&text)
                    .map_err(|e| format!("invalid config {}: {e}", p.display()))?;
                (Some(parsed), Some(p.clone()))
            }
            Some(p) if required => {
                return Err(format!("config file not found: {}", p.display()));
            }
            _ => (None, None),
        };
        Config::resolve(toml.as_ref(), &env, used_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> { v.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn cli_parse_variants() {
        assert_eq!(parse_args(&[]).unwrap(), Command::Serve { config: None });
        assert_eq!(parse_args(&args(&["--version"])).unwrap(), Command::Version);
        assert_eq!(parse_args(&args(&["version"])).unwrap(), Command::Version);
        assert_eq!(parse_args(&args(&["serve", "--config", "/etc/vireon/config.toml"])).unwrap(),
            Command::Serve { config: Some(PathBuf::from("/etc/vireon/config.toml")) });
        assert_eq!(parse_args(&args(&["migrate", "--config=/x.toml"])).unwrap(),
            Command::Migrate { config: Some(PathBuf::from("/x.toml")) });
        assert_eq!(parse_args(&args(&["create-admin", "--config", "/x.toml", "--username", "admin"])).unwrap(),
            Command::CreateAdmin { config: Some(PathBuf::from("/x.toml")), username: "admin".into() });
        assert_eq!(parse_args(&args(&["backup", "--output", "/tmp/b.tar.gz"])).unwrap(),
            Command::Backup { config: None, output: PathBuf::from("/tmp/b.tar.gz") });
        assert_eq!(parse_args(&args(&["restore", "--input=/tmp/b.tar.gz"])).unwrap(),
            Command::Restore { config: None, input: PathBuf::from("/tmp/b.tar.gz") });
    }

    #[test]
    fn cli_parse_errors() {
        assert!(parse_args(&args(&["bogus"])).is_err());
        assert!(parse_args(&args(&["create-admin"])).is_err());
        assert!(parse_args(&args(&["backup", "--config", "/x.toml"])).is_err());
        assert!(parse_args(&args(&["restore"])).is_err());
        assert!(parse_args(&args(&["serve", "--nope"])).is_err());
        assert!(parse_args(&args(&["serve", "--config"])).is_err());
    }

    const INSTALLER_TOML: &str = "\
# AZARAKHSH panel configuration. Created by installer/install.sh.
[panel]
bind = \"0.0.0.0\"
port = 8080
frontend_dir = \"/opt/vireon/frontend\"

[database]
path = \"/var/lib/vireon/vireon.db\"

[paths]
data_dir = \"/var/lib/vireon\"
backup_dir = \"/var/lib/vireon/backups\"
log_dir = \"/var/log/vireon\"
secret_file = \"/etc/vireon/secret.key\"
";

    #[test]
    fn installer_config_parses_and_resolves() {
        let map = parse_toml(INSTALLER_TOML).unwrap();
        let cfg = Config::resolve(Some(&map), &HashMap::new(), None).unwrap();
        assert_eq!(cfg.bind, "0.0.0.0");
        assert_eq!(cfg.port, 8080);
        assert!(cfg.port_explicit);
        assert_eq!(cfg.listen_addr(), "0.0.0.0:8080");
        assert_eq!(cfg.frontend_dir, Some(PathBuf::from("/opt/vireon/frontend")));
        assert_eq!(cfg.db_path, PathBuf::from("/var/lib/vireon/vireon.db"));
        assert_eq!(cfg.backup_dir, PathBuf::from("/var/lib/vireon/backups"));
        assert_eq!(cfg.log_file, Some(PathBuf::from("/var/log/vireon/vireon.log")));
        assert_eq!(cfg.secret_file, Some(PathBuf::from("/etc/vireon/secret.key")));
    }

    #[test]
    fn env_overrides_config_and_legacy_bind() {
        let map = parse_toml(INSTALLER_TOML).unwrap();
        let env: HashMap<String, String> = [
            ("VIREON_PANEL_PORT", "9090"),
            ("VIREON_DB", "/tmp/x.db"),
            ("VIREON_FRONTEND_DIR", "none"),
            ("VIREON_LOG_FILE", "/tmp/v.log"),
        ].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let cfg = Config::resolve(Some(&map), &env, None).unwrap();
        assert_eq!(cfg.port, 9090);
        assert_eq!(cfg.db_path, PathBuf::from("/tmp/x.db"));
        assert_eq!(cfg.frontend_dir, None);
        assert_eq!(cfg.log_file, Some(PathBuf::from("/tmp/v.log")));

        let env: HashMap<String, String> =
            [("VIREON_BIND", "127.0.0.1:18080")].iter()
                .map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let cfg = Config::resolve(None, &env, None).unwrap();
        assert_eq!(cfg.listen_addr(), "127.0.0.1:18080");
        assert!(cfg.port_explicit);

        // data_dir derivation when db/backup are not set anywhere
        let env: HashMap<String, String> =
            [("VIREON_DATA_DIR", "/data")].iter()
                .map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let cfg = Config::resolve(None, &env, None).unwrap();
        assert_eq!(cfg.db_path, PathBuf::from("/data/vireon.db"));
        assert_eq!(cfg.backup_dir, PathBuf::from("/data/backups"));
        assert!(!cfg.port_explicit);
    }

    #[test]
    fn toml_rejects_garbage() {
        assert!(parse_toml("[panel]\nport = \"x\" extra").is_err());
        assert!(parse_toml("not toml at all").is_err());
        assert!(parse_toml("[panel\nport = 1").is_err());
        let map = parse_toml("[panel]\nport = 70000").unwrap();
        assert!(Config::resolve(Some(&map), &HashMap::new(), None).is_err());
        let map = parse_toml("[panel]\nport = \"8080\"").unwrap();
        assert!(Config::resolve(Some(&map), &HashMap::new(), None).is_err());
        // comments inside strings survive; unknown keys are ignored
        let map = parse_toml("[panel]\nbind = \"127.0.0.1\" # local\nfuture_key = true").unwrap();
        assert_eq!(Config::resolve(Some(&map), &HashMap::new(), None).unwrap().bind, "127.0.0.1");
    }
}
