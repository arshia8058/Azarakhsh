//! AZARAKHSH panel binary. CLI contract: docs/INSTALL.md.
//!   vireon serve        [--config PATH]   (also: no arguments)
//!   vireon migrate      [--config PATH]
//!   vireon create-admin [--config PATH] --username NAME
//!                       (password from VIREON_ADMIN_PASSWORD; prints
//!                        "created" or "exists"; never resets a password)
//!   vireon backup       [--config PATH] --output FILE
//!   vireon restore      [--config PATH] --input FILE
//!   vireon --version | version
use std::path::PathBuf;
use vireon::config::{parse_args, Command, Config, USAGE};

#[tokio::main]
async fn main() {
    // Logs to stderr so subcommand stdout (created/exists, paths) stays clean.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| "vireon=info".into()))
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match parse_args(&args) {
        Ok(cmd) => run(cmd).await,
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            2
        }
    };
    std::process::exit(code);
}

fn load(config: Option<PathBuf>) -> Result<Config, i32> {
    let cfg = Config::load(config).map_err(|e| {
        eprintln!("error: {e}");
        1
    })?;
    // Wire the config file's secret_file (installer-generated
    // /etc/vireon/secret.key) into the secrets module, unless the
    // environment already names a key/key file. This is what makes
    // DB secret encryption on by default for installer deployments.
    if std::env::var_os("VIREON_SECRET_KEY").is_none()
        && std::env::var_os("VIREON_SECRET_FILE").is_none() {
        if let Some(secret_file) = &cfg.secret_file {
            std::env::set_var("VIREON_SECRET_FILE", secret_file);
        }
    }
    Ok(cfg)
}

async fn run(cmd: Command) -> i32 {
    match cmd {
        Command::Version => {
            println!("AZARAKHSH {}", vireon::VERSION);
            0
        }
        Command::Help => {
            println!("{USAGE}");
            0
        }
        Command::Serve { config } => match load(config) {
            Ok(cfg) => serve(cfg).await,
            Err(code) => code,
        },
        Command::Migrate { config } => match load(config) {
            Ok(cfg) => migrate(&cfg).await,
            Err(code) => code,
        },
        Command::CreateAdmin { config, username } => match load(config) {
            Ok(cfg) => create_admin(&cfg, &username).await,
            Err(code) => code,
        },
        Command::Backup { config, output } => match load(config) {
            Ok(cfg) => match vireon::backup::cli_backup(&cfg, &output).await {
                Ok(path) => {
                    println!("{}", path.display());
                    0
                }
                Err(e) => {
                    eprintln!("error: backup failed: {}", e.1);
                    1
                }
            },
            Err(code) => code,
        },
        Command::Restore { config, input } => match load(config) {
            Ok(cfg) => match vireon::backup::cli_restore(&cfg, &input).await {
                Ok(()) => {
                    println!("restored");
                    0
                }
                Err(e) => {
                    eprintln!("error: restore failed: {}", e.1);
                    1
                }
            },
            Err(code) => code,
        },
    }
}

/// Seed the stored panel_port from config when absent, so the settings
/// page shows the installed port (PUT /api/settings can change it later).
async fn seed_panel_port(pool: &sqlx::SqlitePool, cfg: &Config) {
    vireon::settings::set_if_absent(pool, "panel_port", &cfg.port.to_string()).await;
}

async fn migrate(cfg: &Config) -> i32 {
    match vireon::connect_db(&cfg.db_path).await {
        Ok(pool) => {
            seed_panel_port(&pool, cfg).await;
            pool.close().await;
            println!("migrations applied");
            0
        }
        Err(e) => {
            eprintln!("error: migration failed: {e}");
            1
        }
    }
}

async fn create_admin(cfg: &Config, username: &str) -> i32 {
    let pool = match vireon::connect_db(&cfg.db_path).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: cannot open database: {e}");
            return 1;
        }
    };
    seed_panel_port(&pool, cfg).await;
    let password = std::env::var("VIREON_ADMIN_PASSWORD").ok();
    let result = vireon::auth::create_admin_cli(&pool, username, password.as_deref()).await;
    pool.close().await;
    match result {
        Ok(outcome) => {
            println!("{outcome}"); // exactly "created" or "exists"
            0
        }
        Err(e) => {
            eprintln!("error: create-admin failed: {}", e.1);
            1
        }
    }
}

async fn serve(cfg: Config) -> i32 {
    let mut state = match vireon::make_state(cfg.db_path.clone(), cfg.backup_dir.clone()).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to open database / run migrations: {e}");
            return 1;
        }
    };
    state.frontend_dir = cfg.frontend_dir.clone();
    if cfg.log_file.is_some() {
        state.log_file = cfg.log_file.clone();
    }
    let pool = state.pool().await;
    seed_panel_port(&pool, &cfg).await;
    // Port precedence: config/env (explicit) > DB-stored panel_port setting
    // (PUT /api/settings, effective on restart) > built-in default 8080.
    let mut port = cfg.port;
    if !cfg.port_explicit {
        let stored = vireon::settings::get(&pool, "panel_port").await;
        if let Ok(p) = stored.parse::<u16>() {
            if p > 0 { port = p; }
        }
    }
    state.panel_port = port;
    let bind = if port == cfg.port {
        cfg.listen_addr()
    } else if cfg.bind.contains(':') && !cfg.bind.starts_with('[') {
        format!("[{}]:{port}", cfg.bind)
    } else {
        format!("{}:{port}", cfg.bind)
    };
    // Stage 6: hourly in-process maintenance (scheduled backup,
    // cleanup, expiry/volume/resource alerts). Lightweight, panel only.
    vireon::maintenance::spawn_hourly(state.clone());
    let app = vireon::build_app(state);
    let listener = match tokio::net::TcpListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: cannot bind {bind}: {e}");
            return 1;
        }
    };
    tracing::info!("AZARAKHSH {} listening on {bind}", vireon::VERSION);
    let shutdown = async {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let mut term = tokio::signal::unix::signal(
                tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
            tokio::select! {
                _ = ctrl_c => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = ctrl_c.await;
        }
    };
    match axum::serve(listener, app).with_graceful_shutdown(shutdown).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: server error: {e}");
            1
        }
    }
}
