#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::net::TcpListener;
use tracing::{error, info};
use veriprox_core::{
    canonicalize_target, config_json_schema, explain_route, validate_config, ProxyConfig,
};
use veriprox_server::admin::{serve_admin_api, SharedRuntime};
use veriprox_server::proxy::{serve_http1_listener, serve_https_and_http3};
use veriprox_server::tls::inspect_acme_plan;
use veriprox_server::upstream::UpstreamPool;

#[derive(Parser, Debug)]
#[command(
    name = "veriprox",
    version,
    about = "Agent-ready, Lean-verified, zero-unsafe HTTP/1.1 + HTTP/2 + HTTP/3 reverse proxy & K8s ingress controller"
)]
struct Cli {
    /// Path to canonical JSON configuration file.
    #[arg(short, long, env = "VERIPROX_CONFIG")]
    config: Option<PathBuf>,

    /// Strictly validate configuration and emit machine-readable JSON result, then exit.
    #[arg(long)]
    validate: bool,

    /// Print the canonical JSON Schema for `ProxyConfig` and exit.
    #[arg(long)]
    schema: bool,

    /// Print Kubernetes CustomResourceDefinitions (`EdgePolicy`, `WafPolicy`, `TunnelRoute`) YAML and exit.
    #[arg(long)]
    k8s_crds: bool,

    /// Dry-run route explanation (`METHOD HOST PATH`, e.g. `--explain POST hooks.example.com /webhooks/github`).
    #[arg(long, num_args = 3, value_names = ["METHOD", "HOST", "PATH"])]
    explain: Option<Vec<String>>,

    /// Enable Kubernetes controller reconciliation mode (watches Ingress, EndpointSlice, veriprox.io CRDs).
    #[arg(long, env = "VERIPROX_K8S")]
    k8s: bool,

    /// Reconcile interval in seconds for Kubernetes mode.
    #[arg(long, default_value_t = 5)]
    k8s_interval_secs: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    if cli.schema {
        println!(
            "{}",
            serde_json::to_string_pretty(&config_json_schema()).unwrap()
        );
        return ExitCode::SUCCESS;
    }

    if cli.k8s_crds {
        print!("{}", veriprox_k8s::render_crds_yaml());
        return ExitCode::SUCCESS;
    }

    let Some(cfg_path) = cli.config else {
        eprintln!(
            "{}",
            serde_json::json!({
                "valid": false,
                "errors": [{
                    "code": "MISSING_CONFIG_PATH",
                    "pointer": "/",
                    "message": "Provide --config <path.json> (or use --schema / --k8s-crds)",
                    "hint": "veriprox --config examples/standalone.json --validate"
                }]
            })
        );
        return ExitCode::from(2);
    };

    let raw = match std::fs::read_to_string(&cfg_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!(
                "{}",
                serde_json::json!({
                    "valid": false,
                    "errors": [{
                        "code": "CONFIG_READ_ERROR",
                        "pointer": "/",
                        "message": err.to_string(),
                        "hint": "Check file path and permissions"
                    }]
                })
            );
            return ExitCode::from(2);
        }
    };

    let cfg: ProxyConfig = match serde_json::from_str(&raw) {
        Ok(c) => c,
        Err(err) => {
            eprintln!(
                "{}",
                serde_json::json!({
                    "valid": false,
                    "errors": [{
                        "code": "CONFIG_PARSE_ERROR",
                        "pointer": "/",
                        "message": err.to_string(),
                        "hint": "Ensure valid canonical JSON matching `veriprox --schema`"
                    }]
                })
            );
            return ExitCode::from(2);
        }
    };

    if let Err(errs) = validate_config(&cfg) {
        eprintln!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "valid": false,
                "errors": errs,
            }))
            .unwrap()
        );
        return ExitCode::from(1);
    }

    if cli.validate {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "valid": true,
                "version": cfg.version,
                "routes": cfg.routes.len(),
                "tunnels": cfg.tunnels.len(),
                "waf_enabled": cfg.waf.enabled,
            }))
            .unwrap()
        );
        return ExitCode::SUCCESS;
    }

    if let Some(args) = cli.explain {
        let (method, host, path) = (&args[0], &args[1], &args[2]);
        match canonicalize_target(path) {
            Ok(target) => {
                let exp = explain_route(&cfg, host, &target.path, method);
                println!("{}", serde_json::to_string_pretty(&exp).unwrap());
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "matched": false,
                        "error": "canonicalization_rejected",
                        "detail": err.to_string(),
                    })
                );
                return ExitCode::from(1);
            }
        }
    }

    if let Some(acme) = &cfg.acme {
        let plan = inspect_acme_plan(acme);
        info!(
            provider = %plan.provider,
            domains = ?plan.domains,
            token_present = plan.token_present,
            "ACME DNS-01 plan initialized"
        );
    }

    let admin_addr = cfg.listeners.admin.clone();
    let http_addr = cfg.listeners.http.clone();
    let https_cfg = cfg.listeners.https.clone();

    let runtime = Arc::new(SharedRuntime::new(cfg.clone()));
    let pool = Arc::new(UpstreamPool::new());

    // Start localhost Admin API.
    let admin_listener = match TcpListener::bind(&admin_addr).await {
        Ok(l) => l,
        Err(err) => {
            error!(addr = %admin_addr, error = %err, "failed to bind Admin API");
            return ExitCode::from(1);
        }
    };
    let rt_admin = runtime.clone();
    tokio::spawn(async move {
        if let Err(err) = serve_admin_api(admin_listener, rt_admin).await {
            error!(error = %err, "Admin API exited");
        }
    });

    // Optional Kubernetes controller mode.
    if cli.k8s {
        let rt_k8s_cfg = runtime.config.clone();
        let base_cfg = cfg.clone();
        let interval = Duration::from_secs(cli.k8s_interval_secs.max(1));
        tokio::spawn(async move {
            if let Err(err) = veriprox_k8s::run_k8s_controller(base_cfg, rt_k8s_cfg, interval).await
            {
                error!(error = %err, "Kubernetes controller failed");
            }
        });
    }

    // Start HTTPS (H1/H2 + optional H3/QUIC) listener if configured.
    if let Some(hcfg) = https_cfg {
        if let Err(err) = serve_https_and_http3(hcfg, runtime.clone(), pool.clone()).await {
            error!(error = %err, "failed to start HTTPS/HTTP3 listener");
            return ExitCode::from(1);
        }
    }

    // Start HTTP/1.1 Sans-IO listener if configured.
    if let Some(haddr) = http_addr {
        let listener = match TcpListener::bind(&haddr).await {
            Ok(l) => l,
            Err(err) => {
                error!(addr = %haddr, error = %err, "failed to bind HTTP listener");
                return ExitCode::from(1);
            }
        };
        let rt_h1 = runtime.clone();
        let pool_h1 = pool.clone();
        tokio::spawn(async move {
            if let Err(err) = serve_http1_listener(listener, rt_h1, pool_h1).await {
                error!(error = %err, "HTTP/1.1 listener exited");
            }
        });
    }

    info!("veriprox ready (press Ctrl-C to stop)");
    let _ = tokio::signal::ctrl_c().await;
    info!("shutting down gracefully");
    ExitCode::SUCCESS
}
