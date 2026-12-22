//! Entry point for the `blackhawk-mcp` stdio MCP server.

use std::io::{self, Write};
use std::process;

use blackhawk_mcp::backend::{DarkfiBackend, LiveDarkfiBackend};
use blackhawk_mcp::config::{
    parse_cli_args_with_env, usage_text, version_string, write_new_seed, CliAction,
};
use blackhawk_mcp::mcp::McpServer;

fn main() {
    let config = match parse_cli_args_with_env(std::env::args(), |k| std::env::var(k).ok()) {
        Ok(CliAction::Help) => {
            print!("{}", usage_text());
            return;
        }
        Ok(CliAction::Version) => {
            println!("{}", version_string());
            return;
        }
        Ok(CliAction::NewSeed(path)) => {
            if let Err(err) = write_new_seed(&path) {
                eprintln!("blackhawk-mcp: {err}");
                process::exit(1);
            }
            eprintln!("New seed written to {}. Back it up.", path.display());
            return;
        }
        Ok(CliAction::Run(cfg)) => cfg,
        Err(err) => {
            eprintln!("blackhawk-mcp configuration error: {err}");
            process::exit(2);
        }
    };

    let mut stderr = io::stderr().lock();
    let _ = writeln!(
        stderr,
        "blackhawk-mcp starting: network={} url={} pins={} wallet={} allow_spend={} max_send_atomic={} allow_token_admin={} allow_dao_write={} allow_dao_key_export={}",
        config.network,
        config.lightwallet_url,
        config.tls_pins.len(),
        config.wallet.is_some(),
        config.spend_policy.allow_spend,
        config.spend_policy.max_send_atomic,
        config.spend_policy.allow_token_admin,
        config.spend_policy.allow_dao_write,
        config.spend_policy.allow_dao_key_export
    );
    drop(stderr);

    let backend = match LiveDarkfiBackend::new(*config) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("blackhawk-mcp startup failed: {err}");
            process::exit(1);
        }
    };

    let server = McpServer::new(backend);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let result = server.run_stdio(stdin.lock(), stdout.lock());
    server.backend().shutdown();

    if let Err(err) = result {
        eprintln!("blackhawk-mcp stdio error: {err}");
        process::exit(1);
    }
}
