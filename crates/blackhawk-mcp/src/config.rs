//! CLI argument and environment configuration parsing for `blackhawk-mcp`.

use std::path::PathBuf;

use zeroize::Zeroizing;

use crate::policy::SpendPolicy;

/// Live public testnet lightwalletd endpoint.
pub const DEFAULT_TESTNET_URL: &str = "https://testnet.lightwalletd.com:443";

/// Default localnet loopback endpoint.
pub const DEFAULT_LOCALNET_URL: &str = "http://127.0.0.1:9067";

/// Planned public mainnet lightwalletd endpoint (not live until DNS resolves).
pub const DEFAULT_MAINNET_URL: &str = "https://mainnet.lightwalletd.com:443";

/// Wallet configuration when running with an active local DarkFi wallet.
pub struct WalletConfig {
    /// Root wallet directory containing `wallet.db` and `cache/`.
    pub wallet_dir: PathBuf,
    /// SQLite/Fjall database path (`<wallet_dir>/wallet.db`).
    pub wallet_db_path: PathBuf,
    /// Cache directory (`<wallet_dir>/cache`).
    pub cache_path: PathBuf,
    /// Scan birthday height (`0` = tip, `> 0` = restore height, `-1` = genesis).
    pub birthday_height: i64,
    /// Experimental: use only UnifOMR + Batch PIR. `false` is the standard
    /// method, local trial decryption.
    pub strict_omr_only: bool,
    /// DarkFi 22-word mnemonic (zeroized on drop; redacted in `Debug`).
    pub mnemonic: Zeroizing<Vec<String>>,
    /// Wallet passphrase (zeroized on drop; redacted in `Debug`).
    pub wallet_pass: Zeroizing<String>,
}

impl std::fmt::Debug for WalletConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletConfig")
            .field("wallet_dir", &self.wallet_dir)
            .field("wallet_db_path", &self.wallet_db_path)
            .field("cache_path", &self.cache_path)
            .field("birthday_height", &self.birthday_height)
            .field("strict_omr_only", &self.strict_omr_only)
            .field("mnemonic", &"[REDACTED]")
            .field("wallet_pass", &"[REDACTED]")
            .finish()
    }
}

/// Complete validated runtime configuration for `blackhawk-mcp`.
#[derive(Debug)]
pub struct McpConfig {
    /// Target network (`"testnet"`, `"mainnet"`, or `"localnet"`).
    pub network: String,
    /// Validated gRPC endpoint URL (`https://...` or loopback `http://...`).
    pub lightwallet_url: String,
    /// 0–4 leaf certificate DER SHA-256 pins (mandatory for remote `https://`).
    pub tls_pins: Vec<[u8; 32]>,
    /// Whether to route remote traffic through embedded Arti Tor.
    pub use_tor: bool,
    /// SOCKS5 port for Arti when `use_tor` is true.
    pub tor_socks_port: u16,
    /// Optional cache directory for walletless Tor state.
    pub tor_cache_dir: Option<PathBuf>,
    /// Optional opened wallet configuration (`None` = walletless network-query mode).
    pub wallet: Option<WalletConfig>,
    /// Startup transfer authorization and spend limits.
    pub spend_policy: SpendPolicy,
}

/// Result of parsing `blackhawk-mcp` CLI flags and environment variables.
#[derive(Debug)]
pub enum CliAction {
    /// Start the stdio MCP server with the validated configuration.
    Run(Box<McpConfig>),
    /// Print usage text and exit 0.
    Help,
    /// Print version text and exit 0.
    Version,
    /// Write a new 22-word seed to a new private file and exit 0.
    NewSeed(PathBuf),
}

/// Return the version string printed for `--version` / `-V`.
pub fn version_string() -> String {
    format!("blackhawk-mcp {}", env!("CARGO_PKG_VERSION"))
}

/// Return CLI help text printed for `--help` / `-h`.
pub fn usage_text() -> &'static str {
    "Usage: blackhawk-mcp [OPTIONS]\n\
     \n\
     Local stdio Model Context Protocol (MCP) server backed by blackhawk.\n\
     Defaults to read-only mode (spending disabled unless --allow-spend is set).\n\
     \n\
     Options:\n\
       --network <testnet|mainnet|localnet>   Target DarkFi network (env: DARKFI_NETWORK, default: testnet)\n\
       --lightwallet-url <URL>                Lightwalletd endpoint (env: DARKFI_LIGHTWALLET_URL)\n\
       --tls-pin <64-HEX>                     Leaf DER SHA-256 pin (repeatable/comma-separated, env: DARKFI_TLS_PINS)\n\
       --use-tor                              Route remote lightwalletd traffic over Arti Tor (env: DARKFI_USE_TOR=1)\n\
       --tor-socks-port <PORT>                Arti SOCKS5 port (env: DARKFI_TOR_SOCKS_PORT, default: 9050)\n\
       --tor-cache-dir <DIR>                  Tor storage dir in walletless mode (env: DARKFI_TOR_CACHE_DIR)\n\
       --wallet-dir <DIR>                     Enable wallet mode in <DIR> (env: DARKFI_WALLET_DIR)\n\
       --birthday-height <HEIGHT>             0=tip, >0=restore height, -1=genesis (env: DARKFI_BIRTHDAY_HEIGHT)\n\
       --strict-omr-only                      Experimental: UnifOMR + Batch PIR instead of the\n\
                                              standard trial decryption (env: DARKFI_STRICT_OMR_ONLY=1)\n\
       --allow-spend                          Enable darkfi_send_transfer / darkfi_dao_fund (env: DARKFI_MCP_ALLOW_SPEND=1)\n\
       --max-send-atomic <ATOMIC>             Max single tx amount in atomic units (env: DARKFI_MCP_MAX_SEND_ATOMIC)\n\
       --allow-token-spend                    Allow non-DRK token transfers (env: DARKFI_MCP_ALLOW_TOKEN_SPEND=1)\n\
       --allow-token-admin                    Enable custom token generate/mint/freeze (env: DARKFI_MCP_ALLOW_TOKEN_ADMIN=1)\n\
       --allow-dao-write                      Enable DAO create/fund/propose/vote/exec/import (env: DARKFI_MCP_ALLOW_DAO_WRITE=1)\n\
       --allow-dao-key-export                 Enable darkfi_dao_export_role secret TOML export (env: DARKFI_MCP_ALLOW_DAO_KEY_EXPORT=1)\n\
       --new-seed <FILE>                      Write a new 22-word seed to FILE (mode 0600) and exit\n\
       -V, --version                          Print version and exit\n\
       -h, --help                             Print help and exit\n\
     \n\
     Wallet Secrets (env only; never logged or passed via CLI flags):\n\
       DARKFI_WALLET_MNEMONIC                 22-word DarkFi mnemonic\n\
       DARKFI_WALLET_MNEMONIC_FILE            Path to file containing 22-word DarkFi mnemonic\n\
       DARKFI_WALLET_PASS                     Wallet database passphrase\n\
       DARKFI_WALLET_PASS_FILE                Path to file containing wallet passphrase\n"
}

/// Decode one or more hex-encoded 32-byte SHA-256 leaf TLS pins (up to 4 pins total).
pub fn decode_tls_pins_hex(raw_pins: &[String]) -> Result<Vec<[u8; 32]>, String> {
    let mut pins = Vec::new();
    for entry in raw_pins {
        for part in entry.split(',') {
            let clean: String = part.split_whitespace().collect();
            if clean.is_empty() {
                continue;
            }
            if !clean.len().is_multiple_of(64) {
                return Err(format!(
                    "TLS pin hex must be a 64-char SHA-256 digest (or 64-char multiple), got {} chars",
                    clean.len()
                ));
            }
            let bytes = hex::decode(&clean).map_err(|e| format!("invalid TLS pin hex: {e}"))?;
            for &arr in bytes.as_chunks::<32>().0 {
                if pins.len() >= 4 {
                    return Err("at most 4 TLS pins (128 bytes) are allowed".to_string());
                }
                pins.push(arr);
            }
        }
    }
    Ok(pins)
}

/// Validate endpoint scheme, absence of URL userinfo, and mandatory leaf TLS pinning off-loopback.
pub fn validate_endpoint_and_pins(raw_url: &str, pins: &[[u8; 32]]) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("lightwallet_url must not be empty".to_string());
    }
    if pins.len() > 4 {
        return Err("at most 4 TLS pins (128 bytes) are supported".to_string());
    }
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("invalid lightwallet URL: {e}"))?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(format!(
            "unsupported lightwallet URL scheme `{scheme}` (expected https or http)"
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || trimmed.contains('@') {
        return Err("lightwallet URL must not contain userinfo (`@`)".to_string());
    }
    let Some(host) = parsed.host_str() else {
        return Err("lightwallet URL is missing a host".to_string());
    };
    let loopback = blackhawk::lightwallet_client::is_loopback_host(host);
    if scheme == "http" && !loopback {
        return Err(format!(
            "cleartext http:// is allowed only on loopback hosts, refusing `{host}`"
        ));
    }
    if scheme == "https" && !loopback && pins.is_empty() {
        return Err(format!(
            "TLS leaf SHA-256 pin is required for public host `{host}`; print it with `openssl s_client -connect {host}:443 -servername {host} 2>/dev/null | openssl x509 -outform DER | shasum -a 256` and pass --tls-pin or DARKFI_TLS_PINS"
        ));
    }
    Ok(trimmed.to_string())
}

/// Verify that the server's `chain_name` matches the configured wallet network.
pub fn validate_chain_name_for_network(network: &str, chain_name: &str) -> Result<(), String> {
    let chain = chain_name.to_ascii_lowercase();
    let ok = match network {
        "mainnet" => {
            chain.contains("mainnet") && !chain.contains("testnet") && !chain.contains("localnet")
        }
        "testnet" => {
            chain.contains("testnet") && !chain.contains("mainnet") && !chain.contains("localnet")
        }
        "localnet" => {
            chain.contains("localnet") && !chain.contains("testnet") && !chain.contains("mainnet")
        }
        other => {
            return Err(format!(
                "unsupported network `{other}` (expected testnet, mainnet, or localnet)"
            ))
        }
    };
    if !ok {
        return Err(format!(
            "server chain_name `{chain_name}` does not match configured network `{network}`"
        ));
    }
    Ok(())
}

/// Write a freshly generated seed to `path`, readable only by its owner. An
/// existing file is never overwritten: it may hold the only copy of a seed.
pub fn write_new_seed(path: &std::path::Path) -> Result<(), String> {
    use std::io::Write;

    let words = Zeroizing::new(blackhawk::generate_darkfi_mnemonic());
    if words.len() != 22 {
        return Err("could not generate a seed".to_string());
    }
    let mut line = Zeroizing::new(words.join(" "));
    line.push('\n');

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("cannot create seed file {}: {e}", path.display()))?;
    file.write_all(line.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write seed file {}: {e}", path.display()))
}

fn parse_bool_env(val: &str, name: &str) -> Result<bool, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!("invalid boolean `{other}` for {name}")),
    }
}

fn read_secret_value(
    direct_name: &str,
    file_name: &str,
    env_get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<Zeroizing<String>>, String> {
    let direct = env_get(direct_name).filter(|s| !s.trim().is_empty());
    let file_path = env_get(file_name).filter(|s| !s.trim().is_empty());
    if direct.is_some() && file_path.is_some() {
        return Err(format!("set either {direct_name} or {file_name}, not both"));
    }
    if let Some(val) = direct {
        return Ok(Some(Zeroizing::new(val)));
    }
    if let Some(path) = file_path {
        let content = Zeroizing::new(
            std::fs::read_to_string(path.trim())
                .map_err(|e| format!("failed to read {file_name} ({}): {e}", path.trim()))?,
        );
        let trimmed = Zeroizing::new(content.trim_end_matches(&['\r', '\n'][..]).to_string());
        if trimmed.is_empty() {
            return Err(format!("{file_name} file `{}` is empty", path.trim()));
        }
        return Ok(Some(trimmed));
    }
    Ok(None)
}

/// Parse CLI flags and environment lookups into a validated [`CliAction`].
pub fn parse_cli_args_with_env<I, S, F>(args: I, env_get: F) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    F: Fn(&str) -> Option<String>,
{
    let mut network: Option<String> = env_get("DARKFI_NETWORK").filter(|s| !s.trim().is_empty());
    let mut lightwallet_url: Option<String> =
        env_get("DARKFI_LIGHTWALLET_URL").filter(|s| !s.trim().is_empty());
    let mut raw_pins: Vec<String> = Vec::new();
    if let Some(p) = env_get("DARKFI_TLS_PINS").filter(|s| !s.trim().is_empty()) {
        raw_pins.push(p);
    }
    if let Some(p) = env_get("DARKFI_TLS_PIN").filter(|s| !s.trim().is_empty()) {
        raw_pins.push(p);
    }

    let mut use_tor = match env_get("DARKFI_USE_TOR").filter(|s| !s.trim().is_empty()) {
        Some(v) => parse_bool_env(&v, "DARKFI_USE_TOR")?,
        None => false,
    };
    let mut tor_socks_port: u16 =
        match env_get("DARKFI_TOR_SOCKS_PORT").filter(|s| !s.trim().is_empty()) {
            Some(v) => v
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("invalid DARKFI_TOR_SOCKS_PORT `{v}`"))?,
            None => 9050,
        };
    let mut tor_cache_dir: Option<PathBuf> = env_get("DARKFI_TOR_CACHE_DIR")
        .filter(|s| !s.trim().is_empty())
        .map(|s| PathBuf::from(s.trim()));

    let mut wallet_dir: Option<PathBuf> = env_get("DARKFI_WALLET_DIR")
        .filter(|s| !s.trim().is_empty())
        .map(|s| PathBuf::from(s.trim()));
    let mut birthday_height: i64 =
        match env_get("DARKFI_BIRTHDAY_HEIGHT").filter(|s| !s.trim().is_empty()) {
            Some(v) => v
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("invalid DARKFI_BIRTHDAY_HEIGHT `{v}`"))?,
            None => 0,
        };
    let mut strict_omr_only =
        match env_get("DARKFI_STRICT_OMR_ONLY").filter(|s| !s.trim().is_empty()) {
            Some(v) => parse_bool_env(&v, "DARKFI_STRICT_OMR_ONLY")?,
            None => false,
        };

    let mut spend_policy = SpendPolicy {
        allow_spend: match env_get("DARKFI_MCP_ALLOW_SPEND").filter(|s| !s.trim().is_empty()) {
            Some(v) => parse_bool_env(&v, "DARKFI_MCP_ALLOW_SPEND")?,
            None => false,
        },
        max_send_atomic: match env_get("DARKFI_MCP_MAX_SEND_ATOMIC")
            .filter(|s| !s.trim().is_empty())
        {
            Some(v) => v
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("invalid DARKFI_MCP_MAX_SEND_ATOMIC `{v}`"))?,
            None => 0,
        },
        allow_token_spend: match env_get("DARKFI_MCP_ALLOW_TOKEN_SPEND")
            .filter(|s| !s.trim().is_empty())
        {
            Some(v) => parse_bool_env(&v, "DARKFI_MCP_ALLOW_TOKEN_SPEND")?,
            None => false,
        },
        allow_token_admin: match env_get("DARKFI_MCP_ALLOW_TOKEN_ADMIN")
            .filter(|s| !s.trim().is_empty())
        {
            Some(v) => parse_bool_env(&v, "DARKFI_MCP_ALLOW_TOKEN_ADMIN")?,
            None => false,
        },
        allow_dao_write: match env_get("DARKFI_MCP_ALLOW_DAO_WRITE")
            .filter(|s| !s.trim().is_empty())
        {
            Some(v) => parse_bool_env(&v, "DARKFI_MCP_ALLOW_DAO_WRITE")?,
            None => false,
        },
        allow_dao_key_export: match env_get("DARKFI_MCP_ALLOW_DAO_KEY_EXPORT")
            .filter(|s| !s.trim().is_empty())
        {
            Some(v) => parse_bool_env(&v, "DARKFI_MCP_ALLOW_DAO_KEY_EXPORT")?,
            None => false,
        },
    };

    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        let arg = arg.as_ref();
        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (arg, None),
        };
        let mut take_val = |name: &str| -> Result<String, String> {
            if let Some(v) = inline_val {
                if v.is_empty() {
                    return Err(format!("missing value for {name}="));
                }
                Ok(v.to_string())
            } else {
                let next = iter
                    .next()
                    .ok_or_else(|| format!("missing value for {name}"))?;
                Ok(next.as_ref().to_string())
            }
        };

        match flag {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--new-seed" => return Ok(CliAction::NewSeed(PathBuf::from(take_val("--new-seed")?))),
            "--network" => network = Some(take_val("--network")?),
            "--lightwallet-url" => lightwallet_url = Some(take_val("--lightwallet-url")?),
            "--tls-pin" => raw_pins.push(take_val("--tls-pin")?),
            "--use-tor" => use_tor = true,
            "--tor-socks-port" => {
                let v = take_val("--tor-socks-port")?;
                tor_socks_port = v
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --tor-socks-port `{v}`"))?;
            }
            "--tor-cache-dir" => tor_cache_dir = Some(PathBuf::from(take_val("--tor-cache-dir")?)),
            "--wallet-dir" => wallet_dir = Some(PathBuf::from(take_val("--wallet-dir")?)),
            "--birthday-height" => {
                let v = take_val("--birthday-height")?;
                birthday_height = v
                    .trim()
                    .parse::<i64>()
                    .map_err(|_| format!("invalid --birthday-height `{v}`"))?;
            }
            "--strict-omr-only" => strict_omr_only = true,
            "--allow-spend" => spend_policy.allow_spend = true,
            "--max-send-atomic" => {
                let v = take_val("--max-send-atomic")?;
                spend_policy.max_send_atomic = v
                    .trim()
                    .parse::<i64>()
                    .map_err(|_| format!("invalid --max-send-atomic `{v}`"))?;
            }
            "--allow-token-spend" => spend_policy.allow_token_spend = true,
            "--allow-token-admin" => spend_policy.allow_token_admin = true,
            "--allow-dao-write" => spend_policy.allow_dao_write = true,
            "--allow-dao-key-export" => spend_policy.allow_dao_key_export = true,
            other => return Err(format!("unknown argument: `{other}`")),
        }
    }

    if use_tor && tor_socks_port == 0 {
        return Err("--tor-socks-port must be between 1 and 65535".to_string());
    }

    let network = network
        .unwrap_or_else(|| "testnet".to_string())
        .trim()
        .to_string();
    let default_url = match network.as_str() {
        "testnet" => DEFAULT_TESTNET_URL,
        "localnet" => DEFAULT_LOCALNET_URL,
        "mainnet" => DEFAULT_MAINNET_URL,
        other => {
            return Err(format!(
                "invalid --network `{other}` (expected testnet, mainnet, or localnet)"
            ))
        }
    };
    let lightwallet_url = lightwallet_url
        .unwrap_or_else(|| default_url.to_string())
        .trim()
        .to_string();

    let tls_pins = decode_tls_pins_hex(&raw_pins)?;
    let validated_url = validate_endpoint_and_pins(&lightwallet_url, &tls_pins)?;
    spend_policy.validate()?;

    let mnemonic_raw = read_secret_value(
        "DARKFI_WALLET_MNEMONIC",
        "DARKFI_WALLET_MNEMONIC_FILE",
        &env_get,
    )?;
    let wallet_pass = read_secret_value("DARKFI_WALLET_PASS", "DARKFI_WALLET_PASS_FILE", &env_get)?;

    let any_wallet_setting =
        wallet_dir.is_some() || mnemonic_raw.is_some() || wallet_pass.is_some();
    let wallet = if any_wallet_setting {
        let dir = wallet_dir.ok_or_else(|| {
            "wallet mode requires --wallet-dir (or DARKFI_WALLET_DIR) alongside mnemonic and pass"
                .to_string()
        })?;
        let raw_phrase = mnemonic_raw.ok_or_else(|| {
            "wallet mode requires DARKFI_WALLET_MNEMONIC or DARKFI_WALLET_MNEMONIC_FILE".to_string()
        })?;
        let pass = wallet_pass.ok_or_else(|| {
            "wallet mode requires DARKFI_WALLET_PASS or DARKFI_WALLET_PASS_FILE".to_string()
        })?;
        if pass.is_empty() {
            return Err("wallet passphrase must not be empty".to_string());
        }
        let words: Zeroizing<Vec<String>> =
            Zeroizing::new(raw_phrase.split_whitespace().map(str::to_string).collect());
        if words.len() != 22 || !blackhawk::validate_darkfi_mnemonic_words(&words) {
            return Err("wallet mnemonic must be a valid 22-word DarkFi seed phrase".to_string());
        }
        if birthday_height < -1 {
            return Err(format!(
                "birthday_height must be >= -1, got {birthday_height}"
            ));
        }
        let cache_path = dir.join("cache");
        let wallet_db_path = dir.join("wallet.db");
        Some(WalletConfig {
            wallet_dir: dir,
            wallet_db_path,
            cache_path,
            birthday_height,
            strict_omr_only,
            mnemonic: words,
            wallet_pass: pass,
        })
    } else {
        if spend_policy.has_any_wallet_mutation() {
            return Err(
                "cannot enable --allow-spend, --allow-token-admin, --allow-dao-write, or --allow-dao-key-export without configuring a wallet (--wallet-dir + mnemonic + pass)"
                    .to_string(),
            );
        }
        None
    };

    Ok(CliAction::Run(Box::new(McpConfig {
        network,
        lightwallet_url: validated_url,
        tls_pins,
        use_tor,
        tor_socks_port,
        tor_cache_dir,
        wallet,
        spend_policy,
    })))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn empty_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn decode_tls_pins_hex_handles_rotation_and_rejects_bad_inputs() {
        let p1 = "929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2";
        let p2 = "11".repeat(32);

        let single = decode_tls_pins_hex(&[p1.to_string()]).unwrap();
        assert_eq!(single.len(), 1);

        let comma = decode_tls_pins_hex(&[format!("{p1}, {p2}")]).unwrap();
        assert_eq!(comma.len(), 2);

        let concat = decode_tls_pins_hex(&[format!("{p1}{p2}")]).unwrap();
        assert_eq!(concat, comma);

        assert!(decode_tls_pins_hex(&["abcd".to_string()]).is_err());
        assert!(decode_tls_pins_hex(&["z".repeat(64)]).is_err());
        let five = format!("{p1},{p2},{p1},{p2},{p1}");
        assert!(decode_tls_pins_hex(&[five]).is_err());
    }

    #[test]
    fn validate_endpoint_and_pins_enforces_pinning_and_loopback() {
        let pin = [[0x42; 32]];
        // Remote HTTPS requires pin
        assert!(validate_endpoint_and_pins(DEFAULT_TESTNET_URL, &[]).is_err());
        assert!(validate_endpoint_and_pins(DEFAULT_TESTNET_URL, &pin).is_ok());

        // Remote HTTP rejected
        assert!(validate_endpoint_and_pins("http://testnet.lightwalletd.com:443", &[]).is_err());

        // Loopback HTTP allowed without pin
        assert!(validate_endpoint_and_pins(DEFAULT_LOCALNET_URL, &[]).is_ok());
        assert!(validate_endpoint_and_pins("http://localhost:9067", &[]).is_ok());
        assert!(validate_endpoint_and_pins("http://[::1]:9067", &[]).is_ok());

        // Userinfo and bad schemes rejected
        assert!(
            validate_endpoint_and_pins("https://user@testnet.lightwalletd.com:443", &pin).is_err()
        );
        assert!(validate_endpoint_and_pins("ftp://127.0.0.1:9067", &[]).is_err());
    }

    #[test]
    fn validate_chain_name_matches_network() {
        assert!(validate_chain_name_for_network("testnet", "darkfi-testnet").is_ok());
        assert!(validate_chain_name_for_network("localnet", "darkfi-localnet").is_ok());
        assert!(validate_chain_name_for_network("mainnet", "darkfi-mainnet").is_ok());

        for (network, bad_chain) in [
            ("localnet", "darkfi-testnet"),
            ("localnet", "darkfi-mainnet"),
            ("localnet", "darkfi-localnet-testnet"),
            ("testnet", "darkfi-mainnet"),
            ("testnet", "darkfi-localnet"),
            ("testnet", "darkfi-testnet-localnet"),
            ("mainnet", "darkfi-testnet"),
            ("mainnet", "darkfi-localnet"),
            ("mainnet", "darkfi-mainnet-testnet"),
            ("testnet", ""),
            ("localnet", ""),
            ("mainnet", ""),
        ] {
            assert!(
                validate_chain_name_for_network(network, bad_chain).is_err(),
                "expected network={network} to reject chain_name={bad_chain:?}"
            );
        }
    }

    #[test]
    fn new_seed_is_valid_private_and_never_overwritten() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("seed.txt");
        let action = parse_cli_args_with_env(
            ["blackhawk-mcp", "--new-seed", path.to_str().unwrap()],
            empty_env,
        )
        .unwrap();
        assert!(matches!(action, CliAction::NewSeed(p) if p == path));

        write_new_seed(&path).unwrap();
        let first = std::fs::read_to_string(&path).unwrap();
        let words: Vec<String> = first.split_whitespace().map(str::to_string).collect();
        assert!(blackhawk::validate_darkfi_mnemonic_words(&words));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        assert!(write_new_seed(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first);
    }

    #[test]
    fn parse_cli_args_covers_modes_caps_and_secret_redaction() {
        assert!(matches!(
            parse_cli_args_with_env(["blackhawk-mcp", "--help"], empty_env).unwrap(),
            CliAction::Help
        ));
        assert!(matches!(
            parse_cli_args_with_env(["blackhawk-mcp", "--version"], empty_env).unwrap(),
            CliAction::Version
        ));

        let err = parse_cli_args_with_env(
            [
                "blackhawk-mcp",
                "--network",
                "localnet",
                "--use-tor",
                "--tor-socks-port",
                "0",
            ],
            empty_env,
        )
        .unwrap_err();
        assert!(err.contains("--tor-socks-port"), "{err}");

        // Walletless localnet works without TLS pins
        let CliAction::Run(local) =
            parse_cli_args_with_env(["blackhawk-mcp", "--network", "localnet"], empty_env).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(local.network, "localnet");
        assert_eq!(local.lightwallet_url, DEFAULT_LOCALNET_URL);
        assert!(local.wallet.is_none());
        assert!(!local.spend_policy.allow_spend);

        // Walletless mutation flag attempts fail closed
        for bad_flag in [
            vec![
                "blackhawk-mcp",
                "--network",
                "localnet",
                "--allow-spend",
                "--max-send-atomic",
                "1000000",
            ],
            vec![
                "blackhawk-mcp",
                "--network",
                "localnet",
                "--allow-token-admin",
            ],
            vec![
                "blackhawk-mcp",
                "--network",
                "localnet",
                "--allow-dao-write",
            ],
            vec![
                "blackhawk-mcp",
                "--network",
                "localnet",
                "--allow-dao-key-export",
            ],
        ] {
            assert!(
                parse_cli_args_with_env(bad_flag, empty_env).is_err(),
                "expected walletless mutation flags to fail closed"
            );
        }

        // File-based secrets + redaction in Debug output
        let tmp = tempfile::tempdir().unwrap();
        let seed_words = blackhawk::generate_darkfi_mnemonic();
        assert_eq!(seed_words.len(), 22);
        let seed_str = seed_words.join(" ");
        let seed_file = tmp.path().join("seed.txt");
        let pass_file = tmp.path().join("pass.txt");
        let pass_secret = "super-secret-wallet-passphrase-123";
        std::fs::write(&seed_file, format!("{seed_str}\n")).unwrap();
        std::fs::write(&pass_file, format!("{pass_secret}\n")).unwrap();

        let mut env_map = HashMap::new();
        env_map.insert(
            "DARKFI_WALLET_DIR".to_string(),
            tmp.path().to_string_lossy().into_owned(),
        );
        env_map.insert(
            "DARKFI_WALLET_MNEMONIC_FILE".to_string(),
            seed_file.to_string_lossy().into_owned(),
        );
        env_map.insert(
            "DARKFI_WALLET_PASS_FILE".to_string(),
            pass_file.to_string_lossy().into_owned(),
        );

        let pin = "929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2";
        let CliAction::Run(cfg) = parse_cli_args_with_env(
            [
                "blackhawk-mcp",
                "--network",
                "testnet",
                "--tls-pin",
                pin,
                "--allow-spend",
                "--max-send-atomic",
                "50000000",
                "--allow-token-admin",
                "--allow-dao-write",
                "--allow-dao-key-export",
            ],
            |k| env_map.get(k).cloned(),
        )
        .unwrap() else {
            panic!("expected Run");
        };

        assert!(cfg.wallet.is_some());
        assert!(
            !cfg.wallet.as_ref().unwrap().strict_omr_only,
            "trial decryption is the default sync method"
        );
        assert!(cfg.spend_policy.allow_spend);
        assert!(cfg.spend_policy.allow_token_admin);
        assert!(cfg.spend_policy.allow_dao_write);
        assert!(cfg.spend_policy.allow_dao_key_export);
        assert_eq!(cfg.spend_policy.max_send_atomic, 50_000_000);
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(pass_secret));
        assert!(!dbg.contains(&seed_words[0]));

        // Missing passphrase with wallet_dir fails closed
        let mut partial = env_map.clone();
        partial.remove("DARKFI_WALLET_PASS_FILE");
        assert!(
            parse_cli_args_with_env(["blackhawk-mcp", "--network", "localnet"], |k| partial
                .get(k)
                .cloned(),)
            .is_err()
        );

        // Invalid 12-word mnemonic rejected
        let mut bad_seed = env_map;
        bad_seed.remove("DARKFI_WALLET_MNEMONIC_FILE");
        bad_seed.insert(
            "DARKFI_WALLET_MNEMONIC".to_string(),
            "abandon ".repeat(12).trim().to_string(),
        );
        assert!(
            parse_cli_args_with_env(["blackhawk-mcp", "--network", "localnet"], |k| bad_seed
                .get(k)
                .cloned(),)
            .is_err()
        );
    }
}
