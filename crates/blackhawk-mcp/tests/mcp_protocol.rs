//! Integration tests for `blackhawk-mcp` JSON-RPC protocol framing, tool dispatch,
//! spend-guard behavior, and `LiveDarkfiBackend` startup validation.

use std::io::Cursor;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use blackhawk_mcp::backend::{
    BalanceDto, ChainTipDto, CompactBlockSummaryDto, CompactTxSummaryDto, DaoProposalDetailDto,
    DaoProposalSummaryDto, DaoSummaryDto, DarkfiBackend, FeeEstimateDto, LiveDarkfiBackend,
    MintAuthorityDto, NetworkInfoDto, OmrCapabilitiesDto, RuntimeConfigSummaryDto, SyncStatusDto,
    TokenBalanceDto, TransactionCheckDto, TransactionRecordDto, TransferResultDto,
    TreeStateSummaryDto, WalletAddressesDto, ZkasSummaryDto,
};
use blackhawk_mcp::config::{
    decode_tls_pins_hex, McpConfig, WalletConfig, DEFAULT_LOCALNET_URL, DEFAULT_TESTNET_URL,
};
use blackhawk_mcp::mcp::McpServer;
use blackhawk_mcp::policy::{SpendPolicy, MAX_MCP_LINE_BYTES, MAX_TX_LIST_LIMIT};
use serde_json::{json, Value};

#[test]
fn network_info_tool_description_names_proto_4x() {
    let tools = blackhawk_mcp::tools::tool_definitions();
    let info = tools
        .iter()
        .find(|t| t["name"] == "darkfi_network_info")
        .expect("darkfi_network_info tool");
    let desc = info["description"].as_str().expect("description string");
    assert!(desc.contains("4.x"), "{desc}");
    assert!(!desc.contains("3.x"), "{desc}");
}

#[derive(Default)]
struct MockDarkfiBackend {
    fail_wallet_domain: AtomicBool,
    block_send_spend: AtomicBool,
    block_token_admin: AtomicBool,
    block_dao_write: AtomicBool,
    block_dao_key_export: AtomicBool,
    last_tx_limit: AtomicUsize,
}

impl DarkfiBackend for MockDarkfiBackend {
    fn runtime_config(&self) -> RuntimeConfigSummaryDto {
        RuntimeConfigSummaryDto {
            network: "testnet".to_string(),
            lightwallet_url: DEFAULT_TESTNET_URL.to_string(),
            tls_pin_count: 1,
            use_tor: false,
            wallet_configured: true,
            sync_method: "trial-decryption".to_string(),
            unifomr_v4_enabled: false,
            allow_spend: true,
            max_send_atomic: 100_000_000,
            allow_token_spend: false,
            allow_token_admin: true,
            allow_dao_write: true,
            allow_dao_key_export: true,
            client_proto_version: "4.0.0".to_string(),
        }
    }

    fn network_info(&self) -> Result<NetworkInfoDto, String> {
        Ok(NetworkInfoDto {
            server_version: "0.3.23".to_string(),
            proto_version: "4.0.0".to_string(),
            client_proto_version: "4.0.0".to_string(),
            proto_version_mismatch: false,
            chain_name: "darkfi-testnet".to_string(),
            chain_tip_height: 42_000,
            block_target: 30,
            best_block_hash: "aa".repeat(32),
            backend_version: "0.5.0".to_string(),
            omr_supported: true,
            tip_fetched_unix: 1_766_000_000,
        })
    }

    fn chain_tip(&self) -> Result<ChainTipDto, String> {
        Ok(ChainTipDto {
            height: 42_000,
            hash: "aa".repeat(32),
            prev_hash: "bb".repeat(32),
            timestamp: 1_766_000_000,
        })
    }

    fn omr_capabilities(&self) -> Result<OmrCapabilitiesDto, String> {
        Ok(OmrCapabilitiesDto {
            enabled: true,
            scheme: "unifomr-v4".to_string(),
        })
    }

    fn get_block(&self, height: u32) -> Result<CompactBlockSummaryDto, String> {
        Ok(CompactBlockSummaryDto {
            height,
            hash: "cc".repeat(32),
            prev_hash: "dd".repeat(32),
            timestamp: 1_766_000_100,
            tx_count: 1,
            total_outputs: 2,
            total_nullifiers: 1,
            txs: vec![CompactTxSummaryDto {
                tx_hash: "ee".repeat(32),
                output_count: 2,
                nullifier_count: 1,
                fee_atomic: 5_420_000,
                fee_drk: "0.0542".to_string(),
            }],
        })
    }

    fn check_transaction(&self, tx_hash_hex: &str) -> Result<TransactionCheckDto, String> {
        Ok(TransactionCheckDto {
            tx_hash: tx_hash_hex.to_string(),
            found: true,
            byte_len: Some(2048),
        })
    }

    fn get_tree_state(&self, height: u32) -> Result<TreeStateSummaryDto, String> {
        Ok(TreeStateSummaryDto {
            height,
            block_hash: "11".repeat(32),
            state_root: "22".repeat(32),
            is_checkpoint: height.is_multiple_of(1024),
            tree_data_bytes: 8192,
        })
    }

    fn lookup_zkas(&self, contract_id: &str) -> Result<Vec<ZkasSummaryDto>, String> {
        if contract_id.trim().is_empty() {
            return Err("empty contract_id".to_string());
        }
        Ok(vec![ZkasSummaryDto {
            namespace: "TransferV1".to_string(),
            bincode_bytes: 12345,
        }])
    }

    fn wallet_sync_status(&self) -> Result<SyncStatusDto, String> {
        if self.fail_wallet_domain.load(Ordering::SeqCst) {
            return Err("proto mismatch (hard stop)".to_string());
        }
        Ok(SyncStatusDto {
            status: "Synced".to_string(),
            status_message: "Synced at tip".to_string(),
            sync_type: "TrialDecryption".to_string(),
            scanned_blocks: 42_000,
            scanned_height: 42_000,
            chain_tip: 42_000,
            synced: true,
            omr_available: true,
            omr_overflow_height: None,
            proto_version_mismatch: false,
        })
    }

    fn wallet_balance(&self) -> Result<BalanceDto, String> {
        Ok(BalanceDto {
            confirmed_drk_atomic: 250_000_000,
            confirmed_drk: "2.5".to_string(),
            tokens: vec![TokenBalanceDto {
                token_id: "DRK".to_string(),
                display_label: Some("DarkFi".to_string()),
                balance_atomic: 250_000_000,
            }],
        })
    }

    fn wallet_addresses(&self) -> Result<WalletAddressesDto, String> {
        Ok(WalletAddressesDto {
            primary_deposit_address: "drk1primarytestaddr".to_string(),
            addresses: vec![
                "drk1primarytestaddr".to_string(),
                "drk1secondarytestaddr".to_string(),
            ],
        })
    }

    fn wallet_new_address(&self) -> Result<String, String> {
        Ok("drk1newderivedaddr".to_string())
    }

    fn wallet_transactions(&self, limit: usize) -> Result<Vec<TransactionRecordDto>, String> {
        let clamped = limit.clamp(1, MAX_TX_LIST_LIMIT);
        self.last_tx_limit.store(clamped, Ordering::SeqCst);
        Ok(vec![TransactionRecordDto {
            tx_hash: "ff".repeat(32),
            status: "Confirmed".to_string(),
            block_height: 41_999,
            timestamp_unix: Some(1_766_000_000),
            fee_atomic: 5_420_000,
            fee_drk: "0.0542".to_string(),
            is_sent: false,
            net_value_atomic: 100_000_000,
            net_value_drk: "1".to_string(),
            contract_summary: "TransferV1".to_string(),
            recipient_address: None,
        }])
    }

    fn wallet_estimate_fee(
        &self,
        _recipient: &str,
        _amount: &str,
        _token_id: Option<&str>,
        _payment_memo: Option<&str>,
    ) -> Result<FeeEstimateDto, String> {
        Ok(FeeEstimateDto {
            fee_atomic: 5_420_000,
            fee_drk: "0.0542".to_string(),
            schedule_fee_atomic: 5_420_000,
        })
    }

    fn wallet_send_transfer(
        &self,
        recipient: &str,
        amount: &str,
        token_id: Option<&str>,
        _payment_memo: Option<&str>,
    ) -> Result<TransferResultDto, String> {
        if self.block_send_spend.load(Ordering::SeqCst) {
            return Err("spending disabled in read-only mode".to_string());
        }
        Ok(TransferResultDto {
            tx_hash: "77".repeat(32),
            recipient: recipient.to_string(),
            amount_atomic: 10_000_000,
            amount_drk: amount.to_string(),
            token_id: token_id.unwrap_or("DRK").to_string(),
            fee_atomic: 5_420_000,
            fee_drk: "0.0542".to_string(),
            mempool_confirmed: true,
        })
    }

    fn wallet_list_daos(&self) -> Result<Vec<DaoSummaryDto>, String> {
        Ok(vec![DaoSummaryDto {
            name: "testdao".to_string(),
            bulla_b58: "DaoBulla111".to_string(),
            gov_token_id: "GovTok1".to_string(),
            quorum_display: "10".to_string(),
            proposer_limit_display: "1".to_string(),
            approval_ratio_percent: 51.0,
            mint_height: 100,
            can_propose: true,
            can_vote: true,
            can_exec: false,
        }])
    }

    fn wallet_list_proposals(
        &self,
        dao_name: Option<&str>,
    ) -> Result<Vec<DaoProposalSummaryDto>, String> {
        Ok(vec![DaoProposalSummaryDto {
            proposal_bulla_b58: "PropBulla111".to_string(),
            dao_name: dao_name.unwrap_or("testdao").to_string(),
            dao_bulla_b58: "DaoBulla111".to_string(),
            auth_call_count: 1,
            duration_blockwindows: 10,
            creation_blockwindow: 50,
            mint_height: 200,
            exec_height: -1,
            is_executed: false,
            summary_line: "Transfer 1 DRK".to_string(),
            tally: None,
        }])
    }

    fn wallet_get_proposal(
        &self,
        proposal_bulla_b58: &str,
    ) -> Result<DaoProposalDetailDto, String> {
        Ok(DaoProposalDetailDto {
            proposal_bulla_b58: proposal_bulla_b58.to_string(),
            dao_name: "testdao".to_string(),
            dao_bulla_b58: "DaoBulla111".to_string(),
            auth_call_count: 1,
            duration_blockwindows: 10,
            creation_blockwindow: 50,
            mint_height: 200,
            exec_height: -1,
            is_executed: false,
            summary_line: "Transfer 1 DRK".to_string(),
            tally: None,
            propose_tx_hash: Some("88".repeat(32)),
            exec_tx_hash: None,
            has_plaintext_data: true,
        })
    }

    fn wallet_tx_memo(&self, _tx_hash: &str) -> Result<Option<String>, String> {
        Ok(Some("invoice-42".to_string()))
    }

    fn wallet_tx_recipient(&self, _tx_hash: &str) -> Result<Option<String>, String> {
        Ok(Some("drk1recipienttest".to_string()))
    }

    fn wallet_list_mint_authorities(&self) -> Result<Vec<MintAuthorityDto>, String> {
        Ok(vec![MintAuthorityDto {
            token_id: "TokAuth111".to_string(),
            alias: Some("GOLD".to_string()),
            frozen: false,
        }])
    }

    fn wallet_token_generate(&self, alias: Option<&str>) -> Result<String, String> {
        if self.block_token_admin.load(Ordering::SeqCst) {
            return Err("custom token admin disabled".to_string());
        }
        Ok(format!("Tok_{}", alias.unwrap_or("unnamed")))
    }

    fn wallet_token_mint(
        &self,
        _token_id: &str,
        _amount: &str,
        _recipient: &str,
    ) -> Result<String, String> {
        if self.block_token_admin.load(Ordering::SeqCst) {
            return Err("custom token admin disabled".to_string());
        }
        Ok("99".repeat(32))
    }

    fn wallet_token_freeze(&self, _token_id: &str) -> Result<String, String> {
        if self.block_token_admin.load(Ordering::SeqCst) {
            return Err("custom token admin disabled".to_string());
        }
        Ok("aa".repeat(32))
    }

    fn wallet_dao_treasury(&self, dao_name: &str) -> Result<String, String> {
        Ok(format!("{dao_name}: 10 DRK"))
    }

    fn wallet_dao_create(
        &self,
        name: &str,
        _proposer_limit: &str,
        _quorum: &str,
        _early_exec_quorum: Option<&str>,
        _approval_ratio: f64,
        _gov_token_id: &str,
    ) -> Result<String, String> {
        if self.block_dao_write.load(Ordering::SeqCst) {
            return Err("DAO writes disabled".to_string());
        }
        Ok(name.to_string())
    }

    fn wallet_dao_fund(
        &self,
        _dao_name: &str,
        _amount: &str,
        _token_id: Option<&str>,
    ) -> Result<String, String> {
        if self.block_dao_write.load(Ordering::SeqCst) {
            return Err("DAO writes disabled".to_string());
        }
        Ok("bb".repeat(32))
    }

    fn wallet_dao_propose_transfer(
        &self,
        _dao_name: &str,
        _duration_blockwindows: u64,
        _amount: &str,
        _token_id: Option<&str>,
        _recipient: &str,
    ) -> Result<String, String> {
        if self.block_dao_write.load(Ordering::SeqCst) {
            return Err("DAO writes disabled".to_string());
        }
        Ok("PropNew111".to_string())
    }

    fn wallet_dao_vote(
        &self,
        _proposal_bulla_b58: &str,
        _vote_yes: bool,
    ) -> Result<String, String> {
        if self.block_dao_write.load(Ordering::SeqCst) {
            return Err("DAO writes disabled".to_string());
        }
        Ok("cc".repeat(32))
    }

    fn wallet_dao_exec(&self, _proposal_bulla_b58: &str) -> Result<String, String> {
        if self.block_dao_write.load(Ordering::SeqCst) {
            return Err("DAO writes disabled".to_string());
        }
        Ok("dd".repeat(32))
    }

    fn wallet_dao_import(&self, name: &str, _toml: &str) -> Result<String, String> {
        if self.block_dao_write.load(Ordering::SeqCst) {
            return Err("DAO writes disabled".to_string());
        }
        Ok(name.to_string())
    }

    fn wallet_dao_export_role(&self, dao_name: &str, role: &str) -> Result<String, String> {
        if self.block_dao_key_export.load(Ordering::SeqCst) {
            return Err("DAO key export disabled".to_string());
        }
        Ok(format!("# {dao_name} {role}\napproval_ratio_quot = 51\n"))
    }
}

#[test]
fn stdio_protocol_covers_handshake_all_30_tools_resources_and_oversized_line_recovery() {
    let backend = MockDarkfiBackend::default();
    let server = McpServer::new(backend);

    let mut input_lines: Vec<String> = vec![
        // 1. Initialize with older supported version & notification
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}).to_string(),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
        // 2. Ping, tools/list, resources/list, resources/read
        json!({"jsonrpc":"2.0","id":3,"method":"ping"}).to_string(),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":5,"method":"resources/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"darkfi://config"}}).to_string(),
        json!({"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"darkfi://agent-guide"}}).to_string(),
        // 3. All 30 tools exercised (31 calls including darkfi_dao_proposals list + detail)
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"darkfi_network_info","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"darkfi_chain_tip","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"darkfi_omr_capabilities","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"darkfi_get_block","arguments":{"height":42000}}}).to_string(),
        json!({"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"darkfi_check_transaction","arguments":{"tx_hash":"aa".repeat(32)}}}).to_string(),
        json!({"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"darkfi_get_tree_state","arguments":{"height":40960}}}).to_string(),
        json!({"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"darkfi_lookup_zkas","arguments":{"contract_id":"BZHKGQ26bzmBithTQYTJtjo2QdCqpkR9tjSBopT4yf4o"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"darkfi_wallet_sync_status","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"darkfi_wallet_balance","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"darkfi_wallet_addresses","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"darkfi_wallet_new_address","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"darkfi_wallet_transactions","arguments":{"limit":200}}}).to_string(),
        json!({"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"darkfi_estimate_fee","arguments":{"recipient":"drk1dest","amount":"0.1"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"darkfi_send_transfer","arguments":{"recipient":"drk1dest","amount":"0.1","payment_memo":"hello"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"darkfi_dao_list","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":25,"method":"tools/call","params":{"name":"darkfi_dao_proposals","arguments":{"dao_name":"testdao"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":26,"method":"tools/call","params":{"name":"darkfi_dao_proposals","arguments":{"proposal_bulla_b58":"PropBulla111"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":27,"method":"tools/call","params":{"name":"darkfi_wallet_tx_memo","arguments":{"tx_hash":"ff".repeat(32)}}}).to_string(),
        json!({"jsonrpc":"2.0","id":28,"method":"tools/call","params":{"name":"darkfi_wallet_tx_recipient","arguments":{"tx_hash":"ff".repeat(32)}}}).to_string(),
        json!({"jsonrpc":"2.0","id":29,"method":"tools/call","params":{"name":"darkfi_token_list_authorities","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"darkfi_token_generate","arguments":{"alias":"GOLD"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"darkfi_token_mint","arguments":{"token_id":"GOLD","amount":"100","recipient":"drk1dest"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"darkfi_token_freeze","arguments":{"token_id":"GOLD"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"darkfi_dao_treasury","arguments":{"dao_name":"testdao"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":34,"method":"tools/call","params":{"name":"darkfi_dao_create","arguments":{"name":"testdao","proposer_limit":"1","quorum":"10","approval_ratio":0.51,"gov_token_id":"DRK"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":35,"method":"tools/call","params":{"name":"darkfi_dao_fund","arguments":{"dao_name":"testdao","amount":"1"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":36,"method":"tools/call","params":{"name":"darkfi_dao_propose_transfer","arguments":{"dao_name":"testdao","duration_blockwindows":10,"amount":"0.5","recipient":"drk1dest"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":37,"method":"tools/call","params":{"name":"darkfi_dao_vote","arguments":{"proposal_bulla_b58":"PropNew111","vote_yes":true}}}).to_string(),
        json!({"jsonrpc":"2.0","id":38,"method":"tools/call","params":{"name":"darkfi_dao_exec","arguments":{"proposal_bulla_b58":"PropNew111"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":39,"method":"tools/call","params":{"name":"darkfi_dao_import","arguments":{"name":"otherdao","toml":"[dao]\n"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"darkfi_dao_export_role","arguments":{"dao_name":"testdao","role":"proposer"}}}).to_string(),
        // 4. Error paths
        "{not-json".to_string(),
        json!({"jsonrpc":"1.0","id":130,"method":"ping"}).to_string(),
        json!({"jsonrpc":"2.0","id":131,"method":"no_such_method"}).to_string(),
        json!({"jsonrpc":"2.0","id":132,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":133,"method":"tools/call","params":{"name":"darkfi_get_block","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":134,"method":"tools/call","params":{"name":"darkfi_chain_tip","arguments":{"unexpected":true}}}).to_string(),
        json!({"jsonrpc":"2.0","id":135,"method":"tools/call","params":{"name":"darkfi_dao_vote","arguments":{"proposal_bulla_b58":"P","vote_yes":"not-bool"}}}).to_string(),
    ];

    // 5. Oversized stdin line (> MAX_MCP_LINE_BYTES) followed immediately by a valid ping
    let oversized = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":140,\"method\":\"ping\",\"pad\":\"{}\"}}",
        "x".repeat(MAX_MCP_LINE_BYTES + 1024)
    );
    input_lines.push(oversized);
    input_lines.push(json!({"jsonrpc":"2.0","id":141,"method":"ping"}).to_string());

    let raw_input = input_lines.join("\n") + "\n";
    let mut out = Vec::new();
    server
        .run_stdio(Cursor::new(raw_input.as_bytes()), &mut out)
        .unwrap();

    let responses: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();

    assert_eq!(responses.len(), input_lines.len() - 1);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(responses[1]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(responses[2]["id"], 3);
    assert_eq!(responses[2]["result"], json!({}));

    let tools = responses[3]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 30);
    let expected_names = [
        "darkfi_network_info",
        "darkfi_chain_tip",
        "darkfi_omr_capabilities",
        "darkfi_get_block",
        "darkfi_check_transaction",
        "darkfi_get_tree_state",
        "darkfi_lookup_zkas",
        "darkfi_wallet_sync_status",
        "darkfi_wallet_balance",
        "darkfi_wallet_addresses",
        "darkfi_wallet_new_address",
        "darkfi_wallet_transactions",
        "darkfi_estimate_fee",
        "darkfi_send_transfer",
        "darkfi_dao_list",
        "darkfi_dao_proposals",
        "darkfi_wallet_tx_memo",
        "darkfi_wallet_tx_recipient",
        "darkfi_token_list_authorities",
        "darkfi_token_generate",
        "darkfi_token_mint",
        "darkfi_token_freeze",
        "darkfi_dao_treasury",
        "darkfi_dao_create",
        "darkfi_dao_fund",
        "darkfi_dao_propose_transfer",
        "darkfi_dao_vote",
        "darkfi_dao_exec",
        "darkfi_dao_import",
        "darkfi_dao_export_role",
    ];
    for name in expected_names {
        let entry = tools.iter().find(|t| t["name"] == name).unwrap();
        assert!(entry["inputSchema"].is_object());
        assert!(entry["annotations"].is_object());
    }

    // Config & agent-guide resources have no secret fields
    let cfg_text = responses[5]["result"]["contents"][0]["text"]
        .as_str()
        .unwrap();
    let cfg_json: Value = serde_json::from_str(cfg_text).unwrap();
    assert!(cfg_json.get("mnemonic").is_none());
    assert!(cfg_json.get("wallet_pass").is_none());
    assert_eq!(cfg_json["client_proto_version"], "4.0.0");
    assert_eq!(cfg_json["allow_token_admin"], true);
    assert_eq!(cfg_json["allow_dao_write"], true);
    assert_eq!(cfg_json["allow_dao_key_export"], true);
    let guide_text = responses[6]["result"]["contents"][0]["text"]
        .as_str()
        .unwrap();
    assert!(guide_text.contains("DarkFi MCP Agent Guide"));

    // Verify tx list limit clamped to 200
    assert_eq!(
        server.backend().last_tx_limit.load(Ordering::SeqCst),
        MAX_TX_LIST_LIMIT
    );

    // Check successful send_transfer, DAO detail, token mint, & export responses
    let send_res = responses.iter().find(|r| r["id"] == 23).unwrap();
    assert_eq!(send_res["result"]["isError"], false);
    assert_eq!(
        send_res["result"]["structuredContent"]["mempool_confirmed"],
        true
    );
    let dao_detail = responses.iter().find(|r| r["id"] == 26).unwrap();
    assert_eq!(
        dao_detail["result"]["structuredContent"]["proposal_bulla_b58"],
        "PropBulla111"
    );
    let token_gen = responses.iter().find(|r| r["id"] == 30).unwrap();
    assert_eq!(
        token_gen["result"]["structuredContent"]["token_id"],
        "Tok_GOLD"
    );
    let dao_export = responses.iter().find(|r| r["id"] == 40).unwrap();
    assert!(dao_export["result"]["structuredContent"]["toml"]
        .as_str()
        .unwrap()
        .contains("testdao proposer"));

    // Check JSON-RPC error codes
    let err_parse = responses
        .iter()
        .find(|r| r["error"]["code"] == -32700)
        .unwrap();
    assert_eq!(err_parse["id"], Value::Null);
    // Bad arguments come back as tool errors the model can read and correct.
    for bad_id in [133, 134, 135] {
        let resp = responses.iter().find(|r| r["id"] == bad_id).unwrap();
        assert_eq!(resp["result"]["isError"], true, "id={bad_id}: {resp}");
    }
    // Strict clients drop a reply whose structuredContent is not an object.
    for resp in responses.iter().filter(|r| r["result"]["isError"] == false) {
        assert!(resp["result"]["structuredContent"].is_object(), "{resp}");
    }
    for bad_id in [130, 131, 132] {
        let code = responses.iter().find(|r| r["id"] == bad_id).unwrap()["error"]["code"]
            .as_i64()
            .unwrap();
        let expected = match bad_id {
            130 => -32600,
            131 => -32601,
            _ => -32602,
        };
        assert_eq!(code, expected, "unexpected code for id={bad_id}");
    }

    // Oversized request emitted -32600 AND the following id=141 ping succeeded intact
    assert_eq!(responses[responses.len() - 2]["error"]["code"], -32600);
    assert_eq!(responses[responses.len() - 1]["id"], 141);
    assert_eq!(responses[responses.len() - 1]["result"], json!({}));

    // Domain errors & capability gates map cleanly to MCP isError: true
    server
        .backend()
        .fail_wallet_domain
        .store(true, Ordering::SeqCst);
    server
        .backend()
        .block_send_spend
        .store(true, Ordering::SeqCst);
    server
        .backend()
        .block_token_admin
        .store(true, Ordering::SeqCst);
    server
        .backend()
        .block_dao_write
        .store(true, Ordering::SeqCst);
    server
        .backend()
        .block_dao_key_export
        .store(true, Ordering::SeqCst);

    for (id, tool, args) in [
        (250, "darkfi_wallet_sync_status", json!({})),
        (
            251,
            "darkfi_send_transfer",
            json!({"recipient":"drk1dest","amount":"0.1"}),
        ),
        (252, "darkfi_token_generate", json!({"alias":"T"})),
        (
            253,
            "darkfi_dao_create",
            json!({"name":"d","proposer_limit":"1","quorum":"1","approval_ratio":0.5,"gov_token_id":"DRK"}),
        ),
        (
            254,
            "darkfi_dao_export_role",
            json!({"dao_name":"d","role":"proposer"}),
        ),
    ] {
        let resp = server
            .handle_message(
                &json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":tool,"arguments":args}})
                    .to_string(),
            )
            .unwrap();
        assert_eq!(
            resp["result"]["isError"], true,
            "expected isError for {tool}"
        );
    }
}

#[test]
fn batches_and_newer_protocol_versions_are_accepted() {
    let server = McpServer::new(MockDarkfiBackend::default());
    for version in ["2025-11-25", "2025-06-18"] {
        let init = server
            .handle_message(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":version}}).to_string())
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], version);
        assert!(init["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("trial decryption"));
    }

    let ping = json!({"jsonrpc":"2.0","id":7,"method":"ping"});
    let note = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    let batch = server
        .handle_message(&json!([ping, note, 5]).to_string())
        .unwrap();
    let batch = batch.as_array().unwrap();
    assert_eq!(batch.len(), 2, "the notification gets no answer");
    assert_eq!(batch[0]["id"], 7);
    assert_eq!(batch[1]["error"]["code"], -32600);

    assert!(server.handle_message(&json!([note]).to_string()).is_none());
    let empty = server.handle_message("[]").unwrap();
    assert_eq!(empty["error"]["code"], -32600);
}

#[test]
fn live_backend_rejects_unpinned_remote_and_handles_walletless_loopback() {
    let unpinned_remote = McpConfig {
        network: "testnet".to_string(),
        lightwallet_url: DEFAULT_TESTNET_URL.to_string(),
        tls_pins: Vec::new(),
        use_tor: false,
        tor_socks_port: 9050,
        tor_cache_dir: None,
        wallet: None,
        spend_policy: SpendPolicy::default(),
    };
    assert!(LiveDarkfiBackend::new(unpinned_remote).is_err());

    let invalid_spend = McpConfig {
        network: "localnet".to_string(),
        lightwallet_url: DEFAULT_LOCALNET_URL.to_string(),
        tls_pins: Vec::new(),
        use_tor: false,
        tor_socks_port: 9050,
        tor_cache_dir: None,
        wallet: None,
        spend_policy: SpendPolicy {
            allow_spend: true,
            max_send_atomic: 0,
            ..Default::default()
        },
    };
    assert!(LiveDarkfiBackend::new(invalid_spend).is_err());

    let loopback_walletless = McpConfig {
        network: "localnet".to_string(),
        lightwallet_url: DEFAULT_LOCALNET_URL.to_string(),
        tls_pins: Vec::new(),
        use_tor: false,
        tor_socks_port: 9050,
        tor_cache_dir: None,
        wallet: None,
        spend_policy: SpendPolicy::default(),
    };
    let backend = LiveDarkfiBackend::new(loopback_walletless).unwrap();
    let cfg = backend.runtime_config();
    assert!(!cfg.wallet_configured);
    assert!(!cfg.allow_spend);
    assert!(!cfg.allow_token_admin);
    assert!(!cfg.allow_dao_write);
    assert!(!cfg.allow_dao_key_export);
    assert_eq!(cfg.client_proto_version, "4.0.0");

    for res in [
        backend.wallet_sync_status().map(|_| ()),
        backend.wallet_balance().map(|_| ()),
        backend.wallet_list_mint_authorities().map(|_| ()),
        backend.wallet_dao_treasury("d").map(|_| ()),
        backend.wallet_tx_memo(&"ab".repeat(32)).map(|_| ()),
    ] {
        let err = res.unwrap_err();
        assert!(
            err.contains("wallet is not configured"),
            "unexpected error: {err}"
        );
    }
    let send_err = backend
        .wallet_send_transfer("drk1x", "0.1", None, None)
        .unwrap_err();
    assert!(
        send_err.contains("spending is disabled"),
        "expected fail-fast spend guard before wallet access, got: {send_err}"
    );
    assert!(backend.wallet_token_generate(None).is_err());
    assert!(backend
        .wallet_dao_create("d", "1", "1", None, 0.5, "DRK")
        .is_err());
    backend.shutdown();
}

#[test]
fn tool_param_bounds_return_tool_errors() {
    let server = McpServer::new(MockDarkfiBackend::default());

    for (id, tool, args) in [
        (301, "darkfi_wallet_transactions", json!({"limit": 0})),
        (302, "darkfi_wallet_transactions", json!({"limit": 201})),
        (303, "darkfi_wallet_transactions", json!({"limit": 999})),
        (
            304,
            "darkfi_dao_create",
            json!({"name":"d","proposer_limit":"1","quorum":"1","approval_ratio":0.0,"gov_token_id":"DRK"}),
        ),
        (
            305,
            "darkfi_dao_create",
            json!({"name":"d","proposer_limit":"1","quorum":"1","approval_ratio":-0.25,"gov_token_id":"DRK"}),
        ),
        (
            306,
            "darkfi_dao_create",
            json!({"name":"d","proposer_limit":"1","quorum":"1","approval_ratio":1.01,"gov_token_id":"DRK"}),
        ),
        (
            307,
            "darkfi_dao_propose_transfer",
            json!({"dao_name":"d","duration_blockwindows":0,"amount":"1","recipient":"drk1x"}),
        ),
    ] {
        let resp = server
            .handle_message(
                &json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":tool,"arguments":args}})
                    .to_string(),
            )
            .unwrap();
        assert_eq!(
            resp["result"]["isError"], true,
            "expected a tool error for {tool} with {args}, got {resp}"
        );
    }

    // Valid upper/lower boundaries succeed.
    for (id, tool, args) in [
        (311, "darkfi_wallet_transactions", json!({"limit": 1})),
        (312, "darkfi_wallet_transactions", json!({"limit": 200})),
        (
            313,
            "darkfi_dao_create",
            json!({"name":"d","proposer_limit":"1","quorum":"1","approval_ratio":1.0,"gov_token_id":"DRK"}),
        ),
        (
            314,
            "darkfi_dao_propose_transfer",
            json!({"dao_name":"d","duration_blockwindows":1,"amount":"1","recipient":"drk1x"}),
        ),
    ] {
        let resp = server
            .handle_message(
                &json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":tool,"arguments":args}})
                    .to_string(),
            )
            .unwrap();
        assert_eq!(
            resp["result"]["isError"], false,
            "expected success for {tool} with {args}, got {resp}"
        );
    }
}

#[test]
fn spend_and_token_spend_policy_checked_at_top_of_send_and_dao_fund() {
    // 1. DAO writes enabled, spending disabled -> dao_fund must fail on allow_spend before wallet access.
    let dao_no_spend = LiveDarkfiBackend::new(McpConfig {
        network: "localnet".to_string(),
        lightwallet_url: DEFAULT_LOCALNET_URL.to_string(),
        tls_pins: Vec::new(),
        use_tor: false,
        tor_socks_port: 9050,
        tor_cache_dir: None,
        wallet: None,
        spend_policy: SpendPolicy {
            allow_dao_write: true,
            ..Default::default()
        },
    })
    .unwrap();
    let err = dao_no_spend.wallet_dao_fund("dao", "1", None).unwrap_err();
    assert!(err.contains("spending is disabled"), "{err}");

    // 2. Spending enabled for DRK only -> custom token transfer & dao_fund must fail on allow_token_spend before wallet access.
    let drk_only = LiveDarkfiBackend::new(McpConfig {
        network: "localnet".to_string(),
        lightwallet_url: DEFAULT_LOCALNET_URL.to_string(),
        tls_pins: Vec::new(),
        use_tor: false,
        tor_socks_port: 9050,
        tor_cache_dir: None,
        wallet: None,
        spend_policy: SpendPolicy {
            allow_spend: true,
            max_send_atomic: 100_000_000,
            allow_token_spend: false,
            allow_dao_write: true,
            ..Default::default()
        },
    })
    .unwrap();
    let err = drk_only
        .wallet_send_transfer("drk1x", "0.1", Some("MYTOK"), None)
        .unwrap_err();
    assert!(err.contains("custom token transfers are disabled"), "{err}");

    let err = drk_only
        .wallet_dao_fund("dao", "0.1", Some("MYTOK"))
        .unwrap_err();
    assert!(err.contains("custom token transfers are disabled"), "{err}");

    // Native DRK passes policy check and proceeds to wallet check.
    let err = drk_only
        .wallet_send_transfer("drk1x", "0.1", None, None)
        .unwrap_err();
    assert!(err.contains("wallet is not configured"), "{err}");
}

/// Live end-to-end verification against `https://testnet.lightwalletd.com:443` with an
/// ephemeral read-only testnet wallet. Run with:
/// `cargo test -p blackhawk-mcp --locked -- --ignored --nocapture`
#[test]
#[ignore = "requires live network access to testnet.lightwalletd.com:443"]
fn live_testnet_network_and_wallet_smoke() {
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    let pin_hex = "929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2";
    let pins = decode_tls_pins_hex(&[pin_hex.to_string()]).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let mnemonic = Zeroizing::new(blackhawk::generate_darkfi_mnemonic());
    assert_eq!(mnemonic.len(), 22);
    let pass = Zeroizing::new("ephemeral-live-smoke-pass".to_string());

    let cfg = McpConfig {
        network: "testnet".to_string(),
        lightwallet_url: DEFAULT_TESTNET_URL.to_string(),
        tls_pins: pins,
        use_tor: false,
        tor_socks_port: 9050,
        tor_cache_dir: None,
        wallet: Some(WalletConfig {
            wallet_dir: tmp.path().to_path_buf(),
            wallet_db_path: tmp.path().join("wallet.db"),
            cache_path: tmp.path().join("cache"),
            birthday_height: 0,
            unifomr_v4_enabled: false,
            mnemonic,
            wallet_pass: pass,
        }),
        spend_policy: SpendPolicy::default(),
    };

    let backend = LiveDarkfiBackend::new(cfg).unwrap();
    let server = McpServer::new(backend);

    // 1. Live network tools
    let net_info = server
        .handle_message(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"darkfi_network_info","arguments":{}}}).to_string())
        .unwrap();
    assert_eq!(net_info["result"]["isError"], false, "net_info={net_info}");
    let info_sc = &net_info["result"]["structuredContent"];
    assert_eq!(info_sc["chain_name"], "darkfi-testnet");
    assert_eq!(
        info_sc["proto_version"].as_str().unwrap(),
        blackhawk::lightwallet_client::CLIENT_PROTO_VERSION
    );
    let tip_h = info_sc["chain_tip_height"].as_u64().unwrap() as u32;
    assert!(tip_h > 0);

    let tip_res = server
        .handle_message(&json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"darkfi_chain_tip","arguments":{}}}).to_string())
        .unwrap();
    assert_eq!(tip_res["result"]["isError"], false);

    let omr_caps = server
        .handle_message(&json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"darkfi_omr_capabilities","arguments":{}}}).to_string())
        .unwrap();
    assert_eq!(omr_caps["result"]["isError"], false);

    let blk = server
        .handle_message(&json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"darkfi_get_block","arguments":{"height":tip_h}}}).to_string())
        .unwrap();
    assert_eq!(blk["result"]["isError"], false);

    let tree = server
        .handle_message(&json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"darkfi_get_tree_state","arguments":{"height":tip_h}}}).to_string())
        .unwrap();
    assert_eq!(tree["result"]["isError"], false);
    assert_eq!(
        tree["result"]["structuredContent"]["state_root"]
            .as_str()
            .unwrap()
            .len(),
        64
    );

    let zkas = server
        .handle_message(&json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"darkfi_lookup_zkas","arguments":{"contract_id":"BZHKGQ26bzmBithTQYTJtjo2QdCqpkR9tjSBopT4yf4o"}}}).to_string())
        .unwrap();
    assert_eq!(zkas["result"]["isError"], false);
    assert!(!zkas["result"]["structuredContent"]["circuits"]
        .as_array()
        .unwrap()
        .is_empty());

    // 2. Wallet addresses, live fee estimate against own address, & sync loop against live testnet
    let addrs = server
        .handle_message(&json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"darkfi_wallet_addresses","arguments":{}}}).to_string())
        .unwrap();
    assert_eq!(addrs["result"]["isError"], false);
    let primary_addr = addrs["result"]["structuredContent"]["primary_deposit_address"]
        .as_str()
        .unwrap();
    assert!(
        primary_addr.len() > 30 && primary_addr.chars().all(|c| c.is_ascii_alphanumeric()),
        "unexpected Base58 primary deposit address: {primary_addr}"
    );

    let fee_est = server
        .handle_message(&json!({"jsonrpc":"2.0","id":107,"method":"tools/call","params":{"name":"darkfi_estimate_fee","arguments":{"recipient":primary_addr,"amount":"0.01"}}}).to_string())
        .unwrap();
    assert_eq!(fee_est["result"]["isError"], false, "fee_est={fee_est}");
    assert_eq!(
        fee_est["result"]["structuredContent"]["fee_atomic"],
        5_420_000
    );

    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let sync = server
            .handle_message(&json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"darkfi_wallet_sync_status","arguments":{}}}).to_string())
            .unwrap();
        assert_eq!(sync["result"]["isError"], false);
        let sc = &sync["result"]["structuredContent"];
        if sc["synced"] == true {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "live wallet sync timed out: {sync}"
        );
        std::thread::sleep(Duration::from_secs(1));
    }

    for (id, tool, args) in [
        (9, "darkfi_wallet_balance", json!({})),
        (10, "darkfi_wallet_transactions", json!({})),
        (11, "darkfi_token_list_authorities", json!({})),
        (12, "darkfi_dao_list", json!({})),
    ] {
        let resp = server
            .handle_message(
                &json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":tool,"arguments":args}})
                    .to_string(),
            )
            .unwrap();
        assert_eq!(resp["result"]["isError"], false, "{tool}: {resp}");
    }

    // 3. Fail-closed mutation gates on read-only live wallet
    for (id, tool, args) in [
        (
            13,
            "darkfi_send_transfer",
            json!({"recipient":"drk1invalid","amount":"0.1"}),
        ),
        (14, "darkfi_token_generate", json!({"alias":"TEST"})),
        (
            15,
            "darkfi_dao_create",
            json!({"name":"d","proposer_limit":"1","quorum":"1","approval_ratio":0.5,"gov_token_id":"DRK"}),
        ),
        (
            16,
            "darkfi_dao_export_role",
            json!({"dao_name":"d","role":"proposer"}),
        ),
    ] {
        let resp = server
            .handle_message(
                &json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":tool,"arguments":args}})
                    .to_string(),
            )
            .unwrap();
        assert_eq!(
            resp["result"]["isError"], true,
            "expected isError for {tool}"
        );
    }

    server.backend().shutdown();
}
