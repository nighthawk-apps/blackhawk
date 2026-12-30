//! Money transfers whose coins also cover the network fee.
//!
//! The fee call spends exactly one coin. `drk transfer` picks coins for the
//! amount alone, so it fails when neither its change nor another single coin
//! covers the fee, even though the balance does: 1, 0.05 and 0.05 DRK cannot
//! send 1 DRK that way. Here a DRK payment picks coins for the amount and the
//! fee, and its change pays the fee.

use darkfi::tx::{ContractCallLeaf, Transaction, TransactionBuilder};
use darkfi::zk::{empty_witnesses, ProvingKey, ZkCircuit};
use darkfi::zkas::ZkBinary;
use darkfi_money_contract::client::transfer_v1::{
    TransferCallBuilder, TransferCallInput, TransferCallOutput,
};
use darkfi_money_contract::client::OwnCoin;
use darkfi_money_contract::model::{CoinAttributes, TokenId, DARK_TOKEN_ID};
use darkfi_money_contract::{
    MoneyFunction, MONEY_CONTRACT_ZKAS_BURN_NS_V1, MONEY_CONTRACT_ZKAS_MINT_NS_V1,
};
use darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID;
use darkfi_sdk::crypto::{BaseBlind, Blind, FuncId, PublicKey};
use darkfi_sdk::pasta::group::ff::Field;
use darkfi_sdk::pasta::pallas;
use darkfi_sdk::tx::ContractCall;
use darkfi_serial::AsyncEncodable;
use drk::Drk;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;

use crate::transactions::SCHEDULE_TRANSFER_FEE_ATOMIC;

/// Most coins one transfer spends. Each one adds a proof, and the fixed fee
/// pays for about 110 of them.
const MAX_COINS: usize = 100;

/// One payment, to an address or into a DAO treasury.
pub(crate) struct Payment {
    pub recipient: PublicKey,
    pub amount: u64,
    pub token: TokenId,
    /// Contract that guards the paid coin, with its data.
    pub spend_hook: Option<FuncId>,
    pub user_data: Option<pallas::Base>,
    /// Random blind of the paid coin.
    pub blind: BaseBlind,
    /// Goes into the recipient's encrypted note.
    pub memo: Vec<u8>,
}

impl Payment {
    /// The coin that this payment creates.
    pub(crate) fn coin(&self) -> CoinAttributes {
        CoinAttributes {
            public_key: self.recipient,
            value: self.amount,
            token_id: self.token,
            spend_hook: self.spend_hook.unwrap_or(FuncId::none()),
            user_data: self.user_data.unwrap_or(pallas::Base::ZERO),
            blind: self.blind,
        }
    }
}

/// Coins worth at least `target`: the first ones of `coins`, or the largest
/// when the first ones are too many.
fn pick_coins(coins: &[OwnCoin], target: u64) -> Result<Vec<OwnCoin>, String> {
    let worth =
        |coins: &[OwnCoin]| -> u128 { coins.iter().map(|c| u128::from(c.note.value)).sum() };
    let shortest = |coins: &[OwnCoin]| {
        (1..=coins.len().min(MAX_COINS))
            .find(|n| worth(&coins[..*n]) >= u128::from(target))
            .map(|n| coins[..n].to_vec())
    };
    if worth(coins) < u128::from(target) {
        return Err("not enough balance for the amount and the network fee".into());
    }
    if let Some(picked) = shortest(coins) {
        return Ok(picked);
    }
    let mut largest_first = coins.to_vec();
    largest_first.sort_by_key(|c| std::cmp::Reverse(c.note.value));
    shortest(&largest_first).ok_or_else(|| {
        format!(
            "this amount needs more than {MAX_COINS} coins. Send a smaller amount to your own \
             address first, which merges them"
        )
    })
}

/// Build and sign `payment` with its fee.
pub(crate) async fn build(drk: &Drk, payment: Payment) -> Result<Transaction, String> {
    let fee = SCHEDULE_TRANSFER_FEE_ATOMIC as u64;
    let coins = drk
        .spendable_token_coins(&payment.token)
        .await
        .map_err(|e| format!("coins: {e}"))?;
    let pays_fee = payment.token == *DARK_TOKEN_ID;
    let target = payment
        .amount
        .checked_add(if pays_fee { fee } else { 0 })
        .ok_or("amount is too large")?;
    let picked = pick_coins(&coins, target)?;
    let call = transfer_call(drk, &payment, picked).await?;
    let mut builder = TransactionBuilder::new(call, vec![]).map_err(|e| e.to_string())?;
    if let Err(e) = drk.append_fee_call(&mut builder).await {
        let drk_coins = drk
            .spendable_token_coins(&DARK_TOKEN_ID)
            .await
            .unwrap_or_default();
        return Err(if pick_coins(&drk_coins, fee).is_ok_and(|c| c.len() > 1) {
            "no single DRK coin covers the network fee. Send your DRK to your own address once, \
             which merges the coins"
                .into()
        } else {
            e.to_string()
        });
    }
    builder.build_signed().map_err(|e| e.to_string())
}

/// `Money::TransferV1` that spends `coins`: the payment and the change.
async fn transfer_call(
    drk: &Drk,
    payment: &Payment,
    coins: Vec<OwnCoin>,
) -> Result<ContractCallLeaf, String> {
    let own_key = PublicKey::from_secret(drk.default_secret().await.map_err(|e| e.to_string())?);
    let tree = drk.get_money_tree().await.map_err(|e| e.to_string())?;
    let total: u64 = coins
        .iter()
        .try_fold(0u64, |acc, c| acc.checked_add(c.note.value))
        .ok_or_else(|| "total input value overflows u64".to_string())?;
    let inputs = coins
        .into_iter()
        .map(|coin| {
            let merkle_path = tree.witness(coin.leaf_position, 0).map_err(|_| {
                "a coin is missing from the wallet's Merkle tree. Rescan the wallet"
            })?;
            Ok(TransferCallInput {
                coin,
                merkle_path,
                user_data_blind: Blind::random(&mut OsRng),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    let mut outputs = vec![(payment.coin(), payment.memo.clone())];
    if total > payment.amount {
        let change = TransferCallOutput {
            public_key: own_key,
            value: total - payment.amount,
            token_id: payment.token,
            spend_hook: FuncId::none(),
            user_data: pallas::Base::ZERO,
            blind: Blind::random(&mut OsRng),
        };
        outputs.push((change, vec![]));
    }
    // The order must not tell which output is the change.
    outputs.shuffle(&mut OsRng);
    let (outputs, output_memos) = outputs.into_iter().unzip();

    let bins = drk
        .lookup_zkas(&MONEY_CONTRACT_ID)
        .await
        .map_err(|e| format!("proof circuits: {e}"))?;
    let circuit = |namespace: &str| -> Result<(ZkBinary, ProvingKey), String> {
        let (_, bincode) = bins
            .iter()
            .find(|(name, _)| name == namespace)
            .ok_or_else(|| format!("{namespace} circuit not found"))?;
        let zkbin = ZkBinary::decode(bincode, false).map_err(|e| e.to_string())?;
        let witnesses = empty_witnesses(&zkbin).map_err(|e| e.to_string())?;
        let key = ProvingKey::build(zkbin.k, &ZkCircuit::new(witnesses, &zkbin));
        Ok((zkbin, key))
    };
    let (mint_zkbin, mint_pk) = circuit(MONEY_CONTRACT_ZKAS_MINT_NS_V1)?;
    let (burn_zkbin, burn_pk) = circuit(MONEY_CONTRACT_ZKAS_BURN_NS_V1)?;

    let (params, secrets) = TransferCallBuilder {
        clear_inputs: vec![],
        inputs,
        outputs,
        mint_zkbin,
        mint_pk,
        burn_zkbin,
        burn_pk,
        output_memos,
    }
    .build()
    .map_err(|e| e.to_string())?;

    let mut data = vec![MoneyFunction::TransferV1 as u8];
    params
        .encode_async(&mut data)
        .await
        .map_err(|e| e.to_string())?;
    Ok(ContractCallLeaf::new(
        ContractCall {
            contract_id: *MONEY_CONTRACT_ID,
            data,
        },
        secrets.proofs,
        secrets.signature_secrets,
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use darkfi_money_contract::client::MoneyNote;
    use darkfi_money_contract::model::MoneyTransferParamsV1;
    use darkfi_money_contract::MONEY_CONTRACT_ZKAS_FEE_NS_V1;
    use darkfi_sdk::crypto::{MerkleNode, SecretKey};
    use darkfi_serial::{deserialize, serialize};

    const FEE: u64 = SCHEDULE_TRANSFER_FEE_ATOMIC as u64;

    fn coins(values: &[u64]) -> Vec<OwnCoin> {
        values
            .iter()
            .enumerate()
            .map(|(i, value)| OwnCoin {
                coin: pallas::Base::from(i as u64 + 1).into(),
                note: MoneyNote {
                    value: *value,
                    token_id: *DARK_TOKEN_ID,
                    spend_hook: FuncId::none(),
                    user_data: pallas::Base::ZERO,
                    coin_blind: Blind::random(&mut OsRng),
                    value_blind: Blind::random(&mut OsRng),
                    token_blind: Blind::random(&mut OsRng),
                    memo: vec![],
                },
                secret: SecretKey::random(&mut OsRng),
                leaf_position: (i as u64).into(),
            })
            .collect()
    }

    /// Bincode of a money circuit, compiled from its source.
    pub(crate) fn bincode(file: &str) -> Vec<u8> {
        use darkfi::zkas::{Analyzer, Compiler, Lexer, Parser};
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../third_party/darkfi/src/contract/money/proof")
            .join(file);
        let source = std::fs::read_to_string(path).unwrap();
        let tokens = Lexer::new(file, source.chars()).lex().unwrap();
        let (namespace, k, constants, witnesses, statements) =
            Parser::new(file, source.chars(), tokens).parse().unwrap();
        let mut checked = Analyzer::new(file, source.chars(), constants, witnesses, statements);
        checked.analyze_types().unwrap();
        Compiler::new(
            file,
            source.chars(),
            namespace,
            k,
            checked.constants,
            checked.witnesses,
            checked.statements,
            checked.literals,
            false,
        )
        .compile()
        .unwrap()
    }

    /// A wallet that owns `values` in DRK, one coin each.
    pub(crate) async fn wallet_with(dir: &std::path::Path, values: &[u64]) -> Drk {
        use drk::money::*;
        let ex = crate::try_shared_executor().unwrap();
        let drk = Drk::new(
            darkfi_sdk::crypto::keypair::Network::Testnet,
            dir.join("cache").to_string_lossy().into_owned(),
            dir.join("wallet.db").to_string_lossy().into_owned(),
            "test-pass".to_string(),
            None,
            &ex,
            false,
        )
        .await
        .unwrap();
        drk.initialize_wallet().await.unwrap();
        drk.initialize_money(&mut Vec::new()).await.unwrap();
        drk.money_keygen(&mut Vec::new()).await.unwrap();
        drk.set_default_address(1).await.unwrap();
        let secret = drk.default_secret().await.unwrap();
        let mut tree = drk.get_money_tree().await.unwrap();
        for mut owned in coins(values) {
            let note = &owned.note;
            owned.secret = secret;
            owned.coin = TransferCallOutput {
                public_key: PublicKey::from_secret(secret),
                value: note.value,
                token_id: note.token_id,
                spend_hook: note.spend_hook,
                user_data: note.user_data,
                blind: note.coin_blind,
            }
            .to_coin();
            tree.append(MerkleNode::from(owned.coin.inner()));
            owned.leaf_position = tree.mark().unwrap();
            let insert = format!(
                "INSERT INTO {} VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, 0, NULL, '-');",
                *MONEY_COINS_TABLE
            );
            let row: Vec<drk::walletdb::Value> = vec![
                owned.coin.to_bytes().to_vec().into(),
                serialize(&note.value).into(),
                serialize(&note.token_id).into(),
                serialize(&note.spend_hook).into(),
                serialize(&note.user_data).into(),
                serialize(&note.coin_blind).into(),
                serialize(&note.value_blind).into(),
                serialize(&note.token_blind).into(),
                serialize(&secret).into(),
                serialize(&owned.leaf_position).into(),
                serialize(&note.memo).into(),
            ];
            drk.wallet.exec_sql(&insert, row).await.unwrap();
        }
        drk.cache
            .insert_merkle_trees(&[(KVDB_MERKLE_TREES_MONEY, &tree)])
            .unwrap();
        drk
    }

    fn values(picked: &[OwnCoin]) -> Vec<u64> {
        picked.iter().map(|c| c.note.value).collect()
    }

    /// drk picked only the first coin here, and then found nothing to pay the
    /// fee with.
    #[test]
    fn a_payment_picks_enough_coins_for_its_fee() {
        let owned = coins(&[100_000_000, 5_000_000, 5_000_000]);
        let picked = pick_coins(&owned, 100_000_000 + FEE).unwrap();
        assert_eq!(values(&picked), [100_000_000, 5_000_000, 5_000_000]);
        // Sending everything leaves exactly the fee as change.
        let all = 110_000_000 - FEE;
        assert_eq!(pick_coins(&owned, all + FEE).unwrap().len(), 3);
        assert!(pick_coins(&owned, all + FEE + 1).is_err());
    }

    /// The whole payment, with its proofs: no coin is left over, and the
    /// change is just enough for the fee.
    #[test]
    fn a_wallet_can_send_everything_from_uneven_coins() {
        let dir = std::env::temp_dir().join(format!("nh-transfer-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let circuits = crate::zkas_cache::global_zkas_cache();
        for (namespace, file) in [
            (MONEY_CONTRACT_ZKAS_MINT_NS_V1, "mint_v1.zk"),
            (MONEY_CONTRACT_ZKAS_BURN_NS_V1, "burn_v1.zk"),
            (MONEY_CONTRACT_ZKAS_FEE_NS_V1, "fee_v1.zk"),
        ] {
            circuits.insert_bincode(&MONEY_CONTRACT_ID.to_string(), namespace, bincode(file));
        }
        drk::rpc::set_zkas_lookup_fallback(Some(crate::transactions::zkas_lookup_fallback));
        let recipient = SecretKey::random(&mut OsRng);
        let amount = 105_000_000 - FEE;
        let tx = smol::block_on(async {
            let drk = wallet_with(&dir, &[100_000_000, 5_000_000]).await;
            let payment = Payment {
                recipient: PublicKey::from_secret(recipient),
                amount,
                token: *DARK_TOKEN_ID,
                spend_hook: None,
                user_data: None,
                blind: Blind::random(&mut OsRng),
                memo: b"rent".to_vec(),
            };
            build(&drk, payment).await.unwrap()
        });
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(tx.calls.len(), 2);
        let transfer: MoneyTransferParamsV1 = deserialize(&tx.calls[0].data.data[1..]).unwrap();
        assert_eq!(transfer.inputs.len(), 2);
        assert_eq!(transfer.outputs.iter().filter(|o| o.tx_local).count(), 1);
        let paid: MoneyNote = transfer
            .outputs
            .iter()
            .find_map(|o| o.note.decrypt(&recipient).ok())
            .unwrap();
        assert_eq!((paid.value, paid.memo.as_slice()), (amount, &b"rent"[..]));
        assert!(tx.calls[1].data.is_money_fee());
        let fee: u64 = deserialize(&tx.calls[1].data.data[1..9]).unwrap();
        assert_eq!(fee, FEE);
    }

    /// A coin learned from a payment notice has zero value_blind and token_blind.
    /// DarkFi spending creates fresh output blinds, so it spends like any other coin.
    #[test]
    fn a_coin_from_a_payment_notice_can_be_spent() {
        let dir = std::env::temp_dir().join(format!("nh-notice-spend-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let circuits = crate::zkas_cache::global_zkas_cache();
        for (namespace, file) in [
            (MONEY_CONTRACT_ZKAS_MINT_NS_V1, "mint_v1.zk"),
            (MONEY_CONTRACT_ZKAS_BURN_NS_V1, "burn_v1.zk"),
            (MONEY_CONTRACT_ZKAS_FEE_NS_V1, "fee_v1.zk"),
        ] {
            circuits.insert_bincode(&MONEY_CONTRACT_ID.to_string(), namespace, bincode(file));
        }
        drk::rpc::set_zkas_lookup_fallback(Some(crate::transactions::zkas_lookup_fallback));
        let recipient = SecretKey::random(&mut OsRng);
        let amount = 50_000_000u64;
        let (expected_nf, tx) = smol::block_on(async {
            use darkfi_sdk::pasta::group::ff::PrimeField;
            use drk::money::*;
            let ex = crate::try_shared_executor().unwrap();
            let drk = Drk::new(
                darkfi_sdk::crypto::keypair::Network::Testnet,
                dir.join("cache").to_string_lossy().into_owned(),
                dir.join("wallet.db").to_string_lossy().into_owned(),
                "test-pass".to_string(),
                None,
                &ex,
                false,
            )
            .await
            .unwrap();
            drk.initialize_wallet().await.unwrap();
            drk.initialize_money(&mut Vec::new()).await.unwrap();
            drk.money_keygen(&mut Vec::new()).await.unwrap();
            drk.set_default_address(1).await.unwrap();
            let secret = drk.default_secret().await.unwrap();
            let notice = blackhawk_chat_frames::PaymentNotice {
                network: 1,
                tx_hash: [0; 32],
                hint_height: 1,
                recipient: PublicKey::from_secret(secret).to_bytes(),
                value: 100_000_000,
                token_id: DARK_TOKEN_ID.to_bytes(),
                coin_blind: Blind::<pallas::Base>::random(&mut OsRng).inner().to_repr(),
            };
            let attrs = crate::payment_notice::coin_of(&notice).unwrap();
            let coin = attrs.to_coin();
            let note = MoneyNote {
                value: attrs.value,
                token_id: attrs.token_id,
                spend_hook: attrs.spend_hook,
                user_data: attrs.user_data,
                coin_blind: attrs.blind,
                value_blind: Blind(pallas::Scalar::ZERO),
                token_blind: Blind(pallas::Base::ZERO),
                memo: Vec::new(),
            };
            let mut tree = drk.get_money_tree().await.unwrap();
            tree.append(MerkleNode::from(coin.inner()));
            let leaf_position = tree.mark().unwrap();
            let own = OwnCoin {
                coin,
                note: note.clone(),
                secret,
                leaf_position,
            };
            let insert = format!(
                "INSERT INTO {} VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, 0, NULL, '-');",
                *MONEY_COINS_TABLE
            );
            let row: Vec<drk::walletdb::Value> = vec![
                coin.to_bytes().to_vec().into(),
                serialize(&note.value).into(),
                serialize(&note.token_id).into(),
                serialize(&note.spend_hook).into(),
                serialize(&note.user_data).into(),
                serialize(&note.coin_blind).into(),
                serialize(&note.value_blind).into(),
                serialize(&note.token_blind).into(),
                serialize(&secret).into(),
                serialize(&leaf_position).into(),
                serialize(&note.memo).into(),
            ];
            drk.wallet.exec_sql(&insert, row).await.unwrap();
            drk.cache
                .insert_merkle_trees(&[(KVDB_MERKLE_TREES_MONEY, &tree)])
                .unwrap();

            let payment = Payment {
                recipient: PublicKey::from_secret(recipient),
                amount,
                token: *DARK_TOKEN_ID,
                spend_hook: None,
                user_data: None,
                blind: Blind::random(&mut OsRng),
                memo: Vec::new(),
            };
            (own.nullifier(), build(&drk, payment).await.unwrap())
        });
        let _ = std::fs::remove_dir_all(&dir);

        let transfer: MoneyTransferParamsV1 = deserialize(&tx.calls[0].data.data[1..]).unwrap();
        assert_eq!(transfer.inputs.len(), 1);
        assert_eq!(transfer.inputs[0].nullifier, expected_nf);
    }

    #[test]
    fn the_first_coins_are_offered_first() {
        let owned = coins(&[3, 9, 5]);
        assert_eq!(values(&pick_coins(&owned, 3).unwrap()), [3]);
        assert_eq!(values(&pick_coins(&owned, 4).unwrap()), [3, 9]);
        assert!(pick_coins(&[], 1).is_err());
    }

    #[test]
    fn many_small_coins_give_way_to_the_largest() {
        let mut worth = vec![1; MAX_COINS];
        worth.extend([500, 700]);
        let owned = coins(&worth);
        assert_eq!(values(&pick_coins(&owned, 1_000).unwrap()), [700, 500]);
        let dust = coins(&vec![1; MAX_COINS + 1]);
        assert_eq!(
            pick_coins(&dust, MAX_COINS as u64).unwrap().len(),
            MAX_COINS
        );
        let err = pick_coins(&dust, MAX_COINS as u64 + 1).unwrap_err();
        assert!(err.contains("your own address"), "{err}");
    }
}
