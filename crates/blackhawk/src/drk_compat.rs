//! Wallet helpers the old Nighthawk DarkFi fork carried inside `drk`.
//!
//! Upstream `drk` on `breaking-darkfid` has no payment-memo argument on
//! `Drk::transfer` and no SMT-filtered coin selection. Both live here, built
//! only on public `drk` and Money-contract client APIs.

use std::collections::BTreeMap;

use darkfi::{
    tx::{ContractCallLeaf, Transaction, TransactionBuilder},
    util::parse::{decode_base10, encode_base10},
    zk::{proof::ProvingKey, vm::ZkCircuit, vm_heap::empty_witnesses},
    zkas::ZkBinary,
    Error, Result,
};
use darkfi_money_contract::{
    client::{transfer_v1::make_transfer_call, MoneyNote, OwnCoin},
    model::TokenId,
    MoneyFunction, MONEY_CONTRACT_ZKAS_BURN_NS_V1, MONEY_CONTRACT_ZKAS_MINT_NS_V1,
};
use darkfi_sdk::{
    crypto::{
        contract_id::MONEY_CONTRACT_ID,
        note::AeadEncryptedNote,
        smt::{PoseidonFp, EMPTY_NODES_FP},
        FuncId, Keypair, PublicKey,
    },
    pasta::{group::ff::Field, pallas},
    tx::ContractCall,
};
use darkfi_serial::AsyncEncodable;
use drk::{
    cache::{CacheOverlay, CacheSmt, CacheSmtStorage, KVDB_MONEY_SMT_TREE},
    money::BALANCE_BASE10_DECIMALS,
    Drk,
};
use rand::rngs::OsRng;

/// Read-only view of the wallet's Money nullifier SMT.
fn money_nullifier_smt(drk: &Drk) -> Result<CacheSmt> {
    let overlay = CacheOverlay::new(&drk.cache)?;
    let store = CacheSmtStorage::new(overlay, KVDB_MONEY_SMT_TREE);
    Ok(CacheSmt::new(store, PoseidonFp::new(), &EMPTY_NODES_FP))
}

/// The Money contract treats a non-zero nullifier leaf as spent.
fn nullifier_recorded(smt: &CacheSmt, coin: &OwnCoin) -> bool {
    smt.get_leaf(&coin.nullifier().inner()) != pallas::Base::ZERO
}

/// Mark unspent wallet coins spent when their nullifier is already in the
/// Money SMT. A scan can record a spend without matching the in-memory coin;
/// such a coin would make the next transaction fail with `Duplicate nullifier`.
pub(crate) async fn drop_coins_with_recorded_nullifiers(drk: &Drk) -> Result<u32> {
    let smt = money_nullifier_smt(drk)?;
    let mut owncoins_nullifiers = BTreeMap::new();
    let mut nullifiers = Vec::new();
    for (coin, ..) in drk.get_coins(false).await? {
        if !nullifier_recorded(&smt, &coin) {
            continue;
        }
        let nullifier = coin.nullifier();
        owncoins_nullifiers.insert(
            nullifier.to_bytes(),
            (coin.coin.to_bytes(), coin.leaf_position),
        );
        nullifiers.push(nullifier);
    }
    if nullifiers.is_empty() {
        return Ok(0);
    }
    drk.mark_spent_coins(
        None,
        &owncoins_nullifiers,
        &nullifiers,
        &None,
        "nullifier-already-recorded",
    )
    .await?;
    Ok(u32::try_from(nullifiers.len()).unwrap_or(u32::MAX))
}

async fn drop_recorded_best_effort(drk: &Drk) {
    if let Err(e) = drop_coins_with_recorded_nullifiers(drk).await {
        tracing::warn!(
            target: "wallet-tx",
            "could not drop coins whose nullifiers are already recorded: {e}"
        );
    }
}

/// Unspent coins of `token_id` whose nullifier is not in the Money SMT,
/// newest first.
pub(crate) async fn spendable_token_coins(drk: &Drk, token_id: &TokenId) -> Result<Vec<OwnCoin>> {
    drop_recorded_best_effort(drk).await;
    let mut coins = drk.get_token_coins(token_id).await?;
    if !coins.is_empty() {
        let smt = money_nullifier_smt(drk)?;
        coins.retain(|c| !nullifier_recorded(&smt, c));
    }
    coins.sort_by_key(|c| std::cmp::Reverse(c.leaf_position));
    Ok(coins)
}

/// `Drk::transfer` with a payment memo on the recipient's note(s).
///
/// Change notes keep an empty memo. An empty `memo` gives the same notes as
/// upstream `Drk::transfer`. The memo sits in the encrypted note only; the
/// proofs commit to coin, value and token, so the notes are re-encrypted
/// before the transaction is signed.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn transfer(
    drk: &Drk,
    amount: &str,
    token_id: TokenId,
    recipient: PublicKey,
    spend_hook: Option<FuncId>,
    user_data: Option<pallas::Base>,
    half_split: bool,
    memo: Vec<u8>,
) -> Result<Transaction> {
    drop_recorded_best_effort(drk).await;

    let owncoins = drk.get_token_coins(&token_id).await?;
    if owncoins.is_empty() {
        return Err(Error::Custom(format!(
            "Did not find any unspent coins with token ID: {token_id}"
        )));
    }

    let amount = decode_base10(amount, BALANCE_BASE10_DECIMALS, false)?;
    let balance: u64 = owncoins.iter().map(|c| c.note.value).sum();
    if balance < amount {
        return Err(Error::Custom(format!(
            "Not enough balance for token ID: {token_id}, found: {}",
            encode_base10(balance, BALANCE_BASE10_DECIMALS)
        )));
    }

    let keypair = Keypair::new(drk.default_secret().await?);
    let tree = drk.get_money_tree().await?;

    let zkas_bins = drk.lookup_zkas(&MONEY_CONTRACT_ID).await?;
    let Some(mint_zkbin) = zkas_bins
        .iter()
        .find(|x| x.0 == MONEY_CONTRACT_ZKAS_MINT_NS_V1)
    else {
        return Err(Error::Custom("Mint circuit not found".to_string()));
    };
    let Some(burn_zkbin) = zkas_bins
        .iter()
        .find(|x| x.0 == MONEY_CONTRACT_ZKAS_BURN_NS_V1)
    else {
        return Err(Error::Custom("Burn circuit not found".to_string()));
    };
    let mint_zkbin = ZkBinary::decode(&mint_zkbin.1, false)?;
    let burn_zkbin = ZkBinary::decode(&burn_zkbin.1, false)?;
    let mint_circuit = ZkCircuit::new(empty_witnesses(&mint_zkbin)?, &mint_zkbin);
    let burn_circuit = ZkCircuit::new(empty_witnesses(&burn_zkbin)?, &burn_zkbin);
    let mint_pk = ProvingKey::build(mint_zkbin.k, &mint_circuit);
    let burn_pk = ProvingKey::build(burn_zkbin.k, &burn_circuit);

    let (mut params, mut secrets, _) = make_transfer_call(
        keypair, recipient, amount, token_id, owncoins, tree, spend_hook, user_data, mint_zkbin,
        mint_pk, burn_zkbin, burn_pk, half_split,
    )?;

    if !memo.is_empty() {
        attach_recipient_memo(
            &mut params.outputs,
            &mut secrets.output_notes,
            &keypair,
            &recipient,
            &memo,
        )?;
    }

    let mut data = vec![MoneyFunction::TransferV1 as u8];
    params.encode_async(&mut data).await?;
    let call = ContractCall {
        contract_id: *MONEY_CONTRACT_ID,
        data,
    };

    let mut tx_builder = TransactionBuilder::new(
        ContractCallLeaf::new(call, secrets.proofs, secrets.signature_secrets),
        vec![],
    )?;
    drk.append_fee_call(&mut tx_builder).await?;
    tx_builder.build_signed()
}

/// Put `memo` on every output encrypted to `recipient`. Outputs our own key
/// can open are change and stay memo-free, unless we pay ourselves.
fn attach_recipient_memo(
    outputs: &mut [darkfi_money_contract::model::Output],
    notes: &mut [MoneyNote],
    keypair: &Keypair,
    recipient: &PublicKey,
    memo: &[u8],
) -> Result<()> {
    let self_send = keypair.public == *recipient;
    for (output, note) in outputs.iter_mut().zip(notes.iter_mut()) {
        let is_change = !self_send && output.note.decrypt::<MoneyNote>(&keypair.secret).is_ok();
        if is_change {
            continue;
        }
        note.memo = memo.to_vec();
        output.note = AeadEncryptedNote::encrypt(note, recipient, &mut OsRng)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use darkfi_money_contract::model::{Coin, Output};
    use darkfi_sdk::crypto::Blind;

    fn note(value: u64) -> MoneyNote {
        MoneyNote {
            value,
            token_id: TokenId::from(pallas::Base::ONE),
            spend_hook: FuncId::none(),
            user_data: pallas::Base::ZERO,
            coin_blind: Blind::random(&mut OsRng),
            value_blind: Blind::random(&mut OsRng),
            token_blind: Blind::random(&mut OsRng),
            memo: vec![],
        }
    }

    fn output(n: &MoneyNote, to: &PublicKey) -> Output {
        Output {
            value_commit: pallas::Point::default(),
            token_commit: pallas::Base::ZERO,
            coin: Coin::from(pallas::Base::from(n.value)),
            note: AeadEncryptedNote::encrypt(n, to, &mut OsRng).unwrap(),
            tx_local: false,
        }
    }

    #[test]
    fn memo_goes_to_recipient_notes_and_change_stays_empty() {
        let me = Keypair::random(&mut OsRng);
        let them = Keypair::random(&mut OsRng);
        let mut notes = vec![note(7), note(3)];
        let mut outputs = vec![
            output(&notes[0], &them.public),
            output(&notes[1], &me.public),
        ];

        attach_recipient_memo(&mut outputs, &mut notes, &me, &them.public, b"invoice 9").unwrap();

        let paid: MoneyNote = outputs[0].note.decrypt(&them.secret).unwrap();
        assert_eq!(paid.memo, b"invoice 9");
        assert_eq!(paid.value, 7);
        assert_eq!(notes[0].memo, b"invoice 9");
        let change: MoneyNote = outputs[1].note.decrypt(&me.secret).unwrap();
        assert!(change.memo.is_empty());
        assert!(notes[1].memo.is_empty());
    }

    #[test]
    fn self_send_memo_lands_on_every_output() {
        let me = Keypair::random(&mut OsRng);
        let mut notes = vec![note(1), note(2)];
        let mut outputs = vec![output(&notes[0], &me.public), output(&notes[1], &me.public)];
        attach_recipient_memo(&mut outputs, &mut notes, &me, &me.public, b"m").unwrap();
        for o in &outputs {
            let n: MoneyNote = o.note.decrypt(&me.secret).unwrap();
            assert_eq!(n.memo, b"m");
        }
    }
}
