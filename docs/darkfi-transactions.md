# How a DarkFi transaction works

For anyone who builds on Blackhawk and knows Ethereum. The rules come from the DarkFi source at the commit in `third_party/darkfi`: the contracts in `src/contract`, the `drk` wallet, and the [DarkFi book](https://dark.fi/book).

## Differences from Ethereum

| | Ethereum | DarkFi |
|---|---|---|
| Balance | A number stored for an account | The sum of your unspent coins. Only your wallet can add them up |
| Spending | Subtracts from the balance | Spends whole coins and creates new ones: the payment and your change |
| Who may spend | The account that signed (`msg.sender`) | Whoever proves in zero knowledge that they know the coin's secret. Each input is signed with a one-time key |
| Replay and double spend | Account nonce | A nullifier per coin. A coin's nullifier can appear on chain once |
| Order of your payments | By nonce | None. Payments that spend different coins are independent |
| What others see | Sender, recipient, token, amount, call data | That some coins were spent and some created, the contract functions called, and the fee |
| How a recipient finds a payment | Looks up the address | Tries to decrypt every new coin. Only the recipient's key works |
| Contract call | Runs on every node and can call other contracts | The sender runs it and proves the result. Nodes check the proof |
| Several calls | One entry call, nested calls at run time | A fixed list of calls that all succeed or all fail. No reentrancy |
| Fee | Gas price × gas, also for a failed call | A separate `Money::FeeV1` call. A transaction that fails is not included and costs nothing |
| Speeding up or cancelling | Same nonce, higher fee | Not possible |
| Token | A contract with balances | A token ID derived from the issuer's key. All tokens share the `Money` contract, so they look alike on chain |

## What follows for a wallet

- **Change is not spendable at once.** It is a new coin, and spending it needs a block that contains it. The one exception is an output marked `tx_local`, which the fee call of the same transaction may spend.
- **The fee call spends exactly one coin.** Coins must therefore be picked for the amount and the fee together. `transfer.rs` does that for DRK, so the change pays the fee. For other tokens, DAO calls and token calls, one DRK coin must cover the fee.
- **A proof refers to a state of the coin tree.** If the chain drops the block that state belongs to, the transaction becomes invalid and has to be built again.
- **Coins are reserved before sending.** `broadcast_transfer` releases them only when the network surely did not take the transaction. Otherwise two payments could spend one coin.
- **History is local.** The chain does not say who paid whom, so amounts, recipients and memos of sent payments exist only in the wallet that sent them.

## Fees

DarkFi's fee is the gas of the transaction plus 42,000,000 gas for the fee call, divided by 100. Measured on a local network on 2026-12-23:

| Transaction | Fee in DRK |
|---|---|
| Transfer, 1 coin spent | 0.0055 |
| Each further coin | 0.0004 |
| Transfer, 32 coins spent | 0.0189 |
| Token: issue · freeze · burn | 0.0056 · 0.0049 · 0.0049 |
| DAO: create · propose · vote · pay out | 0.0047 · 0.0057 · 0.0059 · 0.0096 |

A light wallet has no node that can measure the gas, so Blackhawk always pays 0.0542 DRK (`SCHEDULE_TRANSFER_FEE_ATOMIC`). That covers every transaction above and transfers of up to 100 coins, the most one transfer may spend.

## DAO votes

- A vote's weight is the governance tokens the member held unspent when the proposal was created. Tokens received later do not count.
- A vote is encrypted to the DAO's votes key. Whoever has that key can read the weight and choice of each vote, but not who cast it.
- A payout proves that the counted sums meet the quorum and the yes share. The wallet that pays out must have seen every vote.
- Voting time counts in windows of 4 hours. A pay-out before the end needs the early key and the early quorum.
- The payment of a proposal is encrypted to the DAO's proposals key. A member without its plain data can vote but cannot pay it out.
