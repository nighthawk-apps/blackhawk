//! Directory snapshots come from the server. Entries are built from the input
//! because the wire format belongs to the RPC layer.
#![no_main]

use blackhawk_unifomr::*;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static CLUE_PK: OnceLock<Vec<u8>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let valid = CLUE_PK.get_or_init(|| {
        let (_, pk) = clue_keypair_from_wallet(&[1; 32], 1).unwrap();
        serialize_public_key(&pk)
    });
    let Some((&network, rest)) = data.split_first() else {
        return;
    };
    let entries: Vec<DirectoryEntry> = rest
        .chunks(5)
        .take(MAX_DIRECTORY_ENTRIES + 1)
        .map(|c| {
            let at = |i: usize| c.get(i).copied().unwrap_or(0);
            let mut payment_pubkey = [0; 32];
            payment_pubkey[..2].copy_from_slice(&[at(0), at(1)]);
            let mut clue_public_key = valid.clone();
            clue_public_key[usize::from(at(2) >> 4)] ^= at(2) & 1;
            DirectoryEntry {
                payment_pubkey,
                key_version: u64::from(at(3)),
                clue_public_key,
                ownership_proof: vec![0; 64 + usize::from(at(4) >> 7)],
            }
        })
        .collect();
    let id = directory_epoch_id(network, &entries);
    if validate_directory_snapshot(network, &id, &entries).is_ok() {
        assert!(entries.len() <= MAX_DIRECTORY_ENTRIES);
        for e in &entries {
            assert_eq!(find_directory_entry(&entries, &e.payment_pubkey), Some(e));
            assert!(e.key_version > 0);
        }
        let wrong = directory_epoch_id(network.wrapping_add(1), &entries);
        assert!(validate_directory_snapshot(network, &wrong, &entries).is_err());
    }
    let _ = DirectoryMode::from_wire(u32::from(network));
});
