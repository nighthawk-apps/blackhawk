//! Height → unix-timestamp index written next to the wallet cache.
//!
//! The wallet database keeps the height of a transaction but not its time.
//! The sync records the time of every block it reads, and
//! `DrkTransactionRecord::timestamp_unix` comes from here. The file lists all
//! blocks, not only those with a transaction of this wallet, so it does not
//! give away when the wallet was used.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

static STORE: LazyLock<Mutex<BlockTimeStore>> = LazyLock::new(|| {
    Mutex::new(BlockTimeStore {
        path: None,
        times: HashMap::new(),
        dirty: 0,
    })
});

struct BlockTimeStore {
    path: Option<PathBuf>,
    times: HashMap<u32, u64>,
    dirty: u32,
}

pub fn set_store_directory(cache_path: &str) {
    let path = Path::new(cache_path).join("block_timestamps.json");
    let mut guard = match STORE.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.path.as_deref() != Some(path.as_path()) {
        guard.times = load_file(&path);
        guard.path = Some(path);
        guard.dirty = 0;
    }
}

pub fn note_block_time(height: u32, timestamp: u64) {
    if timestamp == 0 {
        return;
    }
    let mut guard = match STORE.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.times.get(&height) == Some(&timestamp) {
        return;
    }
    guard.times.insert(height, timestamp);
    guard.dirty = guard.dirty.saturating_add(1);
    if guard.dirty >= 200 {
        flush_locked(&mut guard);
    }
}

/// Unix time of the block at `height`, when the sync has read it.
pub fn block_time(height: u32) -> Option<u64> {
    let guard = match STORE.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.times.get(&height).copied()
}

pub fn flush() {
    let mut guard = match STORE.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    flush_locked(&mut guard);
}

fn flush_locked(store: &mut BlockTimeStore) {
    let Some(path) = store.path.clone() else {
        return;
    };
    if store.dirty == 0 && path.exists() {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut body = String::from("{");
    let mut first = true;
    let mut heights: Vec<u32> = store.times.keys().copied().collect();
    heights.sort_unstable();
    for height in heights {
        let Some(timestamp) = store.times.get(&height) else {
            continue;
        };
        if !first {
            body.push(',');
        }
        first = false;
        body.push_str(&format!("\"{height}\":{timestamp}"));
    }
    body.push('}');
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, body).is_ok() && std::fs::rename(&tmp, &path).is_ok() {
        store.dirty = 0;
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn load_file(path: &Path) -> HashMap<u32, u64> {
    let mut map = HashMap::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return map;
    };
    let trimmed = text.trim().trim_start_matches('{').trim_end_matches('}');
    if trimmed.is_empty() {
        return map;
    }
    for pair in trimmed.split(',') {
        let mut parts = pair.split(':');
        let Some(raw_key) = parts.next() else {
            continue;
        };
        let Some(raw_value) = parts.next() else {
            continue;
        };
        let key = raw_key.trim().trim_matches('"');
        let Ok(height) = key.parse::<u32>() else {
            continue;
        };
        let Ok(timestamp) = raw_value.trim().parse::<u64>() else {
            continue;
        };
        if timestamp > 0 {
            map.insert(height, timestamp);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("nh-block-times-{}", std::process::id()));
        let path = dir.join("block_timestamps.json");
        let times = HashMap::from([(7, 1_766_000_000), (8, 1_766_000_120)]);
        let mut store = BlockTimeStore {
            path: Some(path.clone()),
            times: times.clone(),
            dirty: 2,
        };
        flush_locked(&mut store);
        assert_eq!(store.dirty, 0);
        assert_eq!(load_file(&path), times);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
