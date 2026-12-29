// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{err, SamlError};
use crate::token_cache::SlotHasher;

/// Remembers which assertions have been accepted, by an HMAC of the
/// assertion id (under a key generated for the cache and held only in
/// memory), never the id itself.
pub struct MemoryReplayCache {
    entries: Mutex<HashMap<String, i64>>,
    max: usize,
    slots: SlotHasher,
}

impl MemoryReplayCache {
    pub fn new(max_entries: usize) -> Self {
        Self { entries: Mutex::new(HashMap::new()), max: if max_entries == 0 { 10_000 } else { max_entries }, slots: SlotHasher::new("saml2-sp/replay") }
    }

    /// Reports whether `assertion_id` was already accepted and still live.
    pub fn check_and_record(&self, assertion_id: &str, expires_at_ms: i64) -> Result<bool, SamlError> {
        let now = now_ms();
        let slot = self.slots.slot("assertion", assertion_id);
        let mut entries = self.entries.lock().expect("replay");
        if let Some(until) = entries.get(&slot) {
            if *until > now {
                return Ok(true);
            }
        }
        if entries.len() >= self.max {
            entries.retain(|_, until| *until > now);
            if entries.len() >= self.max {
                return Err(err("replay", format!("the replay cache holds {} live assertions and cannot record another", self.max)));
            }
        }
        entries.insert(slot, expires_at_ms);
        Ok(false)
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}
