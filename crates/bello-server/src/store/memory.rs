// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! In-memory store, for tests.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, MutexGuard};

use sha2::{Digest, Sha256};

use super::{
    MailboxInfo, MediaStatus, NewEnvelope, PurgePolicy, Store, StoreError, StoreResult,
    StoredEntry, StoredEnvelope,
};
use crate::state::SpaceState;
use crate::wire::{DeviceId, DocumentId, Hash32, SpaceId};

struct Blob {
    total: u64,
    data: Vec<u8>,
    complete: bool,
    updated_at: u64,
}

struct StoredEnv {
    document: DocumentId,
    sender: DeviceId,
    device_seq: u64,
    envelope: StoredEnvelope,
}

#[derive(Default)]
struct Space {
    state: Option<SpaceState>,
    log: Vec<StoredEntry>,
    envelopes: Vec<StoredEnv>,
    media: HashMap<Hash32, Blob>,
    push: HashMap<DeviceId, (u64, Vec<u8>)>,
}

impl Space {
    fn bytes_used(&self) -> u64 {
        self.log.iter().map(StoredEntry::size).sum::<u64>()
            + self
                .envelopes
                .iter()
                .map(|e| e.envelope.bytes.len() as u64)
                .sum::<u64>()
            + self
                .media
                .values()
                .map(|b| b.data.len() as u64)
                .sum::<u64>()
    }
}

struct Mailbox {
    info: MailboxInfo,
    slots: BTreeMap<u64, Vec<u8>>,
}

#[derive(Default)]
struct Inner {
    spaces: HashMap<SpaceId, Space>,
    mailboxes: HashMap<[u8; 16], Mailbox>,
    nameplates: HashMap<u64, ([u8; 16], u64)>,
}

/// A store that keeps everything in memory. For tests only: nothing
/// survives a restart.
#[derive(Default)]
pub struct MemoryStore(Mutex<Inner>);

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> StoreResult<MutexGuard<'_, Inner>> {
        self.0
            .lock()
            .map_err(|_| StoreError::Backend("lock poisoned".into()))
    }
}

fn missing() -> StoreError {
    StoreError::Backend("no such space".into())
}

impl Store for MemoryStore {
    fn create_space(
        &self,
        space: &SpaceId,
        genesis: &StoredEntry,
        state: &SpaceState,
    ) -> StoreResult<()> {
        let mut g = self.lock()?;
        if g.spaces.contains_key(space) {
            return Err(StoreError::Exists);
        }
        g.spaces.insert(
            *space,
            Space {
                state: Some(state.clone()),
                log: vec![genesis.clone()],
                ..Space::default()
            },
        );
        Ok(())
    }

    fn space_state(&self, space: &SpaceId) -> StoreResult<Option<SpaceState>> {
        Ok(self.lock()?.spaces.get(space).and_then(|s| s.state.clone()))
    }

    fn append_entry(
        &self,
        space: &SpaceId,
        entry: &StoredEntry,
        state: &SpaceState,
    ) -> StoreResult<()> {
        let mut g = self.lock()?;
        let s = g.spaces.get_mut(space).ok_or_else(missing)?;
        if Some(entry.seq) != s.log.last().map(|e| e.seq + 1) {
            return Err(StoreError::Conflict);
        }
        s.log.push(entry.clone());
        s.state = Some(state.clone());
        Ok(())
    }

    fn entries(
        &self,
        space: &SpaceId,
        from_seq: u64,
        limit: usize,
    ) -> StoreResult<Vec<StoredEntry>> {
        let g = self.lock()?;
        Ok(g.spaces.get(space).map_or_else(Vec::new, |s| {
            s.log
                .iter()
                .filter(|e| e.seq >= from_seq)
                .take(limit)
                .cloned()
                .collect()
        }))
    }

    fn max_device_seq(&self, space: &SpaceId, device: &DeviceId) -> StoreResult<u64> {
        let g = self.lock()?;
        Ok(g.spaces.get(space).map_or(0, |s| {
            s.envelopes
                .iter()
                .filter(|e| e.sender == *device)
                .map(|e| e.device_seq)
                .max()
                .unwrap_or(0)
        }))
    }

    fn put_envelope(&self, space: &SpaceId, env: &NewEnvelope<'_>) -> StoreResult<u64> {
        let mut g = self.lock()?;
        let s = g.spaces.get_mut(space).ok_or_else(missing)?;
        let cursor = s.envelopes.last().map_or(1, |e| e.envelope.cursor + 1);
        s.envelopes.push(StoredEnv {
            document: env.document_id,
            sender: env.sender,
            device_seq: env.device_seq,
            envelope: StoredEnvelope {
                cursor,
                received_at: env.received_at,
                bytes: env.bytes.to_vec(),
            },
        });
        Ok(cursor)
    }

    fn envelopes(
        &self,
        space: &SpaceId,
        document: &DocumentId,
        after: u64,
        limit: usize,
    ) -> StoreResult<Vec<StoredEnvelope>> {
        let g = self.lock()?;
        Ok(g.spaces.get(space).map_or_else(Vec::new, |s| {
            s.envelopes
                .iter()
                .filter(|e| e.document == *document && e.envelope.cursor > after)
                .take(limit)
                .map(|e| e.envelope.clone())
                .collect()
        }))
    }

    fn documents(&self, space: &SpaceId, after: u64) -> StoreResult<(Vec<(DocumentId, u64)>, u64)> {
        let g = self.lock()?;
        let Some(s) = g.spaces.get(space) else {
            return Ok((Vec::new(), 0));
        };
        let mut latest: BTreeMap<DocumentId, u64> = BTreeMap::new();
        for e in s.envelopes.iter().filter(|e| e.envelope.cursor > after) {
            latest.insert(e.document, e.envelope.cursor);
        }
        let last = s.envelopes.last().map_or(0, |e| e.envelope.cursor);
        Ok((latest.into_iter().collect(), last))
    }

    fn latest_cursor(&self, space: &SpaceId) -> StoreResult<u64> {
        let g = self.lock()?;
        Ok(g.spaces
            .get(space)
            .and_then(|s| s.envelopes.last())
            .map_or(0, |e| e.envelope.cursor))
    }

    fn bytes_used(&self, space: &SpaceId) -> StoreResult<u64> {
        Ok(self.lock()?.spaces.get(space).map_or(0, Space::bytes_used))
    }

    fn media_status(&self, space: &SpaceId, address: &Hash32) -> StoreResult<Option<MediaStatus>> {
        let g = self.lock()?;
        Ok(g.spaces
            .get(space)
            .and_then(|s| s.media.get(address))
            .map(|b| MediaStatus {
                total: b.total,
                received: b.data.len() as u64,
                complete: b.complete,
            }))
    }

    fn media_start(
        &self,
        space: &SpaceId,
        address: &Hash32,
        total: u64,
        now: u64,
    ) -> StoreResult<()> {
        let mut g = self.lock()?;
        let s = g.spaces.get_mut(space).ok_or_else(missing)?;
        s.media.insert(
            *address,
            Blob {
                total,
                data: Vec::new(),
                complete: false,
                updated_at: now,
            },
        );
        Ok(())
    }

    fn media_append(
        &self,
        space: &SpaceId,
        address: &Hash32,
        bytes: &[u8],
        now: u64,
    ) -> StoreResult<()> {
        let mut g = self.lock()?;
        let blob = g
            .spaces
            .get_mut(space)
            .and_then(|s| s.media.get_mut(address))
            .ok_or_else(|| StoreError::Backend("no such upload".into()))?;
        blob.data.extend_from_slice(bytes);
        blob.updated_at = now;
        Ok(())
    }

    fn media_hash(&self, space: &SpaceId, address: &Hash32) -> StoreResult<Hash32> {
        let g = self.lock()?;
        let blob = g
            .spaces
            .get(space)
            .and_then(|s| s.media.get(address))
            .ok_or_else(|| StoreError::Backend("no such upload".into()))?;
        Ok(Sha256::digest(&blob.data).into())
    }

    fn media_complete(&self, space: &SpaceId, address: &Hash32) -> StoreResult<()> {
        let mut g = self.lock()?;
        if let Some(b) = g
            .spaces
            .get_mut(space)
            .and_then(|s| s.media.get_mut(address))
        {
            b.complete = true;
        }
        Ok(())
    }

    fn media_discard(&self, space: &SpaceId, address: &Hash32) -> StoreResult<()> {
        let mut g = self.lock()?;
        if let Some(s) = g.spaces.get_mut(space) {
            s.media.remove(address);
        }
        Ok(())
    }

    fn media_read(
        &self,
        space: &SpaceId,
        address: &Hash32,
        offset: u64,
        len: u64,
    ) -> StoreResult<Vec<u8>> {
        let g = self.lock()?;
        let blob = g
            .spaces
            .get(space)
            .and_then(|s| s.media.get(address))
            .filter(|b| b.complete)
            .ok_or_else(|| StoreError::Backend("no such blob".into()))?;
        let start = (offset as usize).min(blob.data.len());
        let end = start.saturating_add(len as usize).min(blob.data.len());
        Ok(blob.data[start..end].to_vec())
    }

    fn set_push_token(
        &self,
        space: &SpaceId,
        device: &DeviceId,
        platform: u64,
        token: Option<&[u8]>,
    ) -> StoreResult<()> {
        let mut g = self.lock()?;
        let s = g.spaces.get_mut(space).ok_or_else(missing)?;
        match token {
            Some(t) => {
                s.push.insert(*device, (platform, t.to_vec()));
            }
            None => {
                s.push.remove(device);
            }
        }
        Ok(())
    }

    fn mailbox_create(&self, id: &[u8; 16], purpose: u64, expires_at: u64) -> StoreResult<()> {
        let mut g = self.lock()?;
        if g.mailboxes.contains_key(id) {
            return Err(StoreError::Exists);
        }
        g.mailboxes.insert(
            *id,
            Mailbox {
                info: MailboxInfo {
                    purpose,
                    expires_at,
                    closed: false,
                },
                slots: BTreeMap::new(),
            },
        );
        Ok(())
    }

    fn mailbox(&self, id: &[u8; 16]) -> StoreResult<Option<MailboxInfo>> {
        Ok(self.lock()?.mailboxes.get(id).map(|m| m.info))
    }

    fn mailbox_post(&self, id: &[u8; 16], slot: u64, bytes: &[u8]) -> StoreResult<()> {
        let mut g = self.lock()?;
        let m = g
            .mailboxes
            .get_mut(id)
            .ok_or_else(|| StoreError::Backend("no such mailbox".into()))?;
        if m.slots.contains_key(&slot) {
            return Err(StoreError::Exists);
        }
        m.slots.insert(slot, bytes.to_vec());
        Ok(())
    }

    fn mailbox_fetch(&self, id: &[u8; 16], slot: u64) -> StoreResult<Option<Vec<u8>>> {
        let g = self.lock()?;
        Ok(g.mailboxes
            .get(id)
            .and_then(|m| m.slots.get(&slot))
            .cloned())
    }

    fn mailbox_close(&self, id: &[u8; 16]) -> StoreResult<()> {
        let mut g = self.lock()?;
        if let Some(m) = g.mailboxes.get_mut(id) {
            m.slots.clear();
            m.info.closed = true;
        }
        Ok(())
    }

    fn nameplate_insert(
        &self,
        number: u64,
        mailbox: &[u8; 16],
        expires_at: u64,
    ) -> StoreResult<()> {
        let mut g = self.lock()?;
        if g.nameplates.contains_key(&number) {
            return Err(StoreError::Exists);
        }
        g.nameplates.insert(number, (*mailbox, expires_at));
        Ok(())
    }

    fn nameplate_take(&self, number: u64) -> StoreResult<Option<([u8; 16], u64)>> {
        Ok(self.lock()?.nameplates.remove(&number))
    }

    fn nameplate_count(&self) -> StoreResult<u64> {
        Ok(self.lock()?.nameplates.len() as u64)
    }

    fn has_document(&self, space: &SpaceId, document: &DocumentId) -> StoreResult<bool> {
        let g = self.lock()?;
        Ok(g.spaces
            .get(space)
            .is_some_and(|s| s.envelopes.iter().any(|e| e.document == *document)))
    }

    fn document_count(&self, space: &SpaceId) -> StoreResult<u64> {
        let g = self.lock()?;
        Ok(g.spaces.get(space).map_or(0, |s| {
            s.envelopes
                .iter()
                .map(|e| e.document)
                .collect::<std::collections::HashSet<_>>()
                .len() as u64
        }))
    }

    fn mailbox_usage(&self) -> StoreResult<(u64, u64)> {
        let g = self.lock()?;
        let open = g.mailboxes.values().filter(|m| !m.info.closed).count() as u64;
        let bytes = g
            .mailboxes
            .values()
            .flat_map(|m| m.slots.values())
            .map(|b| b.len() as u64)
            .sum();
        Ok((open, bytes))
    }

    fn purge(&self, p: PurgePolicy) -> StoreResult<()> {
        let mut g = self.lock()?;
        g.mailboxes.retain(|_, m| m.info.expires_at > p.now);
        g.nameplates.retain(|_, (_, exp)| *exp > p.now);
        g.spaces.retain(|_, s| {
            !s.state
                .as_ref()
                .and_then(|st| st.deleted_at)
                .is_some_and(|d| d <= p.deleted_before)
        });
        for s in g.spaces.values_mut() {
            s.media
                .retain(|_, b| b.complete || b.updated_at > p.stale_uploads_before);
        }
        Ok(())
    }
}
