// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Publishing (data model chunk D5): what reaches a communicator's devices.
//!
//! | Module | What it provides |
//! | --- | --- |
//! | [`payload`] | [`PublishPayload`], the plaintext of a publish envelope, with [`MediaRecord`] and [`SummaryItem`] |
//! | [`compress`] | zstd for the published state, with the decompression bound and item budget every receiver applies |
//! | [`vocab_state`] | [`VocabularyState`], the published vocabulary state, and its projection from the draft |

pub mod compress;
pub mod payload;
pub mod vocab_state;

pub use compress::{MAX_STATE_BYTES, STATE_MAX_ITEMS};
pub use payload::{
    MediaRecord, PathKey, PublishGroup, PublishPayload, SummaryChange, SummaryItem, SummaryItemType,
};
pub use vocab_state::VocabularyState;
