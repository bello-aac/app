// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the server keeps about each space to check appends and uploads:
//! the log head, the current epoch and its commitment, the access list and
//! the proposals. None of it is user content. The types are `bello-log`'s,
//! shared with clients, which rebuild the same state as their server view.

pub use bello_log::state::*;
