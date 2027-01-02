// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! UniFFI bindings for the Bello AAC core.
//!
//! It started as a proof of the binding path: a function, a record, an
//! object with state and an error type, each called from Swift and Kotlin in
//! CI. [`keys`] adds the first real API: the `KeyWrapper` callback interface
//! that apps implement with platform key storage, and the `DeviceKeyStore`
//! that uses it. The rest of the API follows the data model design.

use std::sync::Mutex;

pub mod keys;

uniffi::setup_scaffolding!();

/// The version of the core library.
#[uniffi::export]
pub fn core_version() -> String {
    bello_core::VERSION.to_string()
}

/// A button's visible label and the text it speaks.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Utterance {
    pub label: String,
    pub spoken: String,
}

/// Errors returned across the binding boundary.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum BelloError {
    #[error("the label must not be empty")]
    EmptyLabel,
}

/// Builds an utterance, speaking the label when no spoken text is given.
#[uniffi::export]
pub fn make_utterance(label: String, spoken: Option<String>) -> Result<Utterance, BelloError> {
    if label.trim().is_empty() {
        return Err(BelloError::EmptyLabel);
    }
    let spoken = spoken.unwrap_or_else(|| label.clone());
    Ok(Utterance { label, spoken })
}

/// A message being built in the message bar.
#[derive(Debug, Default, uniffi::Object)]
pub struct MessageBar {
    words: Mutex<Vec<Utterance>>,
}

#[uniffi::export]
impl MessageBar {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a word to the end of the message.
    pub fn push(&self, word: Utterance) {
        self.lock().push(word);
    }

    /// Removes the last word, if any.
    pub fn backspace(&self) {
        self.lock().pop();
    }

    /// The text that would be spoken now.
    pub fn text(&self) -> String {
        self.lock()
            .iter()
            .map(|word| word.spoken.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl MessageBar {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Utterance>> {
        // A poisoned lock only means another call panicked mid-update; the
        // word list is still valid, so keep going rather than fail to speak.
        self.words
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utterance_defaults_spoken_text_to_label() {
        let word = make_utterance("want".into(), None).unwrap();
        assert_eq!(word.spoken, "want");
    }

    #[test]
    fn empty_label_is_rejected() {
        assert!(matches!(
            make_utterance("  ".into(), None),
            Err(BelloError::EmptyLabel)
        ));
    }

    #[test]
    fn message_bar_builds_and_trims_text() {
        let bar = MessageBar::new();
        bar.push(make_utterance("I".into(), None).unwrap());
        bar.push(make_utterance("want".into(), None).unwrap());
        bar.push(make_utterance("more".into(), None).unwrap());
        bar.backspace();
        assert_eq!(bar.text(), "I want");
    }
}
