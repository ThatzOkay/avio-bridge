// The accessory identity and the controllers it has paired with. The shapes follow LIVI's
// `identity` and `pairings` modules (https://github.com/f-io/LIVI, GPL-3.0-or-later,
// Copyright 2025-2026 Lasse Heitgres); here they live in memory and the host persists them.
// Based on LIVI by Lasse Heitgres.

use std::{collections::BTreeMap, sync::Mutex};

use crate::crypto::{ed25519_public, random_bytes};

/// The accessory's long-term Ed25519 key and the pairing id the phone knows it by.
#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    pub secret: [u8; 32],
    pub public: [u8; 32],
    pub pairing_id: String,
}

impl Identity {
    pub fn generate() -> Self {
        let secret = random_bytes::<32>();
        let id = random_bytes::<16>();
        let pairing_id = format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7], id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15]
        );
        Self { secret, public: ed25519_public(&secret), pairing_id }
    }
}

/// Long-term public keys of the controllers (phones) that completed pair-setup.
#[derive(Default)]
pub struct Pairings(Mutex<BTreeMap<String, Vec<u8>>>);

impl Pairings {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn save(&self, controller: &str, public: &[u8]) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).insert(controller.to_string(), public.to_vec());
    }

    pub fn get(&self, controller: &str) -> Option<Vec<u8>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).get(controller).cloned()
    }
}
