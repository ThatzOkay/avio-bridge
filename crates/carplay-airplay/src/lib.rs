//! The accessory (receiver) side of CarPlay's AirPlay control channel, as spoken by an iPhone
//! over the connection to the accessory's AirPlay port: HomeKit-style pair-setup and
//! pair-verify, the ChaCha20-Poly1305 channel that follows, and the MFi `auth-setup`.
//!
//! The protocol code comes from LIVI's `livi-cp` and `livi-crypto` crates
//! (https://github.com/f-io/LIVI, GPL-3.0-or-later, Copyright 2025-2026 Lasse Heitgres).
//! Based on LIVI by Lasse Heitgres.

pub mod audio;
pub mod auth_setup;
pub mod control_cipher;
pub mod crypto;
pub mod events;
pub mod info;
pub mod pair_setup;
pub mod pair_verify;
pub mod rtsp;
pub mod screen;
pub mod session;
pub mod session_keys;
pub mod setup;
pub mod srp;
pub mod store;
pub mod timing;
pub mod tlv8;
