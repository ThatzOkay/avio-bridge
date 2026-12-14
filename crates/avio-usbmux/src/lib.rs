//! USBMUX as spoken by an iPhone that is a USB device: the phone's mux interface has one bulk
//! OUT and one bulk IN endpoint, and carries TCP segments to services on the phone (Lockdown on
//! 62078 and whatever it starts). This crate frames the packets and runs the TCP state on top;
//! the bulk endpoints come from the caller through [`Bulk`].

mod device;
pub mod lockdown;
pub mod pair;
pub mod pairing;
mod mux;
pub mod tls;

pub use device::{APPLE_VENDOR, CARPLAY_CONFIGURATION, IPHONE_PRODUCT, NCM_CONFIGURATION, NusbBulk, phone_present};
pub use mux::{Bulk, ConnectionId, Mux};
