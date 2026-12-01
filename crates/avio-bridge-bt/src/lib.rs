//! Bluetooth plumbing shared by the wireless Android Auto and CarPlay bridges: services are
//! announced with an SDP record in the dongle's BlueZ 4 (`hcid`) and their RFCOMM channel is
//! listened on here, so the phone's connection arrives in the bridge process. [`stack`] brings
//! that BlueZ 4 stack up itself.

pub mod agent;
pub mod backend;
pub mod bluez5;
pub mod hci;
pub mod rfcomm;
pub mod sdp;
pub mod stack;
pub mod store;
