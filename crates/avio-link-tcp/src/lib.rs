//! TCP control channel between an Avio head unit and an avio-link dongle: pairing,
//! authentication, the Android Auto tunnel and the wireless CarPlay streams.

mod auth;
mod carplay;
mod frame;
mod phone;
mod server;
mod socket;
#[cfg(test)]
mod tests;

pub use carplay::CarplayService;
pub use server::{TcpServer, new_tcp_server};
pub use socket::bind_listener;
