pub const MAGIC: [u8; 4] = *b"AVLK";
pub const PROTO_VERSION: u8 = 1;

/// Every frame is read into (and a `Message` holds) a buffer of this size, so it is kept small:
/// the commands so far carry a few dozen bytes. Bulk transfers belong on their own channel.
pub const MAX_PAYLOAD_SIZE: usize = 2 * 1024;

pub const HEADER_SIZE: usize = MAGIC.len() + 6;
pub const CRC_SIZE: usize = 4;

pub const MAX_PACKET_SIZE: usize =
    HEADER_SIZE + MAX_PAYLOAD_SIZE + CRC_SIZE;