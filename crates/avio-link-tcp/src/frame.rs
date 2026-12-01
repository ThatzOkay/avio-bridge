//! Reading and building frames on the control connection.

use std::{
    io::{Error, ErrorKind, Result},
    time::Duration,
};

use avio_link_proto::{
    Message, decode, payload_len,
    auth::SEC_NONE,
    shared::{CRC_SIZE, HEADER_SIZE, MAX_PACKET_SIZE},
};
use tokio::{io::{AsyncRead, AsyncReadExt}, time::timeout};

/// How long a peer may take to deliver the rest of a frame once its header has arrived.
const FRAME_TIMEOUT: Duration = Duration::from_secs(5);

/// Reads exactly one frame off the stream. `UnexpectedEof` means the peer closed the
/// connection; any other error (including a malformed frame, after which the stream cannot
/// be resynchronised) means it should be dropped.
pub(crate) async fn read_message(stream: &mut (impl AsyncRead + Unpin)) -> Result<Message> {
    let mut frame = [0u8; MAX_PACKET_SIZE];

    stream.read_exact(&mut frame[..HEADER_SIZE]).await?;
    let len = payload_len(&frame[..HEADER_SIZE]).map_err(|e| Error::new(ErrorKind::InvalidData, e))?;

    let end = HEADER_SIZE + len + CRC_SIZE;
    timeout(FRAME_TIMEOUT, stream.read_exact(&mut frame[HEADER_SIZE..end]))
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "peer stalled mid-frame"))??;

    decode(&frame[..end]).map_err(|e| Error::new(ErrorKind::InvalidData, e))
}

pub(crate) fn reply(to: &Message, payload: &[u8]) -> Option<Message> {
    Some(Message {
        proto_version: to.proto_version,
        cmd_type: to.cmd_type,
        cmd: to.cmd,
        sec: SEC_NONE,
        payload: heapless::Vec::from_slice(payload).ok()?,
    })
}
