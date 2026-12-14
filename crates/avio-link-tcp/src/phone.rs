//! The Android Auto byte pipe to the phone relay.

use std::{sync::Arc, time::Duration};

use avio_link_proto::commands::{
    android::{MAX_DATA, OPEN_TIMEOUT},
    status::{armed_count, request_reset, reset_pending, set_session_wanted},
};
use tokio::{
    io::AsyncReadExt,
    net::unix::{OwnedReadHalf, OwnedWriteHalf},
    sync::{Mutex as AsyncMutex, mpsc},
    task::JoinHandle,
    time::{Instant, sleep},
};

/// The relay's end of the Android Auto byte pipe (see `avio_bridge_core::new_host_link`).
pub(crate) struct PhoneLink {
    pub(crate) from_phone: Arc<AsyncMutex<OwnedReadHalf>>,
    pub(crate) to_phone: AsyncMutex<OwnedWriteHalf>,
}

/// Resets the phone side and waits until the relay has armed a fresh session. False when no
/// phone showed up in time.
pub(crate) async fn arm_phone() -> bool {
    let deadline = Instant::now() + OPEN_TIMEOUT;
    set_session_wanted(true);
    request_reset();
    // The relay picks the request up, tears the old session down and arms a new one; only a
    // count above the one seen after the pick-up is that new session.
    while reset_pending() {
        if Instant::now() >= deadline {
            set_session_wanted(false);
            return false;
        }
        sleep(Duration::from_millis(50)).await;
    }
    let seen = armed_count();
    while armed_count() == seen {
        if Instant::now() >= deadline {
            set_session_wanted(false);
            return false;
        }
        sleep(Duration::from_millis(100)).await;
    }
    true
}

/// Starts forwarding what the phone sends to `chunks`. Whatever the pipe still holds is from
/// an earlier session and is dropped first.
pub(crate) async fn start_pump(link: Arc<PhoneLink>, chunks: mpsc::Sender<Vec<u8>>) -> JoinHandle<()> {
    let mut from_phone = Arc::clone(&link.from_phone).lock_owned().await;
    let mut stale = [0u8; 4096];
    while from_phone.try_read(&mut stale).is_ok_and(|n| n > 0) {}

    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_DATA];
        loop {
            match from_phone.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    if chunks.send(buf[..n].to_vec()).await.is_err() {
                        return;
                    }
                }
                _ => return,
            }
        }
    })
}
