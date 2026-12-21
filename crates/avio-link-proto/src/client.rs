//! Blocking client for the dongle's control channel (TCP, `10.10.10.1:42069`). Used by
//! `avio-linkctl`; Avio can use it as well.
//!
//! ```no_run
//! # use avio_link_proto::{auth::Key, client::{Connection, Init}, commands::system::*};
//! let key = Key::load("avio-link.key")?;
//! let mut dongle = Connection::connect("10.10.10.1:42069")?;
//! if dongle.init(&key)? == Init::Unpaired {
//!     dongle.pair(&key)?; // first plug-in: hand the dongle our key
//!     dongle.init(&key)?;
//! }
//! let kernel = dongle.request(COMMAND_TYPE, SystemCommand::KernelVersion as u8, &[])?;
//! # Ok::<(), std::io::Error>(())
//! ```

use std::{
    collections::VecDeque,
    io::{self, Error, ErrorKind, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};

use crate::{
    Message, decode, encode,
    auth::{AuthError, Key, SEC_NONE, Session, random_nonce},
    commands::{
        android::{self, AndroidCommand, MAX_DATA, OPEN_TIMEOUT},
        carplay::{self, CarplayCommand, CarplayState, Stream, StreamKind},
        status::{PhoneInfo, PhoneState},
        system::{
            COMMAND_TYPE, SystemCommand,
            update::{self, COMMIT_TIMEOUT, MAX_CHUNK, MAX_IMAGE, Status},
        },
    },
    payload_len,
    shared::{CRC_SIZE, HEADER_SIZE, MAX_PACKET_SIZE, PROTO_VERSION},
};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Result of [`Connection::init`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Init {
    /// The dongle proved it holds the key and the connection is authenticated.
    Authenticated,
    /// The dongle has no key yet: [`Connection::pair`] it.
    Unpaired,
}

pub struct Connection {
    stream: TcpStream,
    session: Option<Session>,
    /// CarPlay frames that arrived while waiting for the answer to a request.
    streams: VecDeque<StreamFrame>,
}

fn invalid(e: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::new(ErrorKind::InvalidData, e)
}

fn read_frame(stream: &mut impl Read) -> io::Result<Message> {
    let mut frame = [0u8; MAX_PACKET_SIZE];
    stream.read_exact(&mut frame[..HEADER_SIZE])?;
    let len = payload_len(&frame[..HEADER_SIZE]).map_err(invalid)?;
    let end = HEADER_SIZE + len + CRC_SIZE;
    stream.read_exact(&mut frame[HEADER_SIZE..end])?;
    decode(&frame[..end]).map_err(invalid)
}

impl Connection {
    pub fn connect(addr: impl ToSocketAddrs) -> io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        Ok(Self { stream, session: None, streams: VecDeque::new() })
    }

    /// Replaces the default 5 s read/write timeout.
    pub fn set_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.stream.set_read_timeout(Some(timeout))?;
        self.stream.set_write_timeout(Some(timeout))
    }

    fn send(&mut self, cmd_type: u8, cmd: u8, payload: &[u8]) -> io::Result<()> {
        let mut message = Message {
            proto_version: PROTO_VERSION,
            cmd_type,
            cmd,
            sec: SEC_NONE,
            payload: heapless::Vec::from_slice(payload).map_err(|_| Error::new(ErrorKind::InvalidInput, "payload too large"))?,
        };
        if let Some(session) = &mut self.session {
            session.seal(&mut message).map_err(|_| Error::new(ErrorKind::InvalidInput, "payload too large"))?;
        }
        let frame = encode(&message).map_err(|_| Error::new(ErrorKind::InvalidInput, "payload too large"))?;
        self.stream.write_all(&frame)
    }

    fn recv(&mut self) -> io::Result<Message> {
        let mut message = read_frame(&mut self.stream)?;
        if let Some(session) = &mut self.session {
            session.open(&mut message).map_err(invalid)?;
        }
        Ok(message)
    }

    /// Authenticates the connection. Call it right after connecting (on plug-in).
    pub fn init(&mut self, key: &Key) -> io::Result<Init> {
        self.session = None;
        let nonce = random_nonce()?;
        self.send(COMMAND_TYPE, SystemCommand::Init as u8, &nonce)?;
        let answer = self.recv()?;
        if answer.payload.is_empty() {
            return Ok(Init::Unpaired);
        }
        let session = Session::connect(key, &nonce, &answer.payload).map_err(|e| match e {
            AuthError::BadTag => Error::new(ErrorKind::PermissionDenied, "the dongle does not hold this key"),
            e => invalid(e),
        })?;
        self.session = Some(session);
        Ok(Init::Authenticated)
    }

    /// Gives the dongle its key. Accepted without authentication only while the dongle is
    /// unpaired; on a paired one the connection must be [`init`](Self::init)ialised with the
    /// old key and the dongle then switches to the new one (call `init` again with it).
    pub fn pair(&mut self, key: &Key) -> io::Result<()> {
        self.send(COMMAND_TYPE, SystemCommand::Pair as u8, key.as_bytes())?;
        self.recv()?;
        self.session = None;
        Ok(())
    }

    /// Makes the dongle forget the key, so it can be paired again. Needs an
    /// [`init`](Self::init)ialised connection; the dongle is unpaired afterwards.
    pub fn unpair(&mut self) -> io::Result<()> {
        self.send(COMMAND_TYPE, SystemCommand::Unpair as u8, &[])?;
        self.recv()?;
        self.session = None;
        Ok(())
    }

    /// One step of a bridge update; anything but `Status::Ok` is an error.
    fn update_step(&mut self, payload: &[u8]) -> io::Result<u32> {
        let answer = self.request(COMMAND_TYPE, SystemCommand::BridgeUpdate as u8, payload).map_err(|e| match e.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => {
                Error::new(e.kind(), "no answer: the dongle's avio-bridge is too old to update itself over the link")
            }
            _ => e,
        })?;
        let [status, received @ ..] = &answer.payload[..] else {
            return Err(Error::new(ErrorKind::InvalidData, "empty answer to a bridge update step"));
        };
        let received = <[u8; 4]>::try_from(received).map(u32::from_le_bytes).unwrap_or(0);
        match Status::from_u8(*status) {
            Status::Ok => Ok(received),
            status => Err(Error::other(format!("the dongle refused the bridge update: {status:?} (at byte {received})"))),
        }
    }

    /// Replaces the dongle's `avio-bridge` with `image` (the `avio-bridge-armv7` release asset).
    /// The dongle checks the SHA-256 computed here and that the file is an ELF of its own machine
    /// before it accepts it; it then keeps the old binary and restarts the bridge, which closes this
    /// connection, and a helper swaps the new binary in while the bridge is down (the flash has no
    /// room for two copies). `Ok` means the dongle accepted it, not that it is installed: the
    /// version the bridge reports afterwards (`BuildInfo`) says so. `progress` gets the number of bytes the dongle has received so far. Needs an
    /// [`init`](Self::init)ialised connection; takes a few seconds.
    pub fn update_bridge(&mut self, image: &[u8], mut progress: impl FnMut(usize)) -> io::Result<()> {
        use sha2::{Digest, Sha256};

        let size = u32::try_from(image.len()).ok().filter(|&size| size > 0 && size <= MAX_IMAGE)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "the image is empty or too large"))?;
        let hash: [u8; 32] = Sha256::digest(image).into();

        self.update_step(&update::begin_request(size, &hash))?;
        let mut sent = 0;
        for part in image.chunks(MAX_CHUNK) {
            let received = self.update_step(&update::chunk_request(sent as u32, part))?;
            sent += part.len();
            if received as usize != sent {
                return Err(Error::new(ErrorKind::InvalidData, "the dongle lost track of the upload"));
            }
            progress(sent);
        }

        self.set_timeout(COMMIT_TIMEOUT)?;
        let committed = self.update_step(&[update::Op::Commit as u8]);
        self.set_timeout(TIMEOUT).ok();
        if committed.is_err() {
            self.update_step(&[update::Op::Abort as u8]).ok();
        }
        committed.map(|_| ())
    }

    /// Sends one command and returns the answer. Commands that fail on the dongle are not
    /// answered, which shows up as a `WouldBlock`/`TimedOut` error.
    /// CarPlay stream frames that arrive meanwhile are kept for [`recv_stream`](Self::recv_stream).
    pub fn request(&mut self, cmd_type: u8, cmd: u8, payload: &[u8]) -> io::Result<Message> {
        self.send(cmd_type, cmd, payload)?;
        loop {
            let message = self.recv()?;
            match stream_frame(&message) {
                Some(frame) => self.streams.push_back(frame),
                None => return Ok(message),
            }
        }
    }
}


impl Connection {
    /// Starts an Android Auto session: the dongle resets the phone and waits for a fresh one.
    /// Returns [`PhoneState::Armed`] when it is ready, [`PhoneState::None`] when no phone
    /// showed up in time. Takes seconds; call it after [`init`](Self::init) and before
    /// [`into_data`](Self::into_data).
    pub fn open_android(&mut self) -> io::Result<PhoneState> {
        let timeout = self.stream.read_timeout()?;
        self.stream.set_read_timeout(Some(OPEN_TIMEOUT + TIMEOUT))?;
        let answer = self.request(android::COMMAND_TYPE, AndroidCommand::Open as u8, &[]);
        self.stream.set_read_timeout(timeout)?;
        Ok(answer?.payload.first().copied().map_or(PhoneState::None, PhoneState::from_u8))
    }

    /// Subscribes this connection to phone state changes and returns the current state. Read
    /// the changes with [`next_phone_event`](Self::next_phone_event). Needs a dongle that knows
    /// `PhoneEvents`: an older one does not answer, which shows up as a timeout error. Use a
    /// connection of its own.
    pub fn watch_phone(&mut self) -> io::Result<PhoneState> {
        self.watch_phone_info().map(|info| info.state)
    }

    /// Like [`watch_phone`](Self::watch_phone), and says what kind of phone it is and how it is
    /// connected, as far as the dongle knows (unknown for an older one).
    pub fn watch_phone_info(&mut self) -> io::Result<PhoneInfo> {
        let answer = self.request(android::COMMAND_TYPE, AndroidCommand::PhoneEvents as u8, &[])?;
        Ok(PhoneInfo::decode(&answer.payload))
    }

    /// Waits for the next phone state change after [`watch_phone`](Self::watch_phone); a
    /// timeout error just means nothing changed yet.
    pub fn next_phone_event(&mut self) -> io::Result<PhoneState> {
        self.next_phone_info().map(|info| info.state)
    }

    /// Like [`next_phone_event`](Self::next_phone_event), with the kind and the connection.
    pub fn next_phone_info(&mut self) -> io::Result<PhoneInfo> {
        loop {
            let message = self.recv()?;
            if message.cmd_type == android::COMMAND_TYPE && message.cmd == AndroidCommand::PhoneEvents as u8 {
                return Ok(PhoneInfo::decode(&message.payload));
            }
        }
    }

    /// Turns the authenticated connection into the Android Auto byte stream: bytes written to
    /// the [`DataWriter`] reach the phone, and what the phone sends is read from the
    /// [`DataReader`]. Both are plain `Read`/`Write`, so they can sit where a USB bulk
    /// endpoint did. Needs [`init`](Self::init) and [`open_android`](Self::open_android) first (bytes written earlier are dropped). Dropping either half and then the
    /// other ends the session: the dongle resets the phone.
    pub fn into_data(self) -> io::Result<(DataReader, DataWriter)> {
        let session = self.session.ok_or_else(|| Error::new(ErrorKind::NotConnected, "not authenticated"))?;
        self.stream.set_nodelay(true)?;
        // The phone may stay silent for long; only the writer keeps a timeout.
        self.stream.set_read_timeout(None)?;
        let writer = self.stream.try_clone()?;
        Ok((
            DataReader { stream: self.stream, session: session.clone(), pending: Vec::new(), at: 0 },
            DataWriter { stream: writer, session },
        ))
    }
}

fn stream_frame(message: &Message) -> Option<StreamFrame> {
    if (message.cmd_type, message.cmd) != (carplay::COMMAND_TYPE, CarplayCommand::Stream as u8) {
        return None;
    }
    let s = Stream::decode(&message.payload)?;
    Some(StreamFrame { id: s.id, kind: s.kind, bytes: s.bytes.to_vec() })
}

/// One frame of a tunnelled CarPlay connection, as received (see [`Connection::recv_stream`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamFrame {
    pub id: u16,
    pub kind: StreamKind,
    pub bytes: Vec<u8>,
}

impl Connection {
    /// Has the dongle drop the Bluetooth link of every phone; returns how many it dropped. A
    /// dongle that does not know the command does not answer, so this times out there.
    pub fn disconnect_phones(&mut self) -> io::Result<u8> {
        let answer = self.request(COMMAND_TYPE, SystemCommand::DisconnectPhones as u8, &[])?;
        Ok(answer.payload.first().copied().unwrap_or(0))
    }

    /// Starts a wireless CarPlay session: the dongle begins to accept the phone. Returns the
    /// state it is in; the phone's connections then arrive through [`recv_stream`](Self::recv_stream).
    pub fn open_carplay(&mut self) -> io::Result<CarplayState> {
        let answer = self.request(carplay::COMMAND_TYPE, CarplayCommand::Open as u8, &[])?;
        Ok(answer.payload.first().copied().map_or(CarplayState::Idle, CarplayState::from_u8))
    }

    pub fn carplay_state(&mut self) -> io::Result<CarplayState> {
        let answer = self.request(carplay::COMMAND_TYPE, CarplayCommand::State as u8, &[])?;
        Ok(answer.payload.first().copied().map_or(CarplayState::Idle, CarplayState::from_u8))
    }

    /// Ends the session. Frames already on their way may still arrive.
    pub fn close_carplay(&mut self) -> io::Result<()> {
        self.send(carplay::COMMAND_TYPE, CarplayCommand::Close as u8, &[])
    }

    /// Tells the dongle the phone's UDP timing port, so it can drive the clock sync against it.
    pub fn start_timing(&mut self, phone_port: u16) -> io::Result<()> {
        self.send(carplay::COMMAND_TYPE, CarplayCommand::Timing as u8, &phone_port.to_le_bytes())
    }

    /// Sends bytes (or a close) of a tunnelled connection to the phone; at most
    /// [`carplay::MAX_STREAM_DATA`] bytes per call.
    pub fn send_stream(&mut self, id: u16, kind: StreamKind, bytes: &[u8]) -> io::Result<()> {
        self.send(carplay::COMMAND_TYPE, CarplayCommand::Stream as u8, &Stream { id, kind, bytes }.encode())
    }

    /// Waits for the next frame of a tunnelled connection; other frames are skipped. Subject
    /// to the read timeout ([`set_timeout`](Self::set_timeout)).
    pub fn recv_stream(&mut self) -> io::Result<StreamFrame> {
        loop {
            if let Some(frame) = self.streams.pop_front() {
                return Ok(frame);
            }
            let message = self.recv()?;
            if let Some(frame) = stream_frame(&message) {
                return Ok(frame);
            }
        }
    }
}

/// Bytes from the phone. `read` blocks until the dongle sends some; `Ok(0)` means it closed.
pub struct DataReader {
    stream: TcpStream,
    session: Session,
    pending: Vec<u8>,
    at: usize,
}

impl Read for DataReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at == self.pending.len() {
            let mut message = match read_frame(&mut self.stream) {
                Ok(message) => message,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e),
            };
            self.session.open(&mut message).map_err(invalid)?;
            if (message.cmd_type, message.cmd) == (android::COMMAND_TYPE, AndroidCommand::Data as u8) {
                self.pending.clear();
                self.pending.extend_from_slice(&message.payload);
                self.at = 0;
            }
        }
        let n = buf.len().min(self.pending.len() - self.at);
        buf[..n].copy_from_slice(&self.pending[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// Bytes to the phone, split into frames of at most [`MAX_DATA`].
pub struct DataWriter {
    stream: TcpStream,
    session: Session,
}

impl DataWriter {
    /// Ends the tunnel for both halves: a blocked [`DataReader::read`] returns `Ok(0)` and the
    /// dongle resets the phone.
    pub fn shutdown(&self) -> io::Result<()> {
        self.stream.shutdown(std::net::Shutdown::Both)
    }
}

impl Write for DataWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let chunk = &buf[..buf.len().min(MAX_DATA)];
        if chunk.is_empty() {
            return Ok(0);
        }
        let mut message = Message {
            proto_version: PROTO_VERSION,
            cmd_type: android::COMMAND_TYPE,
            cmd: AndroidCommand::Data as u8,
            sec: SEC_NONE,
            payload: heapless::Vec::from_slice(chunk).map_err(|_| Error::new(ErrorKind::InvalidInput, "chunk too large"))?,
        };
        self.session.seal(&mut message).map_err(|_| Error::new(ErrorKind::InvalidInput, "chunk too large"))?;
        let frame = encode(&message).map_err(|_| Error::new(ErrorKind::InvalidInput, "chunk too large"))?;
        self.stream.write_all(&frame)?;
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
