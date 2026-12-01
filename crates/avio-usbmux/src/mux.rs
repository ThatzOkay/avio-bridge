use std::{
    collections::VecDeque,
    io,
    time::{Duration, Instant},
};

const HEADER: usize = 16;
const TCP_HEADER: usize = 20;
const MAX_PACKET: usize = 65536;
/// Payload bytes per outgoing segment; the phone's mux buffers are small.
const SEGMENT: usize = 1200;
/// The phone sends 0xfaceface and expects 0xfeedface back, so the magic is never checked on receive.
const MAGIC: u32 = 0xfeed_face;
const WINDOW: u16 = 512;

const PROTOCOL_VERSION: u32 = 0;
const PROTOCOL_CONTROL: u32 = 1;
const PROTOCOL_SETUP: u32 = 2;
const PROTOCOL_TCP: u32 = 6;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// The two bulk endpoints of the phone's mux interface.
pub trait Bulk {
    fn write(&mut self, data: &[u8]) -> io::Result<()>;
    /// Reads one transfer; `ErrorKind::TimedOut` when nothing arrives in `timeout`.
    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionId(u16);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    SynSent,
    Open,
    Closed,
}

#[derive(Debug)]
struct Connection {
    local: u16,
    remote: u16,
    state: State,
    tx_seq: u32,
    rx_seq: u32,
    inbox: VecDeque<u8>,
    reset: bool,
}

pub struct Mux<B: Bulk> {
    bulk: B,
    tx: u16,
    rx: u16,
    pending: Vec<u8>,
    connections: Vec<Connection>,
    next_local: u16,
}

fn be16(p: &[u8]) -> u16 {
    u16::from_be_bytes([p[0], p[1]])
}

fn be32(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "usbmux timeout")
}

fn protocol(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

impl<B: Bulk> Mux<B> {
    /// Version exchange and setup, after which connections can be opened.
    pub fn start(mut bulk: B) -> io::Result<Self> {
        // The version packet has no mux header fields beyond the protocol and a version/major/minor body.
        let mut version = Vec::with_capacity(20);
        version.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        version.extend_from_slice(&20u32.to_be_bytes());
        version.extend_from_slice(&2u32.to_be_bytes());
        version.extend_from_slice(&[0; 8]);
        bulk.write(&version)?;
        // A previous session can leave segments in flight; skip them until the version reply shows up.
        let mut reply = vec![0u8; MAX_PACKET];
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let n = bulk.read(&mut reply, left.max(Duration::from_millis(1)))?;
            if n >= 8 && be32(&reply) == PROTOCOL_VERSION {
                break;
            }
            if Instant::now() >= deadline {
                return Err(protocol("no usbmux version reply"));
            }
        }
        let mut mux = Self { bulk, tx: 0, rx: 0, pending: Vec::new(), connections: Vec::new(), next_local: 1 };
        mux.send_packet(PROTOCOL_SETUP, &[0x07])?;
        Ok(mux)
    }

    fn send_packet(&mut self, protocol: u32, payload: &[u8]) -> io::Result<()> {
        let mut packet = Vec::with_capacity(HEADER + payload.len());
        packet.extend_from_slice(&protocol.to_be_bytes());
        packet.extend_from_slice(&((HEADER + payload.len()) as u32).to_be_bytes());
        packet.extend_from_slice(&MAGIC.to_be_bytes());
        packet.extend_from_slice(&self.tx.to_be_bytes());
        packet.extend_from_slice(&self.rx.to_be_bytes());
        packet.extend_from_slice(payload);
        self.tx = self.tx.wrapping_add(1);
        self.bulk.write(&packet)
    }

    fn send_segment(&mut self, index: usize, flags: u8, data: &[u8]) -> io::Result<()> {
        let c = &self.connections[index];
        let mut tcp = Vec::with_capacity(TCP_HEADER + data.len());
        tcp.extend_from_slice(&c.local.to_be_bytes());
        tcp.extend_from_slice(&c.remote.to_be_bytes());
        tcp.extend_from_slice(&c.tx_seq.to_be_bytes());
        tcp.extend_from_slice(&c.rx_seq.to_be_bytes());
        tcp.push(0x50);
        tcp.push(flags);
        tcp.extend_from_slice(&WINDOW.to_be_bytes());
        tcp.extend_from_slice(&[0; 4]);
        tcp.extend_from_slice(data);
        self.send_packet(PROTOCOL_TCP, &tcp)
    }

    /// Opens a TCP connection to `remote_port` on the phone.
    pub fn connect(&mut self, remote_port: u16, timeout: Duration) -> io::Result<ConnectionId> {
        let local = self.next_local;
        self.next_local += 1;
        self.connections.push(Connection {
            local,
            remote: remote_port,
            state: State::SynSent,
            tx_seq: 0,
            rx_seq: 0,
            inbox: VecDeque::new(),
            reset: false,
        });
        let index = self.connections.len() - 1;
        self.send_segment(index, SYN, &[])?;
        let deadline = Instant::now() + timeout;
        while self.connections[index].state == State::SynSent {
            self.pump(deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(1)))?;
            if Instant::now() >= deadline && self.connections[index].state == State::SynSent {
                return Err(timed_out());
            }
        }
        if self.connections[index].reset {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "usbmux connection refused"));
        }
        Ok(ConnectionId(local))
    }

    fn index(&self, id: ConnectionId) -> io::Result<usize> {
        self.connections.iter().position(|c| c.local == id.0).ok_or_else(|| protocol("unknown connection"))
    }

    /// Sends `data` in segments the phone accepts.
    pub fn send(&mut self, id: ConnectionId, data: &[u8]) -> io::Result<()> {
        let index = self.index(id)?;
        for chunk in data.chunks(SEGMENT) {
            if self.connections[index].state != State::Open {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "usbmux connection closed"));
            }
            self.send_segment(index, ACK, chunk)?;
            self.connections[index].tx_seq = self.connections[index].tx_seq.wrapping_add(chunk.len() as u32);
        }
        Ok(())
    }

    /// Takes what has arrived on the connection, waiting up to `timeout` for the first bytes.
    /// `Ok(0)` is end of stream; `ErrorKind::TimedOut` means nothing yet.
    pub fn recv(&mut self, id: ConnectionId, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let index = self.index(id)?;
        let deadline = Instant::now() + timeout;
        loop {
            let c = &mut self.connections[index];
            if !c.inbox.is_empty() {
                let n = buf.len().min(c.inbox.len());
                for (slot, byte) in buf.iter_mut().zip(c.inbox.drain(..n)) {
                    *slot = byte;
                }
                return Ok(n);
            }
            if c.reset {
                return Err(io::Error::new(io::ErrorKind::ConnectionReset, "usbmux connection reset"));
            }
            if c.state == State::Closed {
                return Ok(0);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(timed_out());
            }
            self.pump(left.min(Duration::from_millis(500)))?;
        }
    }

    pub fn close(&mut self, id: ConnectionId) -> io::Result<()> {
        let index = self.index(id)?;
        if self.connections[index].state == State::Open {
            self.send_segment(index, RST | ACK, &[])?;
        }
        self.connections[index].state = State::Closed;
        Ok(())
    }

    /// Reads at most one mux packet and applies it; a timeout is not an error here.
    fn pump(&mut self, timeout: Duration) -> io::Result<()> {
        let packet = match self.next_packet(timeout) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => return Ok(()),
            Err(e) => return Err(e),
        };
        self.rx = be16(&packet[12..]);
        match be32(&packet) {
            PROTOCOL_TCP => self.on_tcp(&packet),
            PROTOCOL_CONTROL | PROTOCOL_SETUP | PROTOCOL_VERSION => Ok(()),
            _ => Ok(()),
        }
    }

    fn next_packet(&mut self, timeout: Duration) -> io::Result<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.pending.len() >= 8 {
                let len = be32(&self.pending[4..]) as usize;
                if !(HEADER..=MAX_PACKET).contains(&len) {
                    return Err(protocol("bad usbmux packet length"));
                }
                if self.pending.len() >= len {
                    return Ok(self.pending.drain(..len).collect());
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(timed_out());
            }
            let mut buf = vec![0u8; MAX_PACKET];
            let n = self.bulk.read(&mut buf, left)?;
            self.pending.extend_from_slice(&buf[..n]);
        }
    }

    fn on_tcp(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.len() < HEADER + TCP_HEADER {
            return Err(protocol("short usbmux tcp packet"));
        }
        let tcp = &packet[HEADER..];
        let (dest, seq, flags) = (be16(&tcp[2..]), be32(&tcp[4..]), tcp[13]);
        let header = usize::from(tcp[12] >> 4) * 4;
        if header < TCP_HEADER || tcp.len() < header {
            return Err(protocol("bad usbmux tcp header"));
        }
        let payload = &tcp[header..];
        let Some(index) = self.connections.iter().position(|c| c.local == dest) else { return Ok(()) };
        let c = &mut self.connections[index];
        if flags & RST != 0 {
            c.reset = true;
            c.state = State::Closed;
            return Ok(());
        }
        if c.state == State::SynSent && flags & (SYN | ACK) == SYN | ACK {
            c.tx_seq = 1;
            c.rx_seq = seq.wrapping_add(1);
            c.state = State::Open;
            return self.send_segment(index, ACK, &[]);
        }
        if !payload.is_empty() && seq == c.rx_seq {
            c.inbox.extend(payload);
            c.rx_seq = c.rx_seq.wrapping_add(payload.len() as u32);
            return self.send_segment(index, ACK, &[]);
        }
        if flags & FIN != 0 {
            c.rx_seq = c.rx_seq.wrapping_add(1);
            c.state = State::Closed;
            return self.send_segment(index, ACK, &[]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};

    /// A phone that answers the version exchange, accepts every SYN and echoes data back.
    #[derive(Default)]
    struct Shared {
        to_host: VecDeque<Vec<u8>>,
        seen: Vec<Vec<u8>>,
        phone_seq: u32,
    }

    struct Phone(Rc<RefCell<Shared>>);

    fn packet(protocol: u32, tx: u16, rx: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = protocol.to_be_bytes().to_vec();
        p.extend_from_slice(&((HEADER + payload.len()) as u32).to_be_bytes());
        p.extend_from_slice(&0xface_faceu32.to_be_bytes());
        p.extend_from_slice(&tx.to_be_bytes());
        p.extend_from_slice(&rx.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    fn segment(src: u16, dst: u16, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut t = src.to_be_bytes().to_vec();
        t.extend_from_slice(&dst.to_be_bytes());
        t.extend_from_slice(&seq.to_be_bytes());
        t.extend_from_slice(&ack.to_be_bytes());
        t.extend_from_slice(&[0x50, flags, 0, 0, 0, 0, 0, 0]);
        t.extend_from_slice(data);
        t
    }

    impl Bulk for Phone {
        fn write(&mut self, data: &[u8]) -> io::Result<()> {
            let mut s = self.0.borrow_mut();
            s.seen.push(data.to_vec());
            match be32(data) {
                PROTOCOL_VERSION => s.to_host.push_back(packet(PROTOCOL_VERSION, 0, 0, &[0; 12])[..20].to_vec()),
                PROTOCOL_TCP => {
                    let tcp = &data[HEADER..];
                    let (src, dst, seq, flags) = (be16(tcp), be16(&tcp[2..]), be32(&tcp[4..]), tcp[13]);
                    let payload = &tcp[20..];
                    if flags & SYN != 0 {
                        s.to_host.push_back(packet(PROTOCOL_TCP, 0, 0, &segment(dst, src, 5000, seq + 1, SYN | ACK, &[])));
                        s.phone_seq = 5001;
                    } else if !payload.is_empty() {
                        let reply = segment(dst, src, s.phone_seq, seq + payload.len() as u32, ACK, payload);
                        s.phone_seq += payload.len() as u32;
                        s.to_host.push_back(packet(PROTOCOL_TCP, 1, 0, &reply));
                    }
                }
                _ => {}
            }
            Ok(())
        }

        fn read(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
            let Some(p) = self.0.borrow_mut().to_host.pop_front() else { return Err(timed_out()) };
            buf[..p.len()].copy_from_slice(&p);
            Ok(p.len())
        }
    }

    fn started() -> (Mux<Phone>, Rc<RefCell<Shared>>) {
        let shared = Rc::new(RefCell::new(Shared::default()));
        (Mux::start(Phone(shared.clone())).unwrap(), shared)
    }

    #[test]
    fn connects_and_echoes_across_segments() {
        let (mut mux, shared) = started();
        let id = mux.connect(62078, Duration::from_secs(1)).unwrap();
        let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        mux.send(id, &data).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 700];
        while got.len() < data.len() {
            let n = mux.recv(id, &mut buf, Duration::from_secs(1)).unwrap();
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, data);
        // 3000 bytes go out as three segments of at most 1200 payload bytes
        let sent = shared.borrow().seen.iter().filter(|p| be32(p) == PROTOCOL_TCP && p.len() > HEADER + 20).count();
        assert_eq!(sent, 3);
    }

    #[test]
    fn data_segments_carry_ack_without_psh_and_our_magic() {
        let (mut mux, shared) = started();
        let id = mux.connect(62078, Duration::from_secs(1)).unwrap();
        mux.send(id, b"x").unwrap();
        let s = shared.borrow();
        let data = s.seen.iter().find(|p| be32(p) == PROTOCOL_TCP && p.len() > HEADER + 20).unwrap();
        assert_eq!(data[HEADER + 13], ACK);
        assert_eq!(be32(&data[8..]), MAGIC);
    }

    #[test]
    fn refused_connection_is_reported() {
        struct Refuser(Phone);
        impl Bulk for Refuser {
            fn write(&mut self, data: &[u8]) -> io::Result<()> {
                if be32(data) == PROTOCOL_TCP {
                    let tcp = &data[HEADER..];
                    let r = segment(be16(&tcp[2..]), be16(tcp), 0, 0, RST, &[]);
                    self.0.0.borrow_mut().to_host.push_back(packet(PROTOCOL_TCP, 0, 0, &r));
                    return Ok(());
                }
                self.0.write(data)
            }
            fn read(&mut self, buf: &mut [u8], t: Duration) -> io::Result<usize> {
                self.0.read(buf, t)
            }
        }
        let shared = Rc::new(RefCell::new(Shared::default()));
        let mut mux = Mux::start(Refuser(Phone(shared))).unwrap();
        let e = mux.connect(1, Duration::from_secs(1)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn reassembles_packets_split_across_reads() {
        let (mut mux, shared) = started();
        let id = mux.connect(62078, Duration::from_secs(1)).unwrap();
        mux.send(id, b"hello").unwrap();
        let whole = shared.borrow_mut().to_host.pop_front().unwrap();
        let (a, b) = whole.split_at(10);
        shared.borrow_mut().to_host.push_back(a.to_vec());
        shared.borrow_mut().to_host.push_back(b.to_vec());
        let mut buf = [0u8; 16];
        let n = mux.recv(id, &mut buf, Duration::from_secs(1)).unwrap();
        assert_eq!(&buf[..n], b"hello");
    }
}
