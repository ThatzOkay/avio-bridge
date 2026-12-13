//! `SystemCommand::BridgeUpdate`: the head unit sends a new `avio-bridge` binary over the control
//! connection and the dongle swaps it in. Only reachable from an authenticated session.
//!
//! One request per frame, answered with `[Status]` followed, for `Begin` and `Chunk`, by the
//! number of bytes received so far (u32, little-endian):
//!
//! | op        | payload after the op byte               |
//! |-----------|------------------------------------------|
//! | `Begin`   | size (u32 LE), SHA-256 of the binary (32) |
//! | `Chunk`   | offset (u32 LE), data                    |
//! | `Commit`  | nothing                                  |
//! | `Abort`   | nothing                                  |
//!
//! The binary is staged in RAM (`/tmp`) and hashed while it arrives. `Commit` checks size, hash and
//! that it is an ELF for the same machine as the running binary, keeps the running one in
//! `/tmp/avio-bridge.previous`, and answers `Ok`. The process then exits and a helper that outlives
//! it does the swap: the rootfs (jffs2) has no room for two copies, and the space of the old file
//! is only freed once no process runs it any more, so the old file can only be replaced after the
//! exit. The helper checks the written file against the hash and puts the old one back if that
//! fails. `supervise` starts whatever is at the target path within 10 s; nothing starts it while
//! it is not executable, which it is not until it is complete. The client learns the result from
//! the version the bridge reports afterwards.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
    sync::Mutex,
    time::Duration,
};

use sha2::{Digest, Sha256};

use crate::{auth::TAG_LEN, shared::MAX_PAYLOAD_SIZE};

/// The binary is bigger than this: refuse it before filling the RAM disk.
pub const MAX_IMAGE: u32 = 16 * 1024 * 1024;

/// Largest `Chunk` data: the frame minus the tag, the op byte and the offset.
pub const MAX_CHUNK: usize = MAX_PAYLOAD_SIZE - TAG_LEN - 1 - 4;

/// How long a client should wait for the answer to `Commit`: it writes to flash.
pub const COMMIT_TIMEOUT: Duration = Duration::from_secs(60);

/// How long after answering `Commit` the process exits.
const RESTART_DELAY: Duration = Duration::from_secs(1);

const STAGING: &str = "/tmp/avio-bridge.new";
const PREVIOUS: &str = "/tmp/avio-bridge.previous";

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Begin = 0x01,
    Chunk = 0x02,
    Commit = 0x03,
    Abort = 0x04,
}

impl Op {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Begin),
            0x02 => Some(Self::Chunk),
            0x03 => Some(Self::Commit),
            0x04 => Some(Self::Abort),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok = 0,
    /// `Chunk` or `Commit` without a `Begin`.
    NoUpload = 1,
    /// A `Chunk` that does not continue where the last one ended; the answer carries the offset
    /// the dongle expects.
    BadOffset = 2,
    /// Unknown op, short payload, too big or empty, or more data than announced.
    BadRequest = 3,
    /// `Commit` before all bytes arrived, or the hash does not match.
    BadImage = 4,
    /// Not an ELF binary for this machine.
    WrongBinary = 5,
    /// Reading or writing a file failed before the install was started.
    Io = 6,
}

impl Status {
    pub fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Ok,
            1 => Self::NoUpload,
            2 => Self::BadOffset,
            3 => Self::BadRequest,
            4 => Self::BadImage,
            5 => Self::WrongBinary,
            _ => Self::Io,
        }
    }
}

struct Upload {
    file: File,
    hasher: Sha256,
    size: u32,
    received: u32,
    expected: [u8; 32],
}

static UPLOAD: Mutex<Option<Upload>> = Mutex::new(None);

fn answer(status: Status, received: u32) -> Vec<u8> {
    let mut out = vec![status as u8];
    out.extend_from_slice(&received.to_le_bytes());
    out
}

/// `[Op::Begin, size, sha256]`
pub fn begin_request(size: u32, sha256: &[u8; 32]) -> Vec<u8> {
    let mut out = vec![Op::Begin as u8];
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(sha256);
    out
}

/// `[Op::Chunk, offset, data]`
pub fn chunk_request(offset: u32, data: &[u8]) -> Vec<u8> {
    let mut out = vec![Op::Chunk as u8];
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(data);
    out
}

/// Runs one request on the dongle and builds the answer. After a successful `Commit` the process
/// exits shortly after.
pub fn run(payload: &[u8]) -> Vec<u8> {
    let Some((&op, args)) = payload.split_first() else { return answer(Status::BadRequest, 0) };
    let mut upload = UPLOAD.lock().expect("upload lock");
    let (status, received) = match Op::from_u8(op) {
        Some(Op::Begin) => begin(&mut upload, args, Path::new(STAGING)),
        Some(Op::Chunk) => chunk(&mut upload, args),
        Some(Op::Commit) => {
            let target = match std::env::current_exe() {
                Ok(path) if !path.to_string_lossy().ends_with(" (deleted)") => path,
                _ => return answer(Status::Io, 0),
            };
            match verify(&mut upload, Path::new(STAGING), &target)
                .and_then(|(received, expected)| {
                    install(Path::new(STAGING), &target, Path::new(PREVIOUS), &expected, std::process::id())
                        .map(|()| received)
                        .map_err(|e| {
                            eprintln!("bridge update: cannot start the install: {e}");
                            (Status::Io, received)
                        })
                }) {
                Ok(received) => {
                    std::thread::spawn(|| {
                        std::thread::sleep(RESTART_DELAY);
                        eprintln!("bridge update verified, restarting so the helper can install it");
                        std::process::exit(0);
                    });
                    (Status::Ok, received)
                }
                Err(result) => result,
            }
        }
        Some(Op::Abort) => {
            *upload = None;
            fs::remove_file(STAGING).ok();
            (Status::Ok, 0)
        }
        None => (Status::BadRequest, 0),
    };
    answer(status, received)
}

fn begin(upload: &mut Option<Upload>, args: &[u8], staging: &Path) -> (Status, u32) {
    let Ok(args) = <[u8; 36]>::try_from(args) else { return (Status::BadRequest, 0) };
    let size = u32::from_le_bytes([args[0], args[1], args[2], args[3]]);
    if size == 0 || size > MAX_IMAGE {
        return (Status::BadRequest, 0);
    }
    let mut expected = [0u8; 32];
    expected.copy_from_slice(&args[4..]);

    *upload = None;
    match File::create(staging) {
        Ok(file) => {
            *upload = Some(Upload { file, hasher: Sha256::new(), size, received: 0, expected });
            (Status::Ok, 0)
        }
        Err(e) => {
            eprintln!("bridge update: {}: {e}", staging.display());
            (Status::Io, 0)
        }
    }
}

fn chunk(upload: &mut Option<Upload>, args: &[u8]) -> (Status, u32) {
    let Some(upload) = upload.as_mut() else { return (Status::NoUpload, 0) };
    let Some((offset, data)) = args.split_first_chunk::<4>() else { return (Status::BadRequest, upload.received) };
    if u32::from_le_bytes(*offset) != upload.received {
        return (Status::BadOffset, upload.received);
    }
    if data.is_empty() || data.len() > MAX_CHUNK || data.len() as u64 > (upload.size - upload.received) as u64 {
        return (Status::BadRequest, upload.received);
    }
    if let Err(e) = upload.file.write_all(data) {
        eprintln!("bridge update: write: {e}");
        return (Status::Io, upload.received);
    }
    upload.hasher.update(data);
    upload.received += data.len() as u32;
    (Status::Ok, upload.received)
}

/// Checks the finished upload; returns the bytes received and the hash they matched.
fn verify(upload: &mut Option<Upload>, staging: &Path, target: &Path) -> Result<(u32, [u8; 32]), (Status, u32)> {
    let Some(done) = upload.take() else { return Err((Status::NoUpload, 0)) };
    let Upload { file, hasher, size, received, expected } = done;
    drop(file);
    if received != size {
        return Err((Status::BadImage, received));
    }
    if hasher.finalize()[..] != expected[..] {
        fs::remove_file(staging).ok();
        return Err((Status::BadImage, received));
    }
    match same_machine(staging, target) {
        Ok(true) => Ok((received, expected)),
        Ok(false) => {
            fs::remove_file(staging).ok();
            Err((Status::WrongBinary, received))
        }
        Err(e) => {
            eprintln!("bridge update: {e}");
            Err((Status::Io, received))
        }
    }
}

/// ELF magic, class and byte order, and the machine field, equal in both files.
fn same_machine(new: &Path, current: &Path) -> io::Result<bool> {
    fn header(path: &Path) -> io::Result<[u8; 20]> {
        let mut head = [0u8; 20];
        File::open(path)?.read_exact(&mut head)?;
        Ok(head)
    }
    let (new, current) = (header(new)?, header(current)?);
    Ok(new[..4] == *b"\x7fELF" && new[..6] == current[..6] && new[18..20] == current[18..20])
}

/// Run by a helper that outlives the bridge: `sh -c SWAP sh PID STAGING TARGET PREVIOUS SHA256_HEX`.
/// Waits until the bridge is gone (its old file only frees its space then; a zombie, which nobody
/// reaped, holds nothing, and `kill -0` still succeeds on it, so it counts as gone), writes the
/// new file without the execute bit, and makes it executable only once it matches the hash. If it does not
/// (a full or failing flash), the old one is put back.
const SWAP: &str = r#"
running() { kill -0 "$1" 2>/dev/null && ! grep -q '^State:[[:space:]]*Z' "/proc/$1/status" 2>/dev/null; }
while running "$1"; do sleep 1; done
rm -f "$3"
if cp "$2" "$3" && sync && [ "$(sha256sum "$3" | cut -d' ' -f1)" = "$5" ]; then
    chmod 0755 "$3"
    rm -f "$2"
else
    echo "bridge update: the new binary did not install, putting the old one back" >&2
    rm -f "$3"
    cp "$4" "$3" && chmod 0755 "$3"
fi
sync
"#;

fn swap_command(program: &mut Command, pid: u32, staging: &Path, target: &Path, previous: &Path, expected: &[u8; 32]) {
    program
        .args(["-c", SWAP, "sh"])
        .arg(pid.to_string())
        .arg(staging)
        .arg(target)
        .arg(previous)
        .arg(expected.iter().map(|b| format!("{b:02x}")).collect::<String>());
}

/// Keeps the old binary in `previous` and starts the helper that swaps in `staging` once process
/// `pid` has exited.
fn install(staging: &Path, target: &Path, previous: &Path, expected: &[u8; 32], pid: u32) -> io::Result<()> {
    fs::copy(target, previous)?;
    // Not executable: it is a copy to restore from, and a restore must not run half written.
    fs::set_permissions(previous, fs::Permissions::from_mode(0o644))?;
    // Its own session, so that it survives the bridge and its process group.
    let mut helper = Command::new("setsid");
    helper.arg("sh");
    swap_command(&mut helper, pid, staging, target, previous, expected);
    helper.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("avio-update-{name}-{}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn elf(machine: u8, fill: u8) -> Vec<u8> {
        let mut image = vec![fill; 100];
        image[..6].copy_from_slice(b"\x7fELF\x01\x01");
        image[18] = machine;
        image[19] = 0;
        image
    }

    fn send(upload: &mut Option<Upload>, staging: &Path, image: &[u8]) {
        let hash: [u8; 32] = Sha256::digest(image).into();
        assert_eq!(begin(upload, &begin_request(image.len() as u32, &hash)[1..], staging), (Status::Ok, 0));
        let mut sent = 0;
        for part in image.chunks(30) {
            let (status, received) = chunk(upload, &chunk_request(sent as u32, part)[1..]);
            assert_eq!(status, Status::Ok);
            sent += part.len();
            assert_eq!(received as usize, sent);
        }
    }

    // Runs the swap helper to the end, as `install` would after the bridge has exited
    fn swap(staging: &Path, target: &Path, previous: &Path, expected: &[u8; 32]) {
        let mut gone = Command::new("true").spawn().unwrap();
        let pid = gone.id();
        gone.wait().unwrap();
        let mut sh = Command::new("sh");
        swap_command(&mut sh, pid, staging, target, previous, expected);
        assert!(sh.status().unwrap().success());
    }

    #[test]
    fn the_update_replaces_the_binary_and_keeps_the_old_one() {
        let d = dir("ok");
        let (staging, target, previous) = (d.join("new"), d.join("bridge"), d.join("previous"));
        fs::write(&target, elf(40, 1)).unwrap();
        let image = elf(40, 7);
        let mut upload = None;
        send(&mut upload, &staging, &image);
        let (received, expected) = verify(&mut upload, &staging, &target).unwrap();
        assert_eq!(received as usize, image.len());

        // The part `install` does before the helper
        fs::copy(&target, &previous).unwrap();
        swap(&staging, &target, &previous, &expected);
        assert_eq!(fs::read(&target).unwrap(), image);
        assert_eq!(fs::read(&previous).unwrap(), elf(40, 1));
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o755);
        assert!(!staging.exists());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_failed_swap_puts_the_old_binary_back() {
        let d = dir("restore");
        let (staging, target, previous) = (d.join("new"), d.join("bridge"), d.join("previous"));
        fs::write(&target, elf(40, 1)).unwrap();
        fs::write(&previous, elf(40, 1)).unwrap();
        fs::write(&staging, elf(40, 7)).unwrap();
        // A hash the staged file does not have, as if the flash had written it wrongly
        swap(&staging, &target, &previous, &[0; 32]);
        assert_eq!(fs::read(&target).unwrap(), elf(40, 1));
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o755);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn the_swap_waits_for_the_bridge_to_exit() {
        let d = dir("wait");
        let (staging, target, previous) = (d.join("new"), d.join("bridge"), d.join("previous"));
        fs::write(&target, elf(40, 1)).unwrap();
        fs::write(&staging, elf(40, 7)).unwrap();
        let hash: [u8; 32] = Sha256::digest(elf(40, 7)).into();
        let mut running = Command::new("sleep").arg("2").spawn().unwrap();
        let mut sh = Command::new("sh");
        swap_command(&mut sh, running.id(), &staging, &target, &previous, &hash);
        let mut helper = sh.spawn().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(fs::read(&target).unwrap(), elf(40, 1), "replaced while the bridge still ran");
        running.wait().unwrap();
        assert!(helper.wait().unwrap().success());
        assert_eq!(fs::read(&target).unwrap(), elf(40, 7));
        fs::remove_dir_all(d).unwrap();
    }

    // A bridge nobody reaped (its supervisor is stopped) is a zombie: `kill -0` still succeeds on it
    #[cfg(target_os = "linux")]
    #[test]
    fn the_swap_does_not_wait_for_a_zombie() {
        let d = dir("zombie");
        let (staging, target, previous) = (d.join("new"), d.join("bridge"), d.join("previous"));
        fs::write(&target, elf(40, 1)).unwrap();
        fs::write(&staging, elf(40, 7)).unwrap();
        let hash: [u8; 32] = Sha256::digest(elf(40, 7)).into();
        let mut zombie = Command::new("true").spawn().unwrap();
        let state = format!("/proc/{}/status", zombie.id());
        while !fs::read_to_string(&state).is_ok_and(|status| status.contains("zombie")) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut sh = Command::new("sh");
        swap_command(&mut sh, zombie.id(), &staging, &target, &previous, &hash);
        let mut helper = sh.spawn().unwrap();
        let started = std::time::Instant::now();
        while helper.try_wait().unwrap().is_none() {
            assert!(started.elapsed() < Duration::from_secs(5), "the swap waits for a zombie");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(fs::read(&target).unwrap(), elf(40, 7));
        zombie.wait().unwrap();
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_binary_for_another_machine_is_refused() {
        let d = dir("machine");
        let (staging, target) = (d.join("new"), d.join("bridge"));
        fs::write(&target, elf(40, 1)).unwrap();
        let mut upload = None;
        send(&mut upload, &staging, &elf(62, 7));
        assert_eq!(verify(&mut upload, &staging, &target).unwrap_err().0, Status::WrongBinary);
        assert_eq!(fs::read(&target).unwrap(), elf(40, 1));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_corrupt_upload_is_refused() {
        let d = dir("hash");
        let (staging, target) = (d.join("new"), d.join("bridge"));
        fs::write(&target, elf(40, 1)).unwrap();
        let mut upload = None;
        let image = elf(40, 7);
        assert_eq!(begin(&mut upload, &begin_request(image.len() as u32, &[0; 32])[1..], &staging).0, Status::Ok);
        assert_eq!(chunk(&mut upload, &chunk_request(0, &image)[1..]).0, Status::Ok);
        assert_eq!(verify(&mut upload, &staging, &target).unwrap_err().0, Status::BadImage);
        assert_eq!(fs::read(&target).unwrap(), elf(40, 1));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn an_incomplete_upload_cannot_be_committed() {
        let d = dir("short");
        let (staging, target) = (d.join("new"), d.join("bridge"));
        fs::write(&target, elf(40, 1)).unwrap();
        let mut upload = None;
        let image = elf(40, 7);
        let hash: [u8; 32] = Sha256::digest(&image).into();
        begin(&mut upload, &begin_request(image.len() as u32, &hash)[1..], &staging);
        chunk(&mut upload, &chunk_request(0, &image[..50])[1..]);
        assert_eq!(verify(&mut upload, &staging, &target).unwrap_err(), (Status::BadImage, 50));
        assert_eq!(fs::read(&target).unwrap(), elf(40, 1));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn chunks_must_continue_where_the_last_one_ended() {
        let d = dir("offset");
        let staging = d.join("new");
        let mut upload = None;
        begin(&mut upload, &begin_request(100, &[0; 32])[1..], &staging);
        assert_eq!(chunk(&mut upload, &chunk_request(0, &[1; 20])[1..]), (Status::Ok, 20));
        assert_eq!(chunk(&mut upload, &chunk_request(0, &[1; 20])[1..]), (Status::BadOffset, 20));
        assert_eq!(chunk(&mut upload, &chunk_request(40, &[1; 20])[1..]), (Status::BadOffset, 20));
        assert_eq!(chunk(&mut upload, &chunk_request(20, &[1; 81])[1..]), (Status::BadRequest, 20));
        assert_eq!(chunk(&mut upload, &chunk_request(20, &[])[1..]), (Status::BadRequest, 20));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn requests_out_of_order_or_malformed_are_refused() {
        let d = dir("bad");
        let staging = d.join("new");
        let mut upload = None;
        assert_eq!(chunk(&mut upload, &chunk_request(0, &[1])[1..]).0, Status::NoUpload);
        assert_eq!(verify(&mut upload, &staging, &d.join("t")).unwrap_err().0, Status::NoUpload);
        assert_eq!(begin(&mut upload, &[0; 10], &staging).0, Status::BadRequest);
        assert_eq!(begin(&mut upload, &begin_request(0, &[0; 32])[1..], &staging).0, Status::BadRequest);
        assert_eq!(begin(&mut upload, &begin_request(MAX_IMAGE + 1, &[0; 32])[1..], &staging).0, Status::BadRequest);
        assert_eq!(run(&[]), answer(Status::BadRequest, 0));
        assert_eq!(run(&[0x7f]), answer(Status::BadRequest, 0));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_chunk_fits_a_sealed_frame() {
        assert_eq!(1 + 4 + MAX_CHUNK + TAG_LEN, MAX_PAYLOAD_SIZE);
    }
}
