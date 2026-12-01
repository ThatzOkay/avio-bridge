//! The pairing agent of the dongle: an `org.bluez.Agent` served over D-Bus and registered with `hcid` as the
//! adapter's agent, which the daemon asks about every pairing it cannot decide itself. The dongle has no
//! screen or keys, so the agent answers for the user: the phone's confirmation is accepted, a phone that
//! pairs the legacy way gets the default PIN, and the connections to the dongle's services are authorized.
//!
//! The daemon on the dongle (`hcid`, the BlueZ 4 line) accepts the capabilities `""`, `DisplayOnly`,
//! `DisplayYesNo`, `KeyboardOnly` and `NoInputOutput`; `DisplayYesNo` is what a car kit declares and what
//! phones that insist on MITM-protected pairing expect.

use std::{thread, time::Duration};

use crate::{
    backend::{self, Backend},
    bluez5,
};

use zbus::{
    blocking::{Connection, Proxy},
    interface,
    zvariant::{ObjectPath, OwnedObjectPath},
};

const AGENT_PATH: &str = "/org/avio/agent";
const CAPABILITY: &str = "DisplayYesNo";
/// The PIN given to a phone that pairs the legacy way; secure simple pairing needs none.
const PIN: &str = "0000";
const RETRY: Duration = Duration::from_secs(5);

struct Agent;

#[interface(name = "org.bluez.Agent")]
impl Agent {
    fn release(&self) {}

    fn request_pin_code(&self, device: ObjectPath<'_>) -> String {
        log(&format!("PIN requested for {device}"));
        PIN.to_string()
    }

    fn request_passkey(&self, _device: ObjectPath<'_>) -> u32 {
        0
    }

    fn display_passkey(&self, _device: ObjectPath<'_>, _passkey: u32, _entered: u8) {}

    fn request_confirmation(&self, device: ObjectPath<'_>, passkey: u32) {
        log(&format!("confirmed {passkey:06} for {device}"));
    }

    fn authorize(&self, device: ObjectPath<'_>, uuid: String) {
        log(&format!("authorized {device} for {uuid}"));
    }

    fn confirm_mode_change(&self, _mode: String) {}

    fn cancel(&self) {}
}

fn log(line: &str) {
    eprintln!("agent: {line}");
}

/// Serves the agent on the system bus.
fn connect() -> zbus::Result<Connection> {
    let connection = Connection::system()?;
    connection.object_server().at(AGENT_PATH, Agent)?;
    Ok(connection)
}

/// How a registration round ended.
#[derive(Debug, PartialEq, Eq)]
enum Registration {
    /// `hcid` newly took the agent.
    Taken,
    /// An agent is already registered: ours from an earlier round, or another program's.
    Present,
}

fn register(connection: &Connection) -> zbus::Result<Registration> {
    let manager = Proxy::new(connection, "org.bluez", "/", "org.bluez.Manager")?;
    let adapter: OwnedObjectPath = manager.call("DefaultAdapter", &())?;
    let adapter = Proxy::new(connection, "org.bluez", adapter, "org.bluez.Adapter")?;
    match adapter.call::<_, _, ()>("RegisterAgent", &(ObjectPath::try_from(AGENT_PATH)?, CAPABILITY)) {
        Ok(()) => Ok(Registration::Taken),
        Err(zbus::Error::MethodError(name, ..)) if name.as_str().ends_with("AlreadyExists") => Ok(Registration::Present),
        Err(e) => Err(e),
    }
}

/// Keeps the agent registered for as long as the process lives: `hcid` forgets it when it restarts, so
/// the registration is renewed whenever it is gone.
pub fn run() {
    if backend::current() == Backend::Bluez5 {
        return bluez5::run();
    }
    let mut connection = None;
    let mut last = String::new();
    loop {
        if connection.is_none() {
            match connect() {
                Ok(c) => connection = Some(c),
                Err(e) => log(&format!("D-Bus: {e}")),
            }
        }
        if let Some(c) = &connection {
            let now = match register(c) {
                Ok(Registration::Taken) => "registered with hcid".to_string(),
                Ok(Registration::Present) => "an agent is already registered".to_string(),
                Err(e) => format!("registration: {e}"),
            };
            // Only changes are worth a line: the round repeats every few seconds.
            if now != last && !(now == "an agent is already registered" && last == "registered with hcid") {
                log(&now);
            }
            last = now;
        }
        thread::sleep(RETRY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> ObjectPath<'static> {
        ObjectPath::try_from("/hci0/dev_FC_5B_8C_21_AF_AE").unwrap()
    }

    #[test]
    fn a_legacy_phone_gets_the_pin() {
        assert_eq!(Agent.request_pin_code(device()), "0000");
    }

    #[test]
    fn a_confirmation_and_an_authorization_are_accepted_by_returning() {
        Agent.request_confirmation(device(), 649633);
        Agent.authorize(device(), "4de17a00-52cb-11e6-bdf4-0800200c9a66".into());
    }
}
