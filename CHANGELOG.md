# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.10.0](https://github.com/ThatzOkay/avio-bridge/compare/v0.9.0...v0.10.0) - 2026-12-21

### Added

- *(link)* add a DisconnectPhones command and linkctl disconnect

### Fixed

- *(bt)* search for a phone over classic Bluetooth only, log a failed discovery

## [0.9.0](https://github.com/ThatzOkay/avio-bridge/compare/v0.8.6...v0.9.0) - 2026-12-14

### Added

- *(carplay)* report an attached iPhone in the phone status
- *(usbmux)* use USB configuration 6 for wired CarPlay when the phone offers it

### Fixed

- *(carplay)* end a running Bluetooth session when the session is closed
- *(linkctl)* watch connects again when the connection drops

### Other

- *(proto)* move the phone state into commands::status
- Merge pull request #68 from ThatzOkay/feat/phone-status

## [0.8.6](https://github.com/ThatzOkay/avio-bridge/compare/v0.8.5...v0.8.6) - 2026-12-13

### Fixed

- *(bt)* withdraw LE host support so the phone keeps the bond

## [0.8.5](https://github.com/ThatzOkay/avio-bridge/compare/v0.8.4...v0.8.5) - 2026-12-13

### Fixed

- *(update)* treat a zombie bridge as exited in the swap helper

## [0.8.4](https://github.com/ThatzOkay/avio-bridge/compare/v0.8.3...v0.8.4) - 2026-12-13

### Fixed

- *(bt)* pair a phone that is connectable but not discoverable
- *(bt)* clear O_NONBLOCK on the RFCOMM links BlueZ 5 hands over

### Other

- Merge pull request #58 from ThatzOkay/fix/bt-pair-without-discovery

## [0.8.3](https://github.com/ThatzOkay/avio-bridge/compare/v0.8.2...v0.8.3) - 2026-12-13

### Added

- *(android)* report phone kind and connection, take a wireless phone while idle

## [0.8.2](https://github.com/ThatzOkay/avio-bridge/compare/v0.8.1...v0.8.2) - 2026-12-12

### Fixed

- *(system)* stamp the build commit into the bridge so BuildInfo can report it

## [0.8.1](https://github.com/ThatzOkay/avio-bridge/compare/v0.8.0...v0.8.1) - 2026-12-12

### Fixed

- *(system)* swap the bridge binary after the bridge has exited, report the running version

## [0.8.0](https://github.com/ThatzOkay/avio-bridge/compare/v0.7.0...v0.8.0) - 2026-12-12

### Added

- *(system)* BridgeUpdate command, the head unit sends a new avio-bridge over the link

## [0.7.0](https://github.com/ThatzOkay/avio-bridge/compare/v0.6.0...v0.7.0) - 2026-12-12

### Added

- *(link)* add an Unpair command that clears the dongle's key

## [0.6.0](https://github.com/ThatzOkay/avio-bridge/compare/v0.5.0...v0.6.0) - 2026-12-12

### Added

- *(proto)* BuildInfo system command, and an empty answer for a missing version file

## [0.5.0](https://github.com/ThatzOkay/avio-bridge/compare/v0.4.0...v0.5.0) - 2026-12-12

### Added

- *(android)* report an attached phone and push phone state changes

## [0.4.0](https://github.com/ThatzOkay/avio-bridge/compare/v0.3.0...v0.4.0) - 2026-12-06

### Added

- *(android)* BluetoothAddress command reports the dongle's adapter address
- *(android)* BluetoothPair command so the head unit can have the dongle pair a phone

## [0.3.0](https://github.com/ThatzOkay/avio-bridge/compare/v0.2.0...v0.3.0) - 2026-12-01

### Added

- *(bt)* BlueZ 5 backend next to BlueZ 4, picked at runtime

## [0.2.0](https://github.com/ThatzOkay/avio-bridge/releases/tag/v0.2.0) - 2026-12-01

### Added

- *(carplay)* wired CarPlay over usbmux for iPhones before iOS 17, with video, touch and audio
- *(carplay)* wireless CarPlay accessory: iAP2 over Bluetooth, AirPlay pairing and encrypted channels through the tunnel, screen, audio and touch
- *(android)* wireless Android Auto: Hands-Free service, handshake and Wi-Fi relay
- *(bt)* the bridge brings up the Bluetooth stack itself (dbus-daemon, hcid, device class) and drops the key of a phone that forgot the dongle
- *(bt)* pairing agent over D-Bus and a paired-device store
- *(linkctl)* carplay command, AirPlay pairing through the tunnel, AAC-LC audio probe

### Fixed

- *(android)* announce the wireless services from start

## [0.1.0](https://github.com/ThatzOkay/avio-bridge/releases/tag/v0.1.0) - 2026-12-01

### Added

- *(bt)* the bridge brings up the Bluetooth stack itself
- *(bt)* pairing agent over D-Bus and a paired-device store
- *(tcp)* drive wireless CarPlay sessions and tunnel their streams
- *(carplay)* serve the MFi chip to Avio over the control channel
