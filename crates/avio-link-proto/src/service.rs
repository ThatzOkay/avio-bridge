#[repr(u8)]
pub enum ServiceType {
    System      = 0x00,
    AndroidAuto = 0x01,
    Carplay     = 0x02,
    Iap2        = 0x03,
    Hid         = 0x04,
    Mfi         = 0x05,
    Status      = 0x06,
    Settings    = 0x07,
    Diagnostics = 0x08,
    Firmware    = 0x09,
    Shell       = 0x0A,
}
