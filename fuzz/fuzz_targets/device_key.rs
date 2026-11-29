#![no_main]

use glacialcast_protocol::identity::{DeviceRole, IdentityPublic};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for role in [DeviceRole::Publisher, DeviceRole::Viewer] {
        if let Ok(identity) = IdentityPublic::from_device_key(text, role) {
            // An accepted key has exactly one text form.
            assert_eq!(identity.to_device_key(role).unwrap(), text.trim());
        }
    }
});
