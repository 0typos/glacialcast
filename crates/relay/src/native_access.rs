//! Public or allowlisted admission for relay endpoints.

use glacialcast_protocol::{
    identity::{DeviceRole, IdentityError, IdentityPublic},
    wire::{RelayAccessMode, SessionHello},
};
use std::{
    collections::BTreeSet,
    sync::{Arc, RwLock},
};
use thiserror::Error;

/// Relay admission policy applied after Noise XX authentication.
#[derive(Clone, Debug)]
pub enum NativeAccessPolicy {
    /// Admit any publisher or viewer that proves possession of its identity.
    Public,
    /// Admit only the device identities the operator listed.
    Allowlist {
        /// Current list, replaced when the operator's file changes.
        devices: Arc<RwLock<AllowedDevices>>,
    },
}

/// Device identities admitted in allowlist mode, by the endpoint each may use.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AllowedDevices {
    publishers: BTreeSet<[u8; 32]>,
    viewers: BTreeSet<[u8; 32]>,
}

impl AllowedDevices {
    /// Parses the operator's list: one device key per line, as printed by `gcpub identity`
    /// or `gcview --identity`. Blank lines and lines beginning with `#` are ignored.
    ///
    /// # Errors
    ///
    /// Returns the first line that is not a valid publisher or viewer device key, so one
    /// mistyped line cannot silently drop a device or admit a different one.
    pub fn parse(text: &str) -> Result<Self, NativeAccessError> {
        let mut devices = Self::default();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let invalid = |_| NativeAccessError::InvalidDeviceKey(index + 1);
            if line.starts_with("gcp1:") {
                let publisher = IdentityPublic::from_device_key(line, DeviceRole::Publisher);
                devices
                    .publishers
                    .insert(publisher.and_then(|key| key.id()).map_err(invalid)?);
            } else {
                let viewer = IdentityPublic::from_device_key(line, DeviceRole::Viewer);
                devices
                    .viewers
                    .insert(viewer.and_then(|key| key.id()).map_err(invalid)?);
            }
        }
        Ok(devices)
    }

    fn admits(&self, role: DeviceRole, identity_id: &[u8; 32]) -> bool {
        match role {
            DeviceRole::Publisher => self.publishers.contains(identity_id),
            DeviceRole::Viewer => self.viewers.contains(identity_id),
        }
    }
}

/// Successful native relay admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeAdmission {
    /// Endpoint role the session was admitted for.
    pub role: DeviceRole,
    /// Fingerprint of the identity the session proved it holds.
    pub identity_id: [u8; 32],
    /// Policy announced in the relay welcome.
    pub mode: RelayAccessMode,
}

/// Errors produced while admitting a native Noise peer.
#[derive(Debug, Error)]
pub enum NativeAccessError {
    /// Session hello requested the other listener's role.
    #[error("native session requested the wrong endpoint role")]
    WrongRole,
    /// The hello's identity did not sign this session's Noise keys.
    #[error("session did not prove possession of its identity: {0}")]
    Possession(#[from] IdentityError),
    /// Allowlist mode does not list this device for this endpoint.
    #[error("device is not on the relay allowlist")]
    NotAllowed,
    /// A line of the allowlist file is not a device key.
    #[error("allowlist line {0} is not a publisher or viewer device key")]
    InvalidDeviceKey(usize),
    /// In-process policy state was poisoned and cannot fail open.
    #[error("native relay access policy is unavailable")]
    Unavailable,
}

impl NativeAccessPolicy {
    /// Validates one hello against the role of its endpoint and the Noise static keys the
    /// handshake authenticated: the client's and this relay's own.
    ///
    /// Every mode first requires proof that the peer holds the identity it names. Catalog
    /// access and every other application operation must wait until this method succeeds.
    /// Relay admission does not imply publisher E2EE viewer approval.
    ///
    /// # Errors
    ///
    /// Returns an error for a wrong role, a missing or invalid possession proof, or a device
    /// absent from the allowlist.
    pub fn admit(
        &self,
        hello: &SessionHello,
        expected_role: DeviceRole,
        authenticated_noise_key: &[u8; 32],
        relay_noise_key: &[u8; 32],
    ) -> Result<NativeAdmission, NativeAccessError> {
        if hello.role != expected_role {
            return Err(NativeAccessError::WrongRole);
        }
        hello.verify_possession(authenticated_noise_key, relay_noise_key)?;
        let admission = NativeAdmission {
            role: expected_role,
            identity_id: hello.identity.id()?,
            mode: match self {
                Self::Public => RelayAccessMode::Public,
                Self::Allowlist { .. } => RelayAccessMode::Allowlist,
            },
        };
        self.ensure_active(admission)?;
        Ok(admission)
    }

    /// Replaces the allowlist with newly read file contents.
    ///
    /// # Errors
    ///
    /// Returns an error in public mode, for poisoned policy state, or for contents that do not
    /// fully validate; the previous list then stays in force.
    pub fn reload(&self, bytes: &[u8]) -> Result<(), NativeAccessError> {
        let Self::Allowlist { devices } = self else {
            return Err(NativeAccessError::Unavailable);
        };
        let parsed = AllowedDevices::parse(&String::from_utf8_lossy(bytes))?;
        *devices
            .write()
            .map_err(|_| NativeAccessError::Unavailable)? = parsed;
        Ok(())
    }

    /// Rechecks that an admitted session's device is still allowed.
    ///
    /// # Errors
    ///
    /// Returns an error once the device leaves the allowlist or policy state becomes
    /// unavailable.
    pub fn ensure_active(&self, admission: NativeAdmission) -> Result<(), NativeAccessError> {
        match self {
            Self::Public => Ok(()),
            Self::Allowlist { devices } => {
                let devices = devices.read().map_err(|_| NativeAccessError::Unavailable)?;
                if devices.admits(admission.role, &admission.identity_id) {
                    Ok(())
                } else {
                    Err(NativeAccessError::NotAllowed)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use glacialcast_protocol::identity::IdentitySecret;

    const RELAY_KEY: [u8; 32] = [7; 32];
    const CLIENT_KEY: [u8; 32] = [9; 32];

    fn allowlist(lines: &[String]) -> NativeAccessPolicy {
        NativeAccessPolicy::Allowlist {
            devices: Arc::new(RwLock::new(
                AllowedDevices::parse(&lines.join("\n")).unwrap(),
            )),
        }
    }

    fn hello(identity: &IdentitySecret, role: DeviceRole) -> SessionHello {
        SessionHello::new(identity, role, &CLIENT_KEY, &RELAY_KEY).unwrap()
    }

    fn viewer_key(viewer: &IdentitySecret) -> String {
        viewer
            .public()
            .unwrap()
            .to_device_key(DeviceRole::Viewer)
            .unwrap()
    }

    #[test]
    fn allowlist_admits_only_listed_devices_on_their_own_endpoint() {
        let (viewer, stranger) = (IdentitySecret::generate(), IdentitySecret::generate());
        let policy = allowlist(&["# desk viewer".into(), String::new(), viewer_key(&viewer)]);
        let admit = |hello: &SessionHello, role| policy.admit(hello, role, &CLIENT_KEY, &RELAY_KEY);
        let admission = admit(&hello(&viewer, DeviceRole::Viewer), DeviceRole::Viewer).unwrap();
        assert_eq!(admission.mode, RelayAccessMode::Allowlist);
        assert!(matches!(
            admit(&hello(&stranger, DeviceRole::Viewer), DeviceRole::Viewer),
            Err(NativeAccessError::NotAllowed)
        ));
        assert!(
            matches!(
                admit(
                    &hello(&viewer, DeviceRole::Publisher),
                    DeviceRole::Publisher
                ),
                Err(NativeAccessError::NotAllowed)
            ),
            "a viewer key must not open the publisher endpoint"
        );
        assert!(matches!(
            admit(&hello(&viewer, DeviceRole::Viewer), DeviceRole::Publisher),
            Err(NativeAccessError::WrongRole)
        ));
        policy.reload(b"").unwrap();
        assert!(
            policy.ensure_active(admission).is_err(),
            "a device removed from the list must lose its open session"
        );
    }

    #[test]
    fn identity_named_without_its_key_is_refused_in_every_mode() {
        let (holder, victim) = (IdentitySecret::generate(), IdentitySecret::generate());
        let mut claimed = hello(&holder, DeviceRole::Viewer);
        claimed.identity = victim.public().unwrap();
        for policy in [
            NativeAccessPolicy::Public,
            allowlist(&[viewer_key(&victim)]),
        ] {
            assert!(matches!(
                policy.admit(&claimed, DeviceRole::Viewer, &CLIENT_KEY, &RELAY_KEY),
                Err(NativeAccessError::Possession(_))
            ));
        }
        assert!(
            matches!(
                NativeAccessPolicy::Public.admit(
                    &hello(&holder, DeviceRole::Viewer),
                    DeviceRole::Viewer,
                    &[8; 32],
                    &RELAY_KEY
                ),
                Err(NativeAccessError::Possession(_))
            ),
            "a hello replayed over another client's Noise key must be refused"
        );
    }

    #[test]
    fn reload_replaces_the_list_only_when_the_new_one_is_valid() {
        let viewer = IdentitySecret::generate();
        let key = viewer_key(&viewer);
        let policy = allowlist(std::slice::from_ref(&key));
        let hello = hello(&viewer, DeviceRole::Viewer);
        let admitted = || policy.admit(&hello, DeviceRole::Viewer, &CLIENT_KEY, &RELAY_KEY);
        assert!(policy.reload(b"not a device key").is_err());
        assert!(
            admitted().is_ok(),
            "a rejected reload keeps the previous list"
        );
        policy.reload(b"# nobody\r\n").unwrap();
        assert!(admitted().is_err());
        policy.reload(format!("{key}\r\n").as_bytes()).unwrap();
        assert!(admitted().is_ok());
        assert!(NativeAccessPolicy::Public.reload(b"").is_err());
    }

    #[test]
    fn allowlist_with_a_malformed_line_is_rejected_whole() {
        let key = viewer_key(&IdentitySecret::generate());
        for bad in ["gcv1:AAAA", "not a key", &key[..key.len() - 2]] {
            assert!(matches!(
                AllowedDevices::parse(&format!("{key}\n{bad}\n")),
                Err(NativeAccessError::InvalidDeviceKey(2))
            ));
        }
    }
}
