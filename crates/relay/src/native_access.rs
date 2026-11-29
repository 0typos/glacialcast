//! Independent public, allowlisted, or native-credential admission for relay endpoints.

use glacialcast_protocol::{
    credential::{CertificateAuthorityPublic, CredentialError, CredentialRole, RevocationList},
    identity::{IdentityError, IdentityPublic},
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
    /// Require a credential from the configured relay-access CA.
    Signed {
        /// Public relay-access certificate authority.
        authority: CertificateAuthorityPublic,
        /// Optional current signed credential revocation list.
        revocations: Arc<RwLock<Option<RevocationList>>>,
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
                let publisher = IdentityPublic::from_device_key(line, CredentialRole::Publisher);
                devices
                    .publishers
                    .insert(publisher.and_then(|key| key.id()).map_err(invalid)?);
            } else {
                let viewer = IdentityPublic::from_device_key(line, CredentialRole::Viewer);
                devices
                    .viewers
                    .insert(viewer.and_then(|key| key.id()).map_err(invalid)?);
            }
        }
        Ok(devices)
    }

    fn admits(&self, role: CredentialRole, identity_id: &[u8; 32]) -> bool {
        match role {
            CredentialRole::Publisher => self.publishers.contains(identity_id),
            CredentialRole::Viewer => self.viewers.contains(identity_id),
        }
    }
}

/// Successful native relay admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeAdmission {
    /// Endpoint role the session was admitted for.
    pub role: CredentialRole,
    /// Fingerprint of the identity the session proved it holds.
    pub identity_id: [u8; 32],
    /// Policy announced in the relay welcome.
    pub mode: RelayAccessMode,
    /// Exclusive credential expiry; present only in signed mode.
    pub expires_at_ms: Option<i64>,
    /// Signed credential serial; present only in signed mode.
    pub credential_serial: Option<[u8; 16]>,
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
    /// Signed mode requires a credential.
    #[error("native relay credential is required")]
    MissingCredential,
    /// Credential issuer, signature, role, key binding, validity, or revocation failed.
    #[error("native relay credential rejected: {0}")]
    Credential(#[from] CredentialError),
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
    /// Returns an error for a wrong role, a missing or invalid possession proof, a device
    /// absent from the allowlist, or a missing, invalid, expired, or revoked credential.
    pub fn admit(
        &self,
        hello: &SessionHello,
        expected_role: CredentialRole,
        authenticated_noise_key: &[u8; 32],
        relay_noise_key: &[u8; 32],
        now_ms: i64,
    ) -> Result<NativeAdmission, NativeAccessError> {
        if hello.role != expected_role {
            return Err(NativeAccessError::WrongRole);
        }
        hello.verify_possession(authenticated_noise_key, relay_noise_key)?;
        let identity_id = hello.identity.id()?;
        match self {
            Self::Public => Ok(NativeAdmission {
                role: expected_role,
                identity_id,
                mode: RelayAccessMode::Public,
                expires_at_ms: None,
                credential_serial: None,
            }),
            Self::Allowlist { devices } => {
                let devices = devices.read().map_err(|_| NativeAccessError::Unavailable)?;
                if !devices.admits(expected_role, &identity_id) {
                    return Err(NativeAccessError::NotAllowed);
                }
                Ok(NativeAdmission {
                    role: expected_role,
                    identity_id,
                    mode: RelayAccessMode::Allowlist,
                    expires_at_ms: None,
                    credential_serial: None,
                })
            }
            Self::Signed {
                authority,
                revocations,
            } => {
                let credential = hello
                    .credential
                    .as_ref()
                    .ok_or(NativeAccessError::MissingCredential)?;
                if credential.body.identity != hello.identity {
                    return Err(NativeAccessError::Credential(
                        CredentialError::InvalidMetadata(
                            "credential application identity differs from session",
                        ),
                    ));
                }
                let revocations = revocations
                    .read()
                    .map_err(|_| NativeAccessError::Unavailable)?;
                credential.verify_at(
                    authority,
                    revocations.as_ref(),
                    expected_role,
                    authenticated_noise_key,
                    now_ms,
                )?;
                Ok(NativeAdmission {
                    role: expected_role,
                    identity_id,
                    mode: RelayAccessMode::Signed,
                    expires_at_ms: Some(credential.body.not_after_ms),
                    credential_serial: Some(credential.body.serial),
                })
            }
        }
    }

    /// Replaces the current signed revocation list after full verification.
    ///
    /// # Errors
    ///
    /// Returns an error for public mode, an invalid list, or poisoned policy state.
    pub fn replace_revocations(
        &self,
        revocations: Option<RevocationList>,
        now_ms: i64,
    ) -> Result<(), NativeAccessError> {
        let Self::Signed {
            authority,
            revocations: current,
        } = self
        else {
            return Err(NativeAccessError::Unavailable);
        };
        if let Some(list) = &revocations {
            list.verify_at(authority, now_ms)?;
        }
        *current
            .write()
            .map_err(|_| NativeAccessError::Unavailable)? = revocations;
        Ok(())
    }

    /// Replaces the allowlist with a newly parsed one.
    ///
    /// # Errors
    ///
    /// Returns an error outside allowlist mode or for poisoned policy state.
    pub fn replace_allowed_devices(
        &self,
        devices: AllowedDevices,
    ) -> Result<(), NativeAccessError> {
        let Self::Allowlist { devices: current } = self else {
            return Err(NativeAccessError::Unavailable);
        };
        *current
            .write()
            .map_err(|_| NativeAccessError::Unavailable)? = devices;
        Ok(())
    }

    /// Applies new contents of the policy's operator-maintained file: the device list in
    /// allowlist mode, the signed revocation list in signed mode.
    ///
    /// # Errors
    ///
    /// Returns an error in public mode or for contents that do not fully validate; the
    /// previous list then stays in force.
    pub fn reload(&self, bytes: &[u8], now_ms: i64) -> Result<(), NativeAccessError> {
        match self {
            Self::Public => Err(NativeAccessError::Unavailable),
            Self::Allowlist { .. } => self
                .replace_allowed_devices(AllowedDevices::parse(&String::from_utf8_lossy(bytes))?),
            Self::Signed { .. } => {
                self.replace_revocations(Some(RevocationList::decode(bytes)?), now_ms)
            }
        }
    }

    /// Rechecks expiry and live revocation state for an admitted session.
    ///
    /// # Errors
    ///
    /// Returns an error once the device leaves the allowlist, the credential expires or is
    /// revoked, or policy state becomes unavailable.
    pub fn ensure_active(
        &self,
        admission: NativeAdmission,
        now_ms: i64,
    ) -> Result<(), NativeAccessError> {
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
            Self::Signed {
                authority,
                revocations,
            } => {
                if admission
                    .expires_at_ms
                    .is_none_or(|expiry| now_ms >= expiry)
                {
                    return Err(CredentialError::Expired.into());
                }
                let serial = admission
                    .credential_serial
                    .ok_or(NativeAccessError::Unavailable)?;
                let current = revocations
                    .read()
                    .map_err(|_| NativeAccessError::Unavailable)?;
                if let Some(list) = current.as_ref() {
                    list.verify_at(authority, now_ms)?;
                    if list.body.serials.binary_search(&serial).is_ok() {
                        return Err(CredentialError::Revoked.into());
                    }
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use glacialcast_protocol::{
        credential::{CertificateAuthoritySecret, CredentialRequest},
        identity::IdentitySecret,
    };

    const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
    const RELAY_KEY: [u8; 32] = [7; 32];

    fn allowlist(lines: &[String]) -> NativeAccessPolicy {
        NativeAccessPolicy::Allowlist {
            devices: Arc::new(RwLock::new(
                AllowedDevices::parse(&lines.join("\n")).unwrap(),
            )),
        }
    }

    #[test]
    fn allowlist_admits_only_listed_devices_on_their_own_endpoint() {
        let (viewer, stranger) = (IdentitySecret::generate(), IdentitySecret::generate());
        let key = viewer
            .public()
            .unwrap()
            .to_device_key(CredentialRole::Viewer)
            .unwrap();
        let policy = allowlist(&["# desk viewer".into(), String::new(), key]);
        let hello =
            |identity, role| SessionHello::new(identity, role, &[9; 32], &RELAY_KEY, None).unwrap();
        let admit = |hello: &SessionHello, role| policy.admit(hello, role, &[9; 32], &RELAY_KEY, 0);
        let admission = admit(
            &hello(&viewer, CredentialRole::Viewer),
            CredentialRole::Viewer,
        )
        .unwrap();
        assert_eq!(admission.mode, RelayAccessMode::Allowlist);
        assert!(matches!(
            admit(
                &hello(&stranger, CredentialRole::Viewer),
                CredentialRole::Viewer
            ),
            Err(NativeAccessError::NotAllowed)
        ));
        assert!(
            matches!(
                admit(
                    &hello(&viewer, CredentialRole::Publisher),
                    CredentialRole::Publisher
                ),
                Err(NativeAccessError::NotAllowed)
            ),
            "a viewer key must not open the publisher endpoint"
        );
        policy
            .replace_allowed_devices(AllowedDevices::default())
            .unwrap();
        assert!(
            policy.ensure_active(admission, 0).is_err(),
            "a device removed from the list must lose its open session"
        );
    }

    #[test]
    fn identity_named_without_its_key_is_refused_in_every_mode() {
        let (holder, victim) = (IdentitySecret::generate(), IdentitySecret::generate());
        let victim_key = victim
            .public()
            .unwrap()
            .to_device_key(CredentialRole::Viewer)
            .unwrap();
        let mut hello =
            SessionHello::new(&holder, CredentialRole::Viewer, &[9; 32], &RELAY_KEY, None).unwrap();
        hello.identity = victim.public().unwrap();
        for policy in [NativeAccessPolicy::Public, allowlist(&[victim_key])] {
            assert!(matches!(
                policy.admit(&hello, CredentialRole::Viewer, &[9; 32], &RELAY_KEY, 0),
                Err(NativeAccessError::Possession(_))
            ));
        }
    }

    #[test]
    fn reload_replaces_the_list_only_when_the_new_one_is_valid() {
        let viewer = IdentitySecret::generate();
        let key = viewer
            .public()
            .unwrap()
            .to_device_key(CredentialRole::Viewer)
            .unwrap();
        let policy = allowlist(std::slice::from_ref(&key));
        let hello =
            SessionHello::new(&viewer, CredentialRole::Viewer, &[9; 32], &RELAY_KEY, None).unwrap();
        let admitted = || policy.admit(&hello, CredentialRole::Viewer, &[9; 32], &RELAY_KEY, 0);
        assert!(policy.reload(b"not a device key", 0).is_err());
        assert!(
            admitted().is_ok(),
            "a rejected reload keeps the previous list"
        );
        policy.reload(b"# nobody\r\n", 0).unwrap();
        assert!(admitted().is_err());
        policy.reload(format!("{key}\r\n").as_bytes(), 0).unwrap();
        assert!(admitted().is_ok());
        assert!(NativeAccessPolicy::Public.reload(b"", 0).is_err());
    }

    #[test]
    fn allowlist_with_a_malformed_line_is_rejected_whole() {
        let viewer = IdentitySecret::generate().public().unwrap();
        let key = viewer.to_device_key(CredentialRole::Viewer).unwrap();
        for bad in ["gcv1:AAAA", "not a key", &key[..key.len() - 2]] {
            assert!(matches!(
                AllowedDevices::parse(&format!("{key}\n{bad}\n")),
                Err(NativeAccessError::InvalidDeviceKey(2))
            ));
        }
    }

    fn signed_hello(
        role: CredentialRole,
    ) -> (
        NativeAccessPolicy,
        SessionHello,
        [u8; 32],
        CertificateAuthoritySecret,
    ) {
        let authority = CertificateAuthoritySecret::generate();
        let identity = IdentitySecret::generate();
        let noise_key = [9; 32];
        let request = CredentialRequest::new(
            &identity,
            "device".into(),
            role,
            noise_key,
            1_000,
            1_000 + DAY_MS,
        )
        .unwrap();
        let credential = authority
            .issue(&request, 2_000, 2_000 + DAY_MS, DAY_MS)
            .unwrap();
        (
            NativeAccessPolicy::Signed {
                authority: authority.public(),
                revocations: Arc::new(RwLock::new(None)),
            },
            SessionHello::new(&identity, role, &noise_key, &RELAY_KEY, Some(credential)).unwrap(),
            noise_key,
            authority,
        )
    }

    #[test]
    fn signed_mode_binds_role_noise_key_expiry_and_revocation() {
        let (policy, hello, noise_key, authority) = signed_hello(CredentialRole::Viewer);
        let admission = policy
            .admit(
                &hello,
                CredentialRole::Viewer,
                &noise_key,
                &RELAY_KEY,
                3_000,
            )
            .unwrap();
        assert_eq!(admission.mode, RelayAccessMode::Signed);
        assert!(
            policy
                .admit(
                    &hello,
                    CredentialRole::Publisher,
                    &noise_key,
                    &RELAY_KEY,
                    3_000
                )
                .is_err()
        );
        assert!(
            policy
                .admit(&hello, CredentialRole::Viewer, &[8; 32], &RELAY_KEY, 3_000)
                .is_err()
        );
        assert!(
            policy
                .admit(
                    &hello,
                    CredentialRole::Viewer,
                    &noise_key,
                    &RELAY_KEY,
                    2_000 + DAY_MS,
                )
                .is_err()
        );

        let credential = hello.credential.as_ref().unwrap();
        let revocations = authority
            .sign_revocations(2_000, 2_000 + DAY_MS, vec![credential.body.serial])
            .unwrap();
        let revoked = NativeAccessPolicy::Signed {
            authority: authority.public(),
            revocations: Arc::new(RwLock::new(Some(revocations))),
        };
        assert!(
            revoked
                .admit(
                    &hello,
                    CredentialRole::Viewer,
                    &noise_key,
                    &RELAY_KEY,
                    3_000
                )
                .is_err()
        );
    }

    #[test]
    fn signed_mode_requires_credentials_while_public_mode_does_not() {
        let (signed, mut hello, noise_key, _) = signed_hello(CredentialRole::Viewer);
        hello.credential = None;
        assert!(
            signed
                .admit(
                    &hello,
                    CredentialRole::Viewer,
                    &noise_key,
                    &RELAY_KEY,
                    3_000
                )
                .is_err()
        );
        assert!(
            NativeAccessPolicy::Public
                .admit(
                    &hello,
                    CredentialRole::Viewer,
                    &noise_key,
                    &RELAY_KEY,
                    3_000
                )
                .is_ok()
        );
    }

    #[test]
    fn admitted_session_is_rejected_after_live_revocation() {
        let (policy, hello, noise_key, authority) = signed_hello(CredentialRole::Viewer);
        let admission = policy
            .admit(
                &hello,
                CredentialRole::Viewer,
                &noise_key,
                &RELAY_KEY,
                3_000,
            )
            .unwrap();
        assert!(policy.ensure_active(admission, 3_000).is_ok());

        let serial = hello.credential.as_ref().unwrap().body.serial;
        let revocations = authority
            .sign_revocations(3_000, 3_000 + DAY_MS, vec![serial])
            .unwrap();
        policy
            .replace_revocations(Some(revocations), 3_000)
            .unwrap();

        assert!(matches!(
            policy.ensure_active(admission, 3_000),
            Err(NativeAccessError::Credential(CredentialError::Revoked))
        ));
    }
}
