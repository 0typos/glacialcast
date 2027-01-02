//! Decisions for one invitation. Nothing here opens a socket or reads the clock.
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    ops::BitAnd,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use axum::http::uri::Authority;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::{Action, Update, history::Playhead};

pub(super) const MAX_OUTPUTS: usize = 8;
const MAX_BROWSERS: usize = 32;
const REQUEST_LIFETIME: Duration = Duration::from_secs(120);

/// A single explicit, network-aligned private IPv4 subnet. A VPN can also
/// use private space, so "any private IP" is never an approval policy.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub(super) struct Lan {
    network: Ipv4Addr,
    prefix: u32,
}

impl TryFrom<String> for Lan {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self> {
        let (network, prefix) = value
            .split_once('/')
            .context("use a LAN such as 192.168.1.0/24")?;
        let lan = Lan {
            network: network.parse()?,
            prefix: prefix.parse()?,
        };
        ensure!((1..=32).contains(&lan.prefix), "invalid LAN prefix length");
        ensure!(
            lan.network.is_private()
                && lan.contains(lan.network.into())
                && Ipv4Addr::from_bits(lan.network.to_bits() | !lan.mask()).is_private(),
            "use a private IPv4 network address with no host bits"
        );
        Ok(lan)
    }
}

impl From<Lan> for String {
    fn from(lan: Lan) -> String {
        format!("{}/{}", lan.network, lan.prefix)
    }
}

impl Lan {
    fn mask(self) -> u32 {
        u32::MAX << (32 - self.prefix)
    }

    fn contains(self, address: IpAddr) -> bool {
        matches!(address, IpAddr::V4(ip) if ip.to_bits().bitand(self.mask()) == self.network.to_bits())
    }
}

/// An empty output list requests a fresh portal
/// choice on a portal desktop. A named-output desktop requires a selection.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    pub origin: String,
    pub outputs: Vec<String>,
    pub fps: f64,
    pub auto_approve: Option<Lan>,

    #[serde(default = "default_edge")]
    pub max_edge: u32,

    #[serde(default = "default_quality")]
    pub jpeg_quality: u8,

    #[serde(default)]
    pub playback_disk_mib: u32,

    #[serde(default = "default_recording_limit")]
    pub recording_disk_mib: u32,
}

fn default_recording_limit() -> u32 {
    2048
}

fn default_edge() -> u32 {
    2560
}

fn default_quality() -> u8 {
    85
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            origin: String::new(),
            outputs: Vec::new(),
            fps: 1.0,
            auto_approve: None,
            max_edge: default_edge(),
            jpeg_quality: default_quality(),
            playback_disk_mib: 0,
            recording_disk_mib: default_recording_limit(),
        }
    }
}

impl Settings {
    pub fn disk_limit(&self) -> u64 {
        u64::from(self.playback_disk_mib) * 1024 * 1024
    }

    pub fn recording_limit(&self) -> u64 {
        u64::from(self.recording_disk_mib) * 1024 * 1024
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.recording_disk_mib > 0,
            "saved recordings need at least 1 MiB"
        );
        if !self.origin.is_empty() {
            let name = self
                .origin
                .strip_prefix("https://")
                .context("use an HTTPS origin such as https://desk.example")?;
            let authority: Authority = name
                .parse()
                .context("use just the HTTPS host and optional port")?;
            let host = authority.host();
            ensure!(
                !name.contains('@')
                    && name.len() <= 260
                    && !name.ends_with(':')
                    && (host.parse::<std::net::Ipv6Addr>().is_ok()
                        || (host.starts_with('[')
                            && host.ends_with(']')
                            && host[1..host.len() - 1]
                                .parse::<std::net::Ipv6Addr>()
                                .is_ok())
                        || host.split('.').all(|part| (1..=63).contains(&part.len())
                            && !part.starts_with('-')
                            && !part.ends_with('-')
                            && part.bytes().all(|b| b.is_ascii_lowercase()
                                || b.is_ascii_digit()
                                || b == b'-'))),
                "use a valid HTTPS hostname without credentials or a path"
            );
            if name.len() > host.len() {
                let port = authority.port_u16().context("invalid HTTPS port")?;
                ensure!(
                    port != 0 && port != 443 && name == format!("{host}:{port}"),
                    "use a nonzero port or omit the default HTTPS port"
                );
            }
        }
        ensure!(
            (0.5..=15.).contains(&self.fps),
            "FPS must be between 0.5 and 15"
        );
        ensure!(
            (320..=4096).contains(&self.max_edge),
            "longest edge must be between 320 and 4096 pixels"
        );
        ensure!(
            (1..=100).contains(&self.jpeg_quality),
            "JPEG quality must be between 1 and 100"
        );
        ensure!(
            self.outputs.len() <= MAX_OUTPUTS,
            "choose up to {MAX_OUTPUTS} screens"
        );
        for (index, name) in self.outputs.iter().enumerate() {
            ensure!(
                !name.is_empty()
                    && name.len() <= 128
                    && !name.chars().any(char::is_control)
                    && !self.outputs[..index].contains(name),
                "invalid or duplicate screen name"
            );
        }
        Ok(())
    }

    /// Resolve "all" at save time. Hotplugging never enlarges a saved share.
    pub fn updated(&self, update: Update, available: Option<&[String]>) -> Result<Self> {
        let mut next = self.clone();
        if let Some(origin) = update.origin {
            let origin = origin
                .strip_suffix('/')
                .unwrap_or(&origin)
                .to_ascii_lowercase();
            next.origin = origin.strip_suffix(":443").unwrap_or(&origin).to_owned();
        }
        if let Some(fps) = update.fps {
            next.fps = fps;
        }
        if let Some(edge) = update.max_edge {
            next.max_edge = edge;
        }
        if let Some(quality) = update.jpeg_quality {
            next.jpeg_quality = quality;
        }
        if let Some(mib) = update.playback_disk_mib {
            next.playback_disk_mib = mib;
        }
        if let Some(mib) = update.recording_disk_mib {
            next.recording_disk_mib = mib;
        }
        if let Some(network) = update.auto_approve {
            next.auto_approve = match network.trim() {
                "" | "off" => None,
                value => Some(Lan::try_from(value.to_owned())?),
            };
        }
        if update.portal {
            ensure!(
                !update.all_monitors && update.outputs.is_empty() && available.is_none(),
                "portal selection requires a portal desktop and no named screens"
            );
            next.outputs.clear();
        } else if update.all_monitors || !update.outputs.is_empty() {
            ensure!(
                !update.all_monitors || update.outputs.is_empty(),
                "choose all screens or a list"
            );
            let available =
                available.context("choose screens in the desktop portal when starting")?;
            next.outputs = if update.all_monitors {
                available.to_vec()
            } else {
                update.outputs
            };
            next.check_outputs(available)?;
        }
        next.validate()?;
        Ok(next)
    }

    pub fn check_outputs(&self, available: &[String]) -> Result<()> {
        ensure!(
            !self.outputs.is_empty(),
            "select at least one screen in the UI or with --all-monitors"
        );
        for output in &self.outputs {
            ensure!(
                available.contains(output),
                "screen {output} is unavailable, check the selection"
            );
        }
        Ok(())
    }
}

/// The proxy also restricts clients to the site's actual LAN and VPN.
pub(super) fn private_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || matches!(v4.octets(), [100, 64..=127, _, _])
        }
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_loopback(),
    }
}

pub(super) fn matches_secret(supplied: &str, expected: &str) -> bool {
    supplied.as_bytes().ct_eq(expected.as_bytes()).into()
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub(super) enum Admission {
    Pending,
    Approved,
    Lan,
}

/// Public to the authenticated presenter, except for the connection's key.
#[derive(Clone, Serialize)]
pub(super) struct Browser {
    pub code: u32,

    pub address: IpAddr,

    pub admission: Admission,

    #[serde(skip)]
    pub key: String,

    #[serde(skip)]
    pub playhead: Playhead,

    #[serde(skip)]
    pub generation: u64,

    #[serde(skip)]
    expires: Instant,
}

impl Browser {
    pub fn current(&self, now: Instant) -> bool {
        self.admission != Admission::Pending || now < self.expires
    }
}

#[derive(Default)]
pub(super) struct Audience {
    pub browsers: Vec<Browser>,
    require_approval: HashSet<IpAddr>,
}

impl Audience {
    /// The caller checks the live invitation under the same lock before entry.
    pub fn join(
        &mut self,
        code: u32,
        address: IpAddr,
        key: String,
        lan: Option<Lan>,
        now: Instant,
    ) -> Result<()> {
        self.browsers.retain(|b| b.current(now));
        ensure!(self.browsers.len() < MAX_BROWSERS, "too many viewers");
        let automatic = lan.is_some_and(|net| net.contains(address))
            && !self.require_approval.contains(&address);
        self.browsers.push(Browser {
            code,
            address,
            key,
            playhead: Playhead::Live,
            generation: 0,
            expires: now + REQUEST_LIFETIME,
            admission: if automatic {
                Admission::Lan
            } else {
                Admission::Pending
            },
        });
        Ok(())
    }

    pub fn decide(&mut self, action: &Action, now: Instant) -> Result<()> {
        let code = match action {
            Action::Approve { code } | Action::Deny { code } | Action::Revoke { code } => *code,
            _ => unreachable!("only viewer decisions are routed to the audience"),
        };
        let index = self
            .browsers
            .iter()
            .position(|b| b.code == code && b.current(now))
            .context("that viewer has left or the request expired")?;
        let browser = &mut self.browsers[index];
        let pending = browser.admission == Admission::Pending;
        match action {
            Action::Approve { .. } if pending => browser.admission = Admission::Approved,
            Action::Deny { .. } if pending => {
                self.browsers.remove(index);
            }
            Action::Revoke { .. } if !pending => {
                self.require_approval.insert(browser.address);
                self.browsers.remove(index);
            }
            _ => anyhow::bail!("that viewer's approval status changed"),
        }
        Ok(())
    }

    pub fn can_fetch(&self, key: &str, ip: IpAddr) -> bool {
        self.browsers.iter().any(|b| {
            b.address == ip && b.admission != Admission::Pending && matches_secret(key, &b.key)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn only_explicit_network_aligned_private_lans_auto_approve() {
        let lan = Lan::try_from("192.168.9.128/25".to_owned()).unwrap();
        assert!(lan.contains(ip("192.168.9.128")));
        assert!(lan.contains(ip("192.168.9.255")));
        for address in [
            "192.168.9.127",
            "192.168.10.0",
            "10.0.0.1",
            "100.70.0.2",
            "127.0.0.1",
            "fd00::2",
        ] {
            assert!(!lan.contains(ip(address)), "{address}");
        }
        for network in [
            "",
            "10.0.0.0",
            "10.0.0.0/",
            "10.0.0.0/33",
            "10.1.0.0/8",
            "10.0.0.0/7",
            "0.0.0.0/0",
            "192.168.0.0/16x",
            "127.0.0.1/32",
            "172.16.0.0/11",
            "192.0.2.0/24",
            "100.64.0.0/10",
            "fd00::/8",
        ] {
            assert!(Lan::try_from(network.to_owned()).is_err(), "{network}");
        }
    }

    #[test]
    fn settings_round_trip_and_only_save_the_named_outputs() {
        let names = ["DP-3".into(), "DP-1".into()];
        let saved = Settings::default()
            .updated(
                Update {
                    origin: Some("https://Desk.Example:443/".into()),
                    all_monitors: true,
                    fps: Some(0.5),
                    auto_approve: Some("172.16.0.0/12".into()),
                    ..Default::default()
                },
                Some(&names),
            )
            .unwrap();
        let text = toml::to_string(&saved).unwrap();
        let restored: Settings = toml::from_str(&text).unwrap();
        assert_eq!(restored.origin, "https://desk.example");
        assert_eq!(restored.outputs, names);
        assert_eq!(restored.fps, 0.5);
        assert!(restored.auto_approve.unwrap().contains(ip("172.31.1.2")));
        let mut changed = names.to_vec();
        changed.push("DP-2".to_owned());
        restored.check_outputs(&changed).unwrap();
        assert!(!restored.outputs.contains(&changed[2]));
        assert!(restored.check_outputs(&changed[1..]).is_err());
        assert!(
            restored
                .updated(
                    Update {
                        outputs: vec!["DP-3".into(), "DP-3".into()],
                        ..Default::default()
                    },
                    Some(&names)
                )
                .is_err()
        );
        let reset = restored
            .updated(
                Update {
                    portal: true,
                    auto_approve: Some("off".into()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert!(reset.outputs.is_empty() && reset.auto_approve.is_none());
        assert!(reset.check_outputs(&names).is_err());
    }

    #[test]
    fn old_settings_keep_ram_only_and_disk_budget_is_explicit() {
        let old: Settings =
            toml::from_str("origin = 'https://desk.example'\noutputs = []\nfps = 1.0").unwrap();
        assert_eq!(old.recording_limit(), 2_147_483_648);
        assert!(matches!(
            serde_json::from_str::<Action>(r#"{"command":"start"}"#).unwrap(),
            Action::Start { record: false }
        ));
        assert!(
            old.updated(
                Update {
                    recording_disk_mib: Some(0),
                    ..Default::default()
                },
                None
            )
            .is_err()
        );
        assert_eq!(
            (old.disk_limit(), old.max_edge, old.jpeg_quality),
            (0, 2560, 85)
        );
        let saved = old
            .updated(
                Update {
                    playback_disk_mib: Some(2048),
                    recording_disk_mib: Some(37),
                    jpeg_quality: Some(96),
                    max_edge: Some(3840),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let saved: Settings = toml::from_str(&toml::to_string(&saved).unwrap()).unwrap();
        assert_eq!(saved.disk_limit(), 2_147_483_648);
        assert_eq!(saved.recording_limit(), 37 * 1024 * 1024);
        let off = saved
            .updated(
                Update {
                    playback_disk_mib: Some(0),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(
            (off.disk_limit(), off.max_edge, off.jpeg_quality),
            (0, 3840, 96)
        );
        for (quality, edge) in [(0, 2560), (101, 2560), (85, 319), (85, 4097)] {
            assert!(
                off.updated(
                    Update {
                        jpeg_quality: Some(quality),
                        max_edge: Some(edge),
                        ..Default::default()
                    },
                    None
                )
                .is_err()
            );
        }
        for bad in ["-1", "1.2", "4294967296", "1e5", r#"0,"extra":true"#] {
            let json = format!(r#"{{"command":"set","playback_disk_mib":{bad}}}"#);
            assert!(serde_json::from_str::<Action>(&json).is_err(), "{json}");
        }
    }

    #[test]
    fn reject_invalid_origins_and_out_of_range_rates() {
        for origin in [
            "http://desk",
            "https://",
            "https://user@desk",
            "https://desk/a",
            "https://desk?query",
            "https://desk#key",
            "https://desk:0",
            "https://desk:65536",
            "https://desk:abc",
            "https://desk:",
            "https://desk\\other",
            "https://desk..example",
        ] {
            let settings = Settings {
                origin: origin.into(),
                ..Default::default()
            };
            assert!(settings.validate().is_err(), "{origin}");
        }
        for origin in [
            "https://desk.example",
            "https://localhost:8443",
            "https://[fd00::1]:4443",
        ] {
            Settings {
                origin: origin.into(),
                ..Default::default()
            }
            .validate()
            .unwrap();
        }
        for fps in [f64::NAN, f64::INFINITY, 0.499, 15.01] {
            assert!(
                Settings {
                    fps,
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
    }

    #[test]
    fn revoke_cancels_one_grant_and_suppresses_automatic_reentry() {
        let mut audience = Audience::default();
        let now = Instant::now();
        let lan = Some(Lan::try_from("192.168.1.0/24".to_owned()).unwrap());
        let address = ip("192.168.1.10");
        let vpn = ip("10.1.0.8");
        audience.join(1, address, "first".into(), lan, now).unwrap();
        audience
            .join(2, address, "second".into(), lan, now)
            .unwrap();
        audience.join(3, vpn, "third".into(), lan, now).unwrap();
        assert!(audience.can_fetch("first", address));
        assert!(!audience.can_fetch("first", vpn));
        assert!(!audience.can_fetch("third", vpn));
        assert!(audience.decide(&Action::Deny { code: 1 }, now).is_err());
        audience.decide(&Action::Approve { code: 3 }, now).unwrap();
        assert!(audience.can_fetch("third", vpn));
        audience.decide(&Action::Revoke { code: 1 }, now).unwrap();
        audience.join(4, address, "new".into(), lan, now).unwrap();
        assert!(!audience.can_fetch("first", address));
        assert!(!audience.can_fetch("new", address));
        assert!(audience.can_fetch("second", address));
        assert!(audience.decide(&Action::Approve { code: 1 }, now).is_err());
        audience.decide(&Action::Approve { code: 4 }, now).unwrap();
        assert!(audience.can_fetch("new", address));
    }

    #[test]
    fn approval_checks_expiry_even_before_the_next_heartbeat() {
        let mut audience = Audience::default();
        let now = Instant::now();
        for i in 0..MAX_BROWSERS {
            audience
                .join(i as u32, ip("10.0.1.1"), format!("key-{i}"), None, now)
                .unwrap();
        }
        assert!(
            audience
                .join(99, ip("10.0.1.2"), "key".into(), None, now)
                .is_err()
        );
        let expired = now + REQUEST_LIFETIME;
        assert!(
            audience
                .decide(&Action::Approve { code: 0 }, expired)
                .is_err()
        );
        audience
            .join(99, ip("10.0.1.2"), "key".into(), None, expired)
            .unwrap();
        assert_eq!(audience.browsers.len(), 1);
        audience
            .decide(&Action::Deny { code: 99 }, expired)
            .unwrap();
        assert!(!audience.can_fetch("key", ip("10.0.1.2")));
    }
}
