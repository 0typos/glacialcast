//! Publisher-side durable viewer grants and their administration commands.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use glacialcast_protocol::{
    NoiseKeypair, NoiseSocket,
    credential::{CredentialRequest, CredentialRole, NativeCredential},
    envelope::KeyEnvelope,
    identity::{IdentityPublic, IdentitySecret, load_or_create_identity},
    initiator_handshake_xx, load_or_create_noise_keypair,
    private_state::{PrivateLockMode, lock_private, read_private, replace_private},
    trust::KnownRelays,
    wire::{PublisherMessage, RelayPublisherMessage, SessionHello},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};
use tokio::{net::TcpStream, sync::watch};
use tracing::warn;
use uuid::Uuid;

const STATE_VERSION: u16 = 4;
const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CREDENTIAL_BYTES: usize = 64 * 1024;
const CREDENTIAL_REQUEST_LIFETIME_MS: i64 = 24 * 60 * 60 * 1_000;
const NETWORK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

#[derive(Debug, Parser)]
#[command(version, about = "Manage native GlacialCast viewer grants")]
struct AdminArgs {
    /// Private publisher state directory.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: AdminCommand,
}

#[derive(Debug, Subcommand)]
enum AdminCommand {
    /// Grant a viewer device access, and print this publisher's key for that viewer to trust.
    Allow {
        /// Viewer device key printed by `gcview --identity`.
        viewer: String,
        /// Grant only this stream instead of every stream this publisher sends.
        #[arg(long)]
        stream: Option<Uuid>,
    },
    /// Revoke a viewer by device key, identity ID, or unique ID prefix.
    Revoke {
        viewer: String,
        /// Revoke only this stream's grant instead of every grant the viewer holds.
        #[arg(long)]
        stream: Option<Uuid>,
    },
    /// List the viewer devices that hold a grant.
    Viewers,
    /// Print this publisher's device key, for a relay allowlist or `gcview --trust`.
    Identity,
    /// Create a publisher request for an offline relay-access CA.
    CredentialRequest {
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "gcpub")]
        subject: String,
    },
}

/// Durable viewer grants, and the retained keys still owed to newly granted viewers.
#[derive(Debug, Deserialize, Serialize)]
pub(super) struct PublisherState {
    version: u16,
    approved: Vec<StreamGrant>,
    history_outbox: Vec<StreamGrant>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct StreamGrant {
    stream_id: Uuid,
    viewer: IdentityPublic,
}

/// Stream id of a grant that covers every stream this publisher sends.
// shortcut: a reserved id rather than its own field; give grants a scope enum if a third kind
// of scope is ever needed.
const ALL_STREAMS: Uuid = Uuid::nil();

impl StreamGrant {
    /// Whether this grant lets its viewer decrypt `stream_id`.
    fn covers(&self, stream_id: Uuid) -> bool {
        self.stream_id == ALL_STREAMS || self.stream_id == stream_id
    }

    /// Canonical order of grants in the state file.
    fn order(&self) -> (Uuid, [u8; 32], [u8; 32]) {
        (self.stream_id, self.viewer.signing_key, self.viewer.kem_key)
    }
}

impl Default for PublisherState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            approved: Vec::new(),
            history_outbox: Vec::new(),
        }
    }
}

/// What the retained-key worker needs to reach the relay as this publisher.
struct Profile {
    relay: String,
    state_dir: PathBuf,
    identity: IdentitySecret,
    noise: NoiseKeypair,
    credential: Option<NativeCredential>,
    pin: Option<[u8; 32]>,
}

pub(super) fn is_admin_command() -> bool {
    std::env::args().skip(1).any(|argument| {
        matches!(
            argument.as_str(),
            "allow" | "revoke" | "viewers" | "identity" | "credential-request"
        )
    })
}

/// Fails when the viewer grants in `state_dir` cannot be used as they are: a policy file of an
/// earlier version is present, or the grant state is unreadable. Called before publishing.
pub(super) fn check_grants(state_dir: &Path) -> Result<()> {
    refuse_removed_policy_file(state_dir)?;
    load_state(&state_dir.join("publisher-state.bin")).map(drop)
}

pub(super) fn run() -> Result<()> {
    let args = AdminArgs::parse();
    let state_dir = args.state_dir.unwrap_or_else(super::client_state_dir);
    std::fs::create_dir_all(&state_dir)?;
    refuse_removed_policy_file(&state_dir)?;
    let identity = load_or_create_identity(&state_dir.join("native-identity.key"))?;
    execute(&state_dir, &identity, args.command)
}

/// Fails while the viewer approval policy file of earlier versions is still present.
///
/// That file could approve every requester (`open`) or a certificate authority's devices. It
/// has no effect any more, and an operator who relied on it must learn that nobody is approved
/// until allowed by device key.
fn refuse_removed_policy_file(state_dir: &Path) -> Result<()> {
    let path = state_dir.join("config.toml");
    anyhow::ensure!(
        !path.exists(),
        "{} configures a viewer approval policy, which was removed; delete it and grant each \
         viewer with `gcpub allow VIEWER_KEY`",
        path.display()
    );
    Ok(())
}

/// Delivers retained keys to newly granted viewers until shutdown.
pub(super) async fn run_live_approvals(
    relay: String,
    state_dir: PathBuf,
    credential_path: Option<PathBuf>,
    pin: Option<[u8; 32]>,
    mut shutdown: watch::Receiver<bool>,
) {
    let profile = match live_profile(relay, &state_dir, credential_path.as_deref(), pin) {
        Ok(profile) => profile,
        Err(error) => {
            warn!(error = %format!("{error:#}"), "retained-key worker could not start");
            return;
        }
    };
    let state_path = state_dir.join("publisher-state.bin");
    let state_lock_path = state_dir.join(".publisher-state.lock");
    let mut last_error = None;
    loop {
        if *shutdown.borrow() {
            return;
        }
        // Retried every second; a relay that stays down is reported once, not once a second.
        match flush_history_outbox(&profile, &state_path, &state_lock_path).await {
            Ok(()) => last_error = None,
            Err(error) => {
                let detail = format!("{error:#}");
                if last_error.as_deref() != Some(detail.as_str()) {
                    warn!(error = %detail, "retained-key delivery failed; retrying");
                    last_error = Some(detail);
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
            changed = shutdown.changed() => {
                let _ = changed;
                return;
            }
        }
    }
}

fn live_profile(
    relay: String,
    state_dir: &Path,
    credential_path: Option<&Path>,
    pin: Option<[u8; 32]>,
) -> Result<Profile> {
    Ok(Profile {
        relay: normalize_relay(&relay),
        state_dir: state_dir.to_path_buf(),
        identity: load_or_create_identity(&state_dir.join("native-identity.key"))?,
        noise: load_or_create_noise_keypair(&state_dir.join("native-noise.key"))?,
        credential: credential_path
            .map(|path| NativeCredential::decode(&read_private(path, MAX_CREDENTIAL_BYTES)?))
            .transpose()?,
        pin,
    })
}

/// Runs one administration command against the local state; none of them contacts the relay.
fn execute(state_dir: &Path, identity: &IdentitySecret, command: AdminCommand) -> Result<()> {
    let publisher_key = || -> Result<String> {
        Ok(identity
            .public()?
            .to_device_key(CredentialRole::Publisher)?)
    };
    if let AdminCommand::CredentialRequest { output, subject } = &command {
        let noise = load_or_create_noise_keypair(&state_dir.join("native-noise.key"))?;
        let now = glacialcast_protocol::now_ms();
        let request = CredentialRequest::new(
            identity,
            subject.clone(),
            CredentialRole::Publisher,
            noise.public,
            now,
            now.saturating_add(CREDENTIAL_REQUEST_LIFETIME_MS),
        )?;
        glacialcast_protocol::private_state::create_private(output, &request.encode()?)?;
        println!("wrote publisher credential request {}", output.display());
        return Ok(());
    }
    let state_path = state_dir.join("publisher-state.bin");
    let _state_lock = lock_private(
        &state_dir.join(".publisher-state.lock"),
        PrivateLockMode::Exclusive,
    )?;
    let mut state = load_state_unlocked(&state_path)?;
    match command {
        AdminCommand::Allow { viewer, stream } => {
            let viewer = IdentityPublic::from_device_key(&viewer, CredentialRole::Viewer)?;
            state.allow(viewer, stream)?;
            save_state_unlocked(&state_path, &state)?;
            eprintln!(
                "allowed viewer {} for {}; give it the publisher key below with `gcview --trust`",
                hex(&viewer.id()?),
                stream.map_or_else(|| "every stream".to_string(), |stream| stream.to_string()),
            );
            // The key is the only thing written to stdout, and only once the grant is
            // durable, so `gcview --trust "$(gcpub allow ...)"` never passes on anything else.
            println!("{}", publisher_key()?);
        }
        AdminCommand::Revoke { viewer, stream } => {
            let viewer_id = state.revoke(&viewer, stream)?;
            save_state_unlocked(&state_path, &state)?;
            println!(
                "revoked {} from {}; active publication must rotate its group immediately",
                hex(&viewer_id),
                stream.map_or_else(|| "every stream".to_string(), |stream| stream.to_string()),
            );
        }
        AdminCommand::Viewers => {
            for grant in &state.approved {
                if grant.stream_id == ALL_STREAMS {
                    println!("approved every-stream {}", hex(&grant.viewer.id()?));
                } else {
                    println!("approved {} {}", grant.stream_id, hex(&grant.viewer.id()?));
                }
            }
        }
        AdminCommand::Identity => println!("{}", publisher_key()?),
        AdminCommand::CredentialRequest { .. } => unreachable!("handled before loading state"),
    }
    Ok(())
}

/// Sends each newly granted viewer the retained keys of the streams its grant covers.
///
/// A shared state lock is held across each delivery. The publishing loop reads grants under
/// the same shared lock and is not kept waiting, while `revoke` needs the exclusive lock and
/// so cannot land between the check that a grant still stands and the keys being sent.
async fn flush_history_outbox(
    profile: &Profile,
    state_path: &Path,
    lock_path: &Path,
) -> Result<()> {
    let queued = {
        let _lock = lock_private(lock_path, PrivateLockMode::Shared)?;
        load_state_unlocked(state_path)?.history_outbox
    };
    for grant in queued {
        {
            let _lock = lock_private(lock_path, PrivateLockMode::Shared)?;
            if load_state_unlocked(state_path)?.approved.contains(&grant) {
                publish_history_envelopes(profile, &grant).await?;
            }
        }
        let _lock = lock_private(lock_path, PrivateLockMode::Exclusive)?;
        let mut state = load_state_unlocked(state_path)?;
        state
            .history_outbox
            .retain(|still_queued| *still_queued != grant);
        save_state_unlocked(state_path, &state)?;
    }
    Ok(())
}

async fn publish_history_envelopes(profile: &Profile, grant: &StreamGrant) -> Result<()> {
    let groups =
        super::native_publish::load_key_history(&profile.state_dir.join("key-history.bin"))?;
    // Zero-byte groups are excluded rather than offered: a group only counts content after
    // its epoch object is acknowledged, so a zero-byte entry is either mid-rotation or was
    // abandoned before publishing anything. The relay holds no ciphertext for it and refuses
    // its envelope, and one refusal used to wedge every grant behind it in a permanent retry
    // loop. A mid-rotation group is delivered moments later by the live path.
    let groups: Vec<_> = groups
        .iter()
        .rev()
        .filter(|group| grant.covers(group.stream_id) && group.has_published_content())
        .collect();
    if groups.is_empty() {
        return Ok(());
    }
    let mut socket = connect(profile).await?;
    for group in groups {
        write_publisher(
            &mut socket,
            &PublisherMessage::KeyEnvelope(KeyEnvelope::seal(
                &profile.identity,
                &grant.viewer,
                group.stream_id,
                group.epoch_id,
                group.key_group_id,
                group.key_id,
                &group.content_key,
            )?),
        )
        .await?;
    }
    write_publisher(
        &mut socket,
        &PublisherMessage::Ping {
            now_ms: glacialcast_protocol::now_ms(),
        },
    )
    .await?;
    match read_relay(&mut socket).await? {
        RelayPublisherMessage::Pong { .. } => Ok(()),
        RelayPublisherMessage::Error(error) => {
            anyhow::bail!("relay rejected retained key envelope: {}", error.detail)
        }
        _ => anyhow::bail!("relay did not confirm retained key-envelope processing"),
    }
}

async fn connect(profile: &Profile) -> Result<NoiseSocket<TcpStream>> {
    let mut stream = tokio::time::timeout(NETWORK_TIMEOUT, TcpStream::connect(&profile.relay))
        .await
        .context("publisher relay connection timed out")??;
    stream.set_nodelay(true)?;
    let known_path = profile.state_dir.join("known-relays.bin");
    let expected = profile
        .pin
        .or(KnownRelays::open(&known_path)?.get(&profile.relay)?);
    let (transport, remote) = tokio::time::timeout(
        NETWORK_TIMEOUT,
        initiator_handshake_xx(
            &mut stream,
            &profile.noise.private,
            |actual| match expected {
                Some(expected) if actual != &expected => Err(
                    glacialcast_protocol::ProtocolError::Noise("relay identity changed".into()),
                ),
                _ => Ok(()),
            },
        ),
    )
    .await
    .context("publisher relay handshake timed out")??;
    if profile.pin.is_none() {
        KnownRelays::open(known_path)?.verify_or_learn(&profile.relay, remote)?;
    }
    let mut socket = NoiseSocket::new(stream, transport);
    write_publisher(
        &mut socket,
        &PublisherMessage::Hello(SessionHello::new(
            &profile.identity,
            CredentialRole::Publisher,
            &profile.noise.public,
            &remote,
            profile.credential.clone(),
        )?),
    )
    .await?;
    match read_relay(&mut socket).await? {
        RelayPublisherMessage::Welcome(_) => Ok(socket),
        RelayPublisherMessage::Error(error) => {
            anyhow::bail!("relay rejected publisher: {}", error.detail)
        }
        _ => anyhow::bail!("relay did not welcome publisher"),
    }
}

async fn write_publisher(
    socket: &mut NoiseSocket<TcpStream>,
    message: &PublisherMessage,
) -> Result<()> {
    tokio::time::timeout(NETWORK_TIMEOUT, socket.write(message))
        .await
        .context("publisher relay write timed out")??;
    Ok(())
}

async fn read_relay(socket: &mut NoiseSocket<TcpStream>) -> Result<RelayPublisherMessage> {
    tokio::time::timeout(NETWORK_TIMEOUT, socket.read::<RelayPublisherMessage>())
        .await
        .context("publisher relay response timed out")?
        .map_err(Into::into)
}

fn load_state_unlocked(path: &Path) -> Result<PublisherState> {
    let bytes = match read_private(path, MAX_STATE_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PublisherState::default());
        }
        Err(error) => return Err(error.into()),
    };
    // State written before pairing was removed holds requests and decisions this version
    // cannot read. Its grants were per stream and tied to that ceremony, so it is refused
    // rather than partly trusted.
    let state = postcard::take_from_bytes::<PublisherState>(&bytes)
        .ok()
        .filter(|(state, remainder)| remainder.is_empty() && state.version == STATE_VERSION)
        .map(|(state, _)| state)
        .filter(|state| postcard::to_stdvec(state).is_ok_and(|encoded| encoded == bytes))
        .with_context(|| {
            format!(
                "{} is from an earlier version or is damaged; move it aside and grant each \
                 viewer again with `gcpub allow VIEWER_KEY`",
                path.display()
            )
        })?;
    validate_state(&state)?;
    Ok(state)
}

pub(super) fn load_state(path: &Path) -> Result<PublisherState> {
    let lock_path = path.with_file_name(".publisher-state.lock");
    let _lock = lock_private(&lock_path, PrivateLockMode::Shared)?;
    load_state_unlocked(path)
}

fn save_state_unlocked(path: &Path, state: &PublisherState) -> Result<()> {
    validate_state(state)?;
    let encoded = postcard::to_stdvec(state)?;
    if encoded.len() > MAX_STATE_BYTES {
        anyhow::bail!("publisher state exceeds its bound");
    }
    replace_private(path, &encoded, MAX_STATE_BYTES)?;
    Ok(())
}

fn validate_state(state: &PublisherState) -> Result<()> {
    const MAX_RECORDS: usize = 65_536;
    let canonical = |grants: &[StreamGrant]| {
        grants.len() <= MAX_RECORDS
            && grants
                .windows(2)
                .all(|pair| pair[0].order() < pair[1].order())
            && grants.iter().all(|grant| grant.viewer.validate().is_ok())
    };
    anyhow::ensure!(
        canonical(&state.approved)
            && canonical(&state.history_outbox)
            && state
                .history_outbox
                .iter()
                .all(|owed| state.approved.contains(owed)),
        "publisher state has invalid bounds, ordering, viewer keys, or retained keys owed \
         without a grant"
    );
    Ok(())
}

impl PublisherState {
    /// Grants `viewer` one stream, or every stream when `stream` is `None`, and queues the
    /// retained keys of that scope for it.
    fn allow(&mut self, viewer: IdentityPublic, stream: Option<Uuid>) -> Result<()> {
        anyhow::ensure!(
            stream != Some(ALL_STREAMS),
            "--stream must name a real stream"
        );
        viewer.validate()?;
        let grant = StreamGrant {
            stream_id: stream.unwrap_or(ALL_STREAMS),
            viewer,
        };
        if !self.approved.contains(&grant) {
            self.approved.push(grant.clone());
            self.approved.sort_by_key(StreamGrant::order);
            self.history_outbox.push(grant);
            self.history_outbox.sort_by_key(StreamGrant::order);
            self.history_outbox.dedup();
        }
        Ok(())
    }

    /// Removes the grants of the viewer named by a device key, identity ID, or unique ID
    /// prefix, for one stream or for all of them, and returns that viewer's identity ID.
    fn revoke(&mut self, viewer: &str, stream: Option<Uuid>) -> Result<[u8; 32]> {
        anyhow::ensure!(
            stream != Some(ALL_STREAMS),
            "--stream must name a real stream"
        );
        let in_scope = |grant: &StreamGrant| stream.is_none_or(|stream| grant.stream_id == stream);
        let viewer_id = match IdentityPublic::from_device_key(viewer, CredentialRole::Viewer) {
            Ok(viewer) => viewer.id()?,
            Err(_) => unique_id(
                self.approved
                    .iter()
                    .filter_map(|grant| grant.viewer.id().ok()),
                viewer,
            )?,
        };
        let holds = |grant: &StreamGrant| grant.viewer.id().ok() == Some(viewer_id);
        // Removing one stream's grant would leave the every-stream grant covering that stream.
        if stream.is_some()
            && self
                .approved
                .iter()
                .any(|grant| holds(grant) && grant.stream_id == ALL_STREAMS)
        {
            anyhow::bail!("viewer is allowed for every stream; revoke it without --stream");
        }
        if !self
            .approved
            .iter()
            .any(|grant| holds(grant) && in_scope(grant))
        {
            anyhow::bail!("viewer holds no matching grant");
        }
        self.approved
            .retain(|grant| !(holds(grant) && in_scope(grant)));
        self.history_outbox
            .retain(|grant| !(holds(grant) && in_scope(grant)));
        Ok(viewer_id)
    }

    /// Every viewer allowed to decrypt `stream_id`, each once.
    fn viewers_for(&self, stream_id: Uuid) -> Vec<IdentityPublic> {
        let mut viewers: Vec<IdentityPublic> = self
            .approved
            .iter()
            .filter(|grant| grant.covers(stream_id))
            .map(|grant| grant.viewer)
            .collect();
        // A device may hold both an every-stream grant and one for this stream.
        viewers.sort_by_key(|viewer| (viewer.signing_key, viewer.kem_key));
        viewers.dedup();
        viewers
    }
}

/// Resolves a hexadecimal identity ID or unique prefix among `ids`.
fn unique_id(ids: impl Iterator<Item = [u8; 32]>, prefix: &str) -> Result<[u8; 32]> {
    if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        anyhow::bail!("viewer must be a device key or a hexadecimal identity ID prefix");
    }
    let prefix = prefix.to_ascii_lowercase();
    let matches: BTreeSet<[u8; 32]> = ids.filter(|id| hex(id).starts_with(&prefix)).collect();
    let mut matches = matches.into_iter();
    match (matches.next(), matches.next()) {
        (Some(id), None) => Ok(id),
        (None, _) => anyhow::bail!("no matching ID"),
        _ => anyhow::bail!("ID prefix is ambiguous"),
    }
}

pub(super) fn approved_viewers(path: &Path, stream_id: Uuid) -> Result<Vec<IdentityPublic>> {
    Ok(load_state(path)?.viewers_for(stream_id))
}

fn normalize_relay(relay: &str) -> String {
    if relay.contains(':') {
        relay.to_string()
    } else {
        format!("{relay}:8900")
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn viewer() -> IdentityPublic {
        IdentitySecret::generate().public().unwrap()
    }

    fn scratch_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("gcpub-admin-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn allowed_viewer_can_decrypt_every_stream_unless_the_grant_names_one() {
        let (everywhere, one_stream) = (viewer(), viewer());
        let (first, second) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut state = PublisherState::default();
        state.allow(everywhere, None).unwrap();
        state.allow(one_stream, Some(first)).unwrap();
        state.allow(everywhere, Some(first)).unwrap();
        state.allow(everywhere, None).unwrap();
        assert_eq!(state.viewers_for(second), [everywhere]);
        let on_first = state.viewers_for(first);
        assert_eq!(on_first.len(), 2, "each allowed device is listed once");
        assert!(on_first.contains(&everywhere) && on_first.contains(&one_stream));
        assert_eq!(
            state.history_outbox.len(),
            3,
            "every new grant queues retained keys for its viewer, once"
        );
        validate_state(&state).unwrap();
    }

    #[test]
    fn revoked_viewer_loses_every_stream_until_it_is_allowed_again() {
        let (revoked, kept) = (viewer(), viewer());
        let stream = Uuid::from_u128(1);
        let mut state = PublisherState::default();
        state.allow(revoked, None).unwrap();
        state.allow(kept, None).unwrap();
        let key = revoked.to_device_key(CredentialRole::Viewer).unwrap();
        assert_eq!(state.revoke(&key, None).unwrap(), revoked.id().unwrap());
        assert_eq!(state.viewers_for(stream), [kept]);
        assert!(
            state
                .history_outbox
                .iter()
                .all(|grant| grant.viewer == kept)
        );
        assert!(
            state.revoke(&key, None).is_err(),
            "nothing is left to revoke"
        );
        validate_state(&state).unwrap();
        state.allow(revoked, None).unwrap();
        assert_eq!(state.viewers_for(stream).len(), 2);
    }

    #[test]
    fn revoke_refuses_a_key_of_the_wrong_role_and_an_ambiguous_prefix() {
        let mut state = PublisherState::default();
        state.allow(viewer(), None).unwrap();
        state.allow(viewer(), None).unwrap();
        let publisher_key = viewer().to_device_key(CredentialRole::Publisher).unwrap();
        assert!(state.revoke(&publisher_key, None).is_err());
        assert!(state.revoke("", None).is_err());
        assert!(
            unique_id([[0x1a; 32], [0x1b; 32]].into_iter(), "1").is_err(),
            "a prefix shared by two devices must not pick one"
        );
        assert_eq!(
            unique_id([[0x1a; 32], [0x2b; 32]].into_iter(), "1A").unwrap(),
            [0x1a; 32]
        );
        assert_eq!(state.approved.len(), 2);
    }

    #[test]
    fn one_stream_cannot_be_revoked_from_under_an_every_stream_grant() {
        let both = viewer();
        let stream = Uuid::from_u128(1);
        let mut state = PublisherState::default();
        state.allow(both, Some(stream)).unwrap();
        state.allow(both, None).unwrap();
        let key = both.to_device_key(CredentialRole::Viewer).unwrap();
        assert!(
            state.revoke(&key, Some(stream)).is_err(),
            "revoking one stream must not report success while the device can still decrypt it"
        );
        assert_eq!(state.viewers_for(stream), [both]);
        state.revoke(&key, None).unwrap();
        assert!(state.viewers_for(stream).is_empty());
        assert!(state.allow(both, Some(ALL_STREAMS)).is_err());
    }

    #[test]
    fn grants_survive_a_save_and_state_from_an_earlier_version_is_refused() {
        let dir = scratch_dir();
        let path = dir.join("publisher-state.bin");
        let allowed = viewer();
        let mut state = PublisherState::default();
        state.allow(allowed, None).unwrap();
        save_state_unlocked(&path, &state).unwrap();
        assert_eq!(
            approved_viewers(&path, Uuid::from_u128(5)).unwrap(),
            [allowed]
        );

        // Version 3 began with the same version field followed by pending pairings.
        let earlier = postcard::to_stdvec(&(3u16, Vec::<u8>::new(), Vec::<u8>::new())).unwrap();
        replace_private(&path, &earlier, MAX_STATE_BYTES).unwrap();
        let refusal = load_state_unlocked(&path).unwrap_err().to_string();
        assert!(
            refusal.contains("gcpub allow"),
            "the refusal must say how to recover, got {refusal}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn state_that_is_truncated_extended_unordered_or_owes_keys_without_a_grant_is_refused() {
        let dir = scratch_dir();
        let path = dir.join("publisher-state.bin");
        let (first, second) = (viewer(), viewer());
        let mut state = PublisherState::default();
        state.allow(first, None).unwrap();
        state.allow(second, None).unwrap();
        save_state_unlocked(&path, &state).unwrap();
        let reloaded = load_state_unlocked(&path).unwrap();
        assert_eq!(
            reloaded.history_outbox, state.history_outbox,
            "retained keys still owed must survive a restart"
        );
        let valid = postcard::to_stdvec(&state).unwrap();
        let mut trailing = valid.clone();
        trailing.push(0);
        let unordered = PublisherState {
            approved: state.approved.iter().rev().cloned().collect(),
            ..PublisherState::default()
        };
        let duplicated = PublisherState {
            approved: vec![state.approved[0].clone(), state.approved[0].clone()],
            ..PublisherState::default()
        };
        let owed_without_grant = PublisherState {
            history_outbox: state.history_outbox[..1].to_vec(),
            ..PublisherState::default()
        };
        for (reason, bytes) in [
            ("truncated", valid[..valid.len() - 1].to_vec()),
            ("trailing data", trailing),
            ("unordered grants", postcard::to_stdvec(&unordered).unwrap()),
            (
                "duplicate grants",
                postcard::to_stdvec(&duplicated).unwrap(),
            ),
            (
                "keys owed without a grant",
                postcard::to_stdvec(&owed_without_grant).unwrap(),
            ),
        ] {
            replace_private(&path, &bytes, MAX_STATE_BYTES).unwrap();
            assert!(
                load_state_unlocked(&path).is_err(),
                "{reason} must be refused"
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn publishing_refuses_to_start_on_grants_it_cannot_use() {
        let dir = scratch_dir();
        check_grants(&dir).unwrap();
        let earlier = postcard::to_stdvec(&(3u16, Vec::<u8>::new(), Vec::<u8>::new())).unwrap();
        replace_private(&dir.join("publisher-state.bin"), &earlier, MAX_STATE_BYTES).unwrap();
        assert!(check_grants(&dir).is_err());
        std::fs::remove_file(dir.join("publisher-state.bin")).unwrap();
        std::fs::write(dir.join("config.toml"), "[viewers]\npolicy = \"open\"\n").unwrap();
        assert!(check_grants(&dir).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn leftover_approval_policy_file_is_refused_with_its_replacement() {
        let dir = scratch_dir();
        refuse_removed_policy_file(&dir).unwrap();
        std::fs::write(dir.join("config.toml"), "[viewers]\npolicy = \"open\"\n").unwrap();
        let refusal = refuse_removed_policy_file(&dir).unwrap_err().to_string();
        assert!(refusal.contains("gcpub allow"), "got {refusal}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
