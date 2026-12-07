// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

use super::*;
use crate::{
    JamSubmissionError,
    platform::{JamBuilderError, JamBuilderStream},
};
use core::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};
use smoldot::jam::{trie::StateResponse, types::ValidatorKey, verify::JAM_COMMON_ERA};

#[derive(Default)]
pub(super) struct BuilderControl {
    pub(super) clock: Option<u64>,
    outcomes: VecDeque<Outcome>,
    attempts: Vec<Hash>,
    writes: usize,
    releases: usize,
}

enum Outcome {
    OpenFailure,
    Reset,
    Hold,
    Acknowledged,
    RotateBeforeWrite,
}

impl FakePlatform {
    pub(super) fn open_scripted_builder(
        &self,
        _: SocketAddr,
        key: Hash,
    ) -> BoxFuture<'static, Result<Box<dyn JamBuilderStream>, JamBuilderError>> {
        let control = self.0.clone();
        Box::pin(async move {
            let outcome = {
                let mut control = control.lock().unwrap();
                control.builder.attempts.push(key);
                let outcome = control.builder.outcomes.pop_front().unwrap();
                if matches!(outcome, Outcome::RotateBeforeWrite) {
                    *control.builder.clock.as_mut().unwrap() += 24;
                }
                outcome
            };
            if matches!(outcome, Outcome::OpenFailure) {
                return Err(JamBuilderError("scripted handshake failure"));
            }
            Ok(Box::new(Builder { control, outcome }) as Box<dyn JamBuilderStream>)
        })
    }
}

struct Builder {
    control: Arc<Mutex<Control>>,
    outcome: Outcome,
}

impl Drop for Builder {
    fn drop(&mut self) {
        self.control.lock().unwrap().builder.releases += 1;
    }
}

impl JamBuilderStream for Builder {
    fn submit(
        self: Box<Self>,
        core: u16,
        package: Vec<u8>,
        extrinsics: Vec<u8>,
    ) -> BoxFuture<'static, Result<(), JamBuilderError>> {
        Box::pin(async move {
            assert_eq!(core, 0);
            assert_eq!(package.len(), 205);
            assert_eq!(extrinsics.len(), 70_000);
            self.control.lock().unwrap().builder.writes += 1;
            match self.outcome {
                Outcome::Reset => Err(JamBuilderError("scripted peer reset")),
                Outcome::Hold => future::pending().await,
                Outcome::Acknowledged => Ok(()),
                Outcome::OpenFailure | Outcome::RotateBeforeWrite => panic!("unexpected write"),
            }
        })
    }
}

fn proof_nodes(entries: &[([u8; 31], Vec<u8>)], depth: usize, nodes: &mut Vec<[u8; 64]>) -> Hash {
    let mut node = [0; 64];
    match entries {
        [] => return [0; 32],
        [(key, value)] => {
            node[1..32].copy_from_slice(key);
            if value.len() <= 32 {
                node[0] = 0x80 | value.len() as u8;
                node[32..32 + value.len()].copy_from_slice(value);
            } else {
                node[0] = 0xc0;
                node[32..].copy_from_slice(&blake2b_256(value));
            }
        }
        _ => {
            let split =
                entries.partition_point(|(key, _)| key[depth / 8] & (128 >> (depth % 8)) == 0);
            let mut left = proof_nodes(&entries[..split], depth + 1, nodes);
            left[0] &= 0x7f;
            let right = proof_nodes(&entries[split..], depth + 1, nodes);
            node[..32].copy_from_slice(&left);
            node[32..].copy_from_slice(&right);
        }
    }
    nodes.push(node);
    blake2b_256(&node)
}

struct SubmissionFixture {
    service: JamSyncService,
    state: Arc<async_lock::Mutex<State>>,
    proof: StateResponse,
    package: Vec<u8>,
    platform: FakePlatform,
}

impl SubmissionFixture {
    fn new(outcomes: impl IntoIterator<Item = Outcome>) -> Self {
        let entries = vec![
            (codec::state_key(5), vec![0; 4]),
            (codec::state_key(6), vec![0; 128]),
            (
                codec::state_key(8),
                codec::encode_active_validators(
                    &(1..=6)
                        .map(|key| {
                            let mut metadata = [0; 128];
                            metadata[..16].copy_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
                            metadata[16..18].copy_from_slice(&u16::from(key).to_le_bytes());
                            ValidatorKey {
                                bandersnatch: [key; 32],
                                ed25519: [key; 32],
                                bls: [0; 144],
                                metadata,
                            }
                        })
                        .collect::<Vec<_>>(),
                ),
            ),
        ];
        let mut nodes = Vec::new();
        let root = proof_nodes(&entries, 0, &mut nodes);
        assert_eq!(trie::state_root(&entries).unwrap(), root);
        let mut state = root_state();
        state.sdk.continuous = true;
        state.params.epoch_len = 12;
        state.params.rotation_period = 4;
        state.params.recent_block_count = 8;
        state.params.max_input = 200_000;
        let anchor = state.tree.finalized();
        let mut package = vec![0; 205];
        package[36..68].copy_from_slice(&anchor.hash());
        package[72..104].copy_from_slice(&root);
        state.sdk.remember(sdk::Record {
            hash: anchor.hash(),
            parent: anchor.parent(),
            slot: anchor.slot(),
            root,
            level: "finalized",
            encoded: anchor.encoded().to_vec(),
        });
        let state = Arc::new(async_lock::Mutex::new(state));
        let platform = platform(Control {
            builder: BuilderControl {
                clock: Some(JAM_COMMON_ERA + 6),
                outcomes: outcomes.into_iter().collect(),
                ..Default::default()
            },
            ..Default::default()
        });
        let service = JamSyncService {
            to_background: async_channel::bounded(1).0,
            to_sdk: None,
            submission_state: Some(state.clone()),
            submission: async_lock::Mutex::new(()),
        };
        Self {
            service,
            state,
            proof: StateResponse { nodes, entries },
            package,
            platform,
        }
    }

    fn submit<'a>(
        &'a self,
        sent: &'a AtomicBool,
    ) -> impl Future<Output = Result<(), JamSubmissionError>> + 'a {
        self.service.submit_work_package(
            &self.platform,
            0,
            self.package.clone(),
            vec![8; 70_000],
            Duration::from_secs(1),
            sent,
        )
    }

    async fn prove(&self) {
        let mut state = self.state.lock().await;
        let request = state.reads.reserve(0).expect("routing proof request");
        assert_eq!(request.start, codec::state_key(5));
        assert_eq!(request.end, codec::state_key(8));
        assert_eq!(request.block, state.tree.finalized().hash());
        state.reads.received(0, &self.proof).unwrap();
    }
}

#[test]
fn retry_stops_when_a_peer_may_have_received_the_package() {
    smol::block_on(async {
        let fixture = SubmissionFixture::new([Outcome::OpenFailure, Outcome::Reset]);
        let sent = AtomicBool::new(false);
        let mut submission = Box::pin(fixture.submit(&sent));
        assert!(future::poll_once(&mut submission).await.is_none());
        assert!(!sent.load(Ordering::Acquire));
        fixture.prove().await;
        let error = submission.await.unwrap_err();
        assert_eq!(error.code, -32047);
        assert!(error.sent);
        let control = fixture.platform.0.lock().unwrap();
        assert_eq!(control.builder.attempts.len(), 2);
        assert_ne!(control.builder.attempts[0], control.builder.attempts[1]);
        assert_eq!(control.builder.writes, 1);
    });
}

#[test]
fn a_new_rotation_discards_the_old_dial_before_any_write() {
    smol::block_on(async {
        let fixture = SubmissionFixture::new([Outcome::RotateBeforeWrite, Outcome::Acknowledged]);
        let sent = AtomicBool::new(false);
        let mut submission = Box::pin(fixture.submit(&sent));
        assert!(future::poll_once(&mut submission).await.is_none());
        fixture.prove().await;
        assert!(future::poll_once(&mut submission).await.is_none());
        assert!(!sent.load(Ordering::Acquire));
        fixture.prove().await;
        assert_eq!(submission.await, Ok(()));
        let control = fixture.platform.0.lock().unwrap();
        assert_eq!(control.builder.attempts.len(), 2);
        assert_ne!(control.builder.attempts[0], control.builder.attempts[1]);
        assert_eq!(control.builder.writes, 1);
    });
}

#[test]
fn dropping_a_submission_releases_the_owned_stream_and_slot() {
    smol::block_on(async {
        let fixture = SubmissionFixture::new([Outcome::Hold, Outcome::Acknowledged]);
        let first = AtomicBool::new(false);
        let mut submission = Box::pin(fixture.submit(&first));
        assert!(future::poll_once(&mut submission).await.is_none());
        fixture.prove().await;
        assert!(future::poll_once(&mut submission).await.is_none());
        assert!(first.load(Ordering::Acquire));
        let second = AtomicBool::new(false);
        assert_eq!(fixture.submit(&second).await.unwrap_err().code, -32041);
        assert!(!second.load(Ordering::Acquire));
        drop(submission);
        assert_eq!(fixture.platform.0.lock().unwrap().builder.releases, 1);
        let mut replacement = Box::pin(fixture.submit(&second));
        assert!(future::poll_once(&mut replacement).await.is_none());
        fixture.prove().await;
        assert_eq!(replacement.await, Ok(()));
        assert_eq!(fixture.platform.0.lock().unwrap().builder.writes, 2);
    });
}
