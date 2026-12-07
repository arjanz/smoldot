// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! Route one CE 133 operation using authenticated epoch state.

use super::{
    JamSyncService, State,
    reads::{StateRead, StateReadError, Trust},
};
use crate::platform::PlatformRef;
use alloc::vec::Vec;
use core::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use futures_lite::future;
use smoldot::jam::{
    codec,
    crypto::blake2b_256,
    metadata::ValidatorEndpoint,
    params::Params,
    trie::{StateRequest, VerifiedRange},
    types::Hash,
    verify::JAM_COMMON_ERA,
};

const MAX_PACKAGE_BYTES: usize = 200 * 1024;
const MAX_INPUT_BYTES: usize = 13_791_360;
const MAX_STATE_READ_BYTES: u32 = 32 * 1024 * 1024;
const MAX_SUBMISSION_TIME: Duration = Duration::from_secs(30);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const WAIT_FOR_FINALITY: Duration = Duration::from_millis(100);
const OFFENDERS_KEY: [u8; 31] = codec::state_key(5);
const ENTROPY_KEY: [u8; 31] = codec::state_key(6);
const VALIDATORS_KEY: [u8; 31] = codec::state_key(8);

/// Failure reported by a binary JAM work-package submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[display("{message}")]
pub struct JamSubmissionError {
    /// Error category suitable for the SDK's transport adapter.
    pub code: i32,
    /// Whether a CE 133 frame could have been sent.
    pub sent: bool,
    /// Explanation of the failure.
    pub message: &'static str,
}

impl JamSubmissionError {
    fn before_send(code: i32, message: &'static str) -> Self {
        Self {
            code,
            sent: false,
            message,
        }
    }

    fn invalid(message: &'static str) -> Self {
        Self::before_send(-32602, message)
    }

    fn unavailable(message: &'static str) -> Self {
        Self::before_send(-32040, message)
    }
}

/// Fields at fixed offsets in the GP 0.8.1 C.31 package's refinement context.
/// The Python SDK validates the complete work package before handing it over.
#[derive(Clone, Copy)]
struct Anchor {
    hash: Hash,
    slot: u32,
    root: Hash,
    lookup_slot: u32,
}

impl Anchor {
    fn from_package(package: &[u8]) -> Result<Self, JamSubmissionError> {
        let context = package.get(36..204).ok_or_else(|| {
            JamSubmissionError::invalid("JAM work package has a truncated context")
        })?;
        Ok(Self {
            hash: context[..32].try_into().unwrap(),
            slot: u32::from_le_bytes(context[32..36].try_into().unwrap()),
            root: context[36..68].try_into().unwrap(),
            lookup_slot: u32::from_le_bytes(context[132..136].try_into().unwrap()),
        })
    }
}

/// GP uses the rotation within the epoch, even on chains where the epoch
/// period is not a multiple of the rotation period.
#[derive(Debug, PartialEq, Eq)]
struct Rotation {
    epoch: u32,
    index: u32,
}

impl Rotation {
    fn current(platform: &impl PlatformRef, params: &Params) -> Result<Self, JamSubmissionError> {
        let slot = platform
            .now_from_unix_epoch()
            .as_secs()
            .checked_sub(JAM_COMMON_ERA)
            .and_then(|seconds| seconds.checked_div(u64::from(params.slot_seconds)))
            .and_then(|slot| u32::try_from(slot).ok())
            .ok_or_else(|| JamSubmissionError::unavailable("JAM wall-clock slot unavailable"))?;
        Self::at(slot, params)
            .ok_or_else(|| JamSubmissionError::invalid("invalid JAM rotation parameters"))
    }

    fn at(slot: u32, params: &Params) -> Option<Self> {
        Some(Self {
            epoch: slot.checked_div(params.epoch_len)?,
            index: slot
                .checked_rem(params.epoch_len)?
                .checked_div(u32::from(params.rotation_period))?,
        })
    }
}

impl State {
    fn check_submission_anchor(&self, anchor: Anchor) -> Result<(), JamSubmissionError> {
        if self.stopped || !self.sdk.continuous {
            return Err(JamSubmissionError::unavailable(
                "CE 133 requires a running JAM chain with continuous ancestry",
            ));
        }
        let best = self.tree.best();
        if anchor.lookup_slot > anchor.slot
            || best.slot().saturating_sub(anchor.lookup_slot) > self.params.max_lookup_anchor_age
        {
            return Err(JamSubmissionError::invalid("JAM lookup anchor has expired"));
        }
        let mut cursor = best.hash();
        for _ in 0..self.params.recent_block_count {
            if cursor == anchor.hash {
                let context = self.sdk_context(&cursor, true).map_err(|_| {
                    JamSubmissionError::unavailable("JAM package anchor commitment is unavailable")
                })?;
                if context.slot == anchor.slot && context.root == anchor.root {
                    return Ok(());
                }
                return Err(JamSubmissionError::invalid(
                    "JAM package anchor does not match the authenticated slot and root",
                ));
            }
            let Some((parent, slot)) = self.sdk_header_link(&cursor) else {
                break;
            };
            if slot <= anchor.slot {
                break;
            }
            cursor = parent;
        }
        Err(JamSubmissionError::invalid(
            "JAM package anchor is outside the authenticated recent chain",
        ))
    }
}

impl JamSyncService {
    pub(crate) async fn submit_work_package<P: PlatformRef>(
        &self,
        platform: &P,
        core: u16,
        package: Vec<u8>,
        extrinsics: Vec<u8>,
        timeout: Duration,
        sent: &AtomicBool,
    ) -> Result<(), JamSubmissionError> {
        let _owned = self.submission.try_lock().ok_or_else(|| {
            JamSubmissionError::before_send(-32041, "a JAM submission is already active")
        })?;
        let state = self
            .submission_state
            .as_ref()
            .ok_or_else(|| JamSubmissionError::unavailable("JAM submission service unavailable"))?;
        let deadline = platform.now() + timeout.min(MAX_SUBMISSION_TIME);
        let operation = async {
            let params = state.lock().await.params.clone();
            if core >= params.core_count
                || package.len() > MAX_PACKAGE_BYTES
                || extrinsics.len() > MAX_INPUT_BYTES.min(params.max_input as usize)
            {
                return Err(JamSubmissionError::invalid(
                    "JAM work package exceeds the CE 133 core or byte bounds",
                ));
            }
            let anchor = Anchor::from_package(&package)?;
            'routing: loop {
                let rotation = Rotation::current(platform, &params)?;
                let reservation = {
                    let mut state = state.lock().await;
                    let finalized = state.tree.finalized();
                    let at = finalized.hash();
                    if finalized.slot() / params.epoch_len == rotation.epoch
                        && let Ok(context) = state.sdk_context(&at, false)
                        && context.level == "finalized"
                    {
                        state.check_submission_anchor(anchor)?;
                        let expected = StateRead {
                            at,
                            root: context.root,
                            trust: Trust::Finalized,
                            root_header: Some(at),
                            request: StateRequest {
                                block: at,
                                start: OFFENDERS_KEY,
                                end: VALIDATORS_KEY,
                                max_size: MAX_STATE_READ_BYTES,
                            },
                        };
                        let genesis = state.sdk.genesis;
                        state
                            .reads
                            .start(expected.clone())
                            .ok()
                            .map(|receiver| (genesis, expected, receiver))
                    } else {
                        if state.stopped || !state.sdk.continuous {
                            return Err(JamSubmissionError::unavailable(
                                "CE 133 requires a running JAM chain with continuous ancestry",
                            ));
                        }
                        None
                    }
                };
                let Some((genesis, expected, receiver)) = reservation else {
                    platform.sleep(WAIT_FOR_FINALITY).await;
                    continue;
                };
                let result = match receiver.await {
                    Ok(Ok(result)) if result.answers(&expected) => result,
                    Ok(Err(StateReadError::InvalidProof)) => {
                        return Err(JamSubmissionError::unavailable(
                            "JAM guarantor state proof failed verification",
                        ));
                    }
                    Ok(Err(StateReadError::Unavailable)) => {
                        if state.lock().await.tree.finalized().hash() != expected.at {
                            continue;
                        }
                        return Err(JamSubmissionError::unavailable(
                            "JAM guarantor state proof is unavailable at the finalized block",
                        ));
                    }
                    _ => return Err(JamSubmissionError::unavailable("invalid JAM routing state")),
                };
                let candidates = assigned_guarantors(&params, &result.range, &rotation, core)?;
                for (endpoint, key) in candidates {
                    if platform.now() >= deadline {
                        return Err(JamSubmissionError::before_send(
                            -32048,
                            "JAM submission timed out before sending",
                        ));
                    }
                    let opened = future::or(
                        async { platform.open_jam_builder(genesis, endpoint, key).await.ok() },
                        async {
                            platform.sleep(DIAL_TIMEOUT).await;
                            None
                        },
                    )
                    .await;
                    {
                        let state = state.lock().await;
                        if Rotation::current(platform, &params)? != rotation
                            || state
                                .sdk_context(&expected.at, false)
                                .map_or(true, |context| {
                                    context.level != "finalized" || context.root != expected.root
                                })
                        {
                            continue 'routing;
                        }
                        state.check_submission_anchor(anchor)?;
                    }
                    if let Some(stream) = opened {
                        if platform.now() >= deadline {
                            return Err(JamSubmissionError::before_send(
                                -32048,
                                "JAM submission timed out before sending",
                            ));
                        }
                        // A write can be queued as soon as the platform future is
                        // polled. Mark uncertainty before handing it ownership.
                        sent.store(true, Ordering::Release);
                        return stream
                            .submit(core, package, extrinsics)
                            .await
                            .map_err(|error| JamSubmissionError {
                                code: -32047,
                                sent: true,
                                message: error.0,
                            });
                    }
                }
                return Err(JamSubmissionError::before_send(
                    -32046,
                    "no assigned JAM guarantor could be reached",
                ));
            }
        };
        future::or(operation, async {
            platform.sleep_until(deadline.clone()).await;
            Err(JamSubmissionError {
                code: -32048,
                sent: sent.load(Ordering::Acquire),
                message: "JAM submission timed out",
            })
        })
        .await
    }
}

fn assigned_guarantors(
    params: &Params,
    range: &VerifiedRange,
    rotation: &Rotation,
    core: u16,
) -> Result<Vec<(SocketAddr, Hash)>, JamSubmissionError> {
    let bad_state = || JamSubmissionError::unavailable("invalid finalized JAM guarantor state");
    if range.complete_to < VALIDATORS_KEY {
        return Err(bad_state());
    }
    let value = |key| {
        range
            .entries
            .iter()
            .find_map(|(found, value)| (*found == key).then_some(value.as_slice()))
            .ok_or_else(bad_state)
    };
    let entropy = codec::decode_entropy(value(ENTROPY_KEY)?).map_err(|_| bad_state())?;
    let offenders = codec::decode_offenders(value(OFFENDERS_KEY)?).map_err(|_| bad_state())?;
    let validators =
        codec::decode_active_validators(params, value(VALIDATORS_KEY)?).map_err(|_| bad_state())?;
    let count = validators.len();
    if count < 6 || !count.is_multiple_of(3) || count > usize::from(params.core_count) * 3 {
        return Err(bad_state());
    }
    let active_cores = count / 3;
    if usize::from(core) >= active_cores {
        return Err(JamSubmissionError::invalid("JAM core is inactive"));
    }

    let assigned = shuffled((0..count).map(|index| index / 3).collect(), entropy[2]);
    let offset = rotation.index as usize % active_cores;
    let mut candidates = Vec::with_capacity(3);
    for (validator, assignment) in validators.iter().zip(assigned) {
        if (assignment + offset) % active_cores != usize::from(core)
            || offenders.binary_search(&validator.ed25519).is_ok()
        {
            continue;
        }
        let endpoint = ValidatorEndpoint::from_validator(validator);
        if endpoint.port != 0 && !endpoint.ip.is_unspecified() && !endpoint.ip.is_multicast() {
            candidates.push((
                SocketAddr::new(endpoint.ip, endpoint.port),
                endpoint.ed25519,
            ));
        }
    }
    Ok(candidates)
}

/// GP Appendix F. Each 32-byte digest supplies eight little-endian picks.
fn shuffled(mut values: Vec<usize>, entropy: Hash) -> Vec<usize> {
    let mut input = [0; 36];
    input[..32].copy_from_slice(&entropy);
    let mut out = Vec::with_capacity(values.len());
    for block in 0..values.len().div_ceil(8) {
        input[32..].copy_from_slice(&(block as u32).to_le_bytes());
        let hash = blake2b_256(&input);
        let (picks, _) = hash.as_chunks::<4>();
        for pick in picks.iter().take(values.len()) {
            let index = u32::from_le_bytes(*pick) as usize % values.len();
            out.push(values.swap_remove(index));
        }
    }
    out
}

#[cfg(all(test, feature = "std"))]
mod tests;
