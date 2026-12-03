// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

use super::*;
use crate::jam::{
    crypto::VrfError,
    state::{LightState, StateError, ValidatorPair, fallback_key_sequence},
    test_support::{self, fixture_dir, json_array, json_bytes, load_json, tiny_params},
    types::{
        EpochMark, GenesisLightState, Hash, Header, SafroleState, SealingSequence, Ticket,
        ValidatorKey,
    },
};
use alloc::{vec, vec::Vec};
use ark_vrf::{reexports::ark_serialize::CanonicalSerialize as _, suites::bandersnatch};
use rand::{Rng as _, RngCore as _, SeedableRng as _};
use rstest::{fixture, rstest};

/// 2033-05-18: after every synthetic and captured slot.
const NOW: u64 = 2_000_000_000;

// Synthetic validators and signing.

struct Validator {
    secret: bandersnatch::Secret,
    keys: ValidatorPair,
}

fn validators(seed: &[u8]) -> Vec<Validator> {
    (0..6_u8)
        .map(|i| {
            let secret = bandersnatch::Secret::from_seed(blake2b_256(&[seed, &[i]].concat()));
            let mut public = [0; 32];
            secret
                .public()
                .serialize_compressed(&mut public[..])
                .unwrap();
            let mut ed25519 = [i; 32];
            ed25519[..seed.len().min(31)].copy_from_slice(&seed[..seed.len().min(31)]);
            Validator {
                secret,
                keys: (public, ed25519),
            }
        })
        .collect()
}

fn pairs(set: &[Validator]) -> Vec<ValidatorPair> {
    set.iter().map(|v| v.keys).collect()
}

fn vrf_output(secret: &bandersnatch::Secret, context: &[u8]) -> Hash {
    let output = secret.output(bandersnatch::Input::new(context).unwrap());
    output.hash::<32>()
}

fn vrf_sign(secret: &bandersnatch::Secret, context: &[u8], aux: &[u8]) -> [u8; 96] {
    let input = bandersnatch::Input::new(context).unwrap();
    let output = secret.output(input);
    let proof = secret.prove_thin(bandersnatch::VrfIo { input, output }, aux);
    let mut signature = [0; 96];
    output.serialize_compressed(&mut signature[..32]).unwrap();
    proof.serialize_compressed(&mut signature[32..]).unwrap();
    signature
}

fn ticket_context(eta3: &Hash, attempt: u8) -> Vec<u8> {
    [b"jam_ticket_seal".as_slice(), eta3, &[attempt]].concat()
}

fn fallback_context(eta3: &Hash) -> Vec<u8> {
    [b"jam_fallback_seal".as_slice(), eta3].concat()
}

/// The unsigned, author-independent part of a header to build on a parent.
#[derive(Clone, Default)]
struct Draft {
    slot: u32,
    epoch_mark: Option<EpochMark>,
    tickets_mark: Option<Vec<Ticket>>,
}

fn draft(slot: u32) -> Draft {
    Draft {
        slot,
        ..Default::default()
    }
}

impl Draft {
    fn epoch(self, mark: EpochMark) -> Self {
        Self {
            epoch_mark: Some(mark),
            ..self
        }
    }

    fn tickets(self, tickets: Vec<Ticket>) -> Self {
        Self {
            tickets_mark: Some(tickets),
            ..self
        }
    }
}

fn mark(parent: &VerifiedHeader, validators: &[ValidatorPair]) -> EpochMark {
    EpochMark {
        entropy: parent.post_state.entropy()[0],
        tickets_entropy: parent.post_state.entropy()[1],
        validators: validators.to_vec(),
    }
}

/// What the Gray Paper says a child at `slot` is sealed against: the set that
/// becomes active (the parent's *pending* set on an epoch change), `η3'`, and the
/// sealing sequence (the parent epoch's tickets mark when the epochs are
/// consecutive, else the fallback sequence over the new active set).
struct Expected {
    active: Vec<ValidatorPair>,
    eta3: Hash,
    sealing: SealingSequence,
}

fn expected(params: &Params, parent: &VerifiedHeader, slot: u32) -> Expected {
    let state = &parent.post_state;
    let epochs = (state.slot() / params.epoch_len, slot / params.epoch_len);
    if epochs.1 > epochs.0 {
        let active = state.epoch().pending.clone();
        let sealing = match state.pending_tickets() {
            Some(tickets) if epochs.1 == epochs.0 + 1 => SealingSequence::Tickets(tickets.to_vec()),
            _ => SealingSequence::Keys(
                fallback_key_sequence(params, &state.entropy()[1], &active).unwrap(),
            ),
        };
        Expected {
            active,
            eta3: state.entropy()[2],
            sealing,
        }
    } else {
        Expected {
            active: state.epoch().active.clone(),
            eta3: state.entropy()[3],
            sealing: state.epoch().sealing.clone(),
        }
    }
}

/// Picks the validator of `pool` that the sealing entry for `slot` designates and
/// returns it with its index into `active` and the seal context.
fn author<'a>(
    params: &Params,
    expected: &Expected,
    pool: &'a [Validator],
    slot: u32,
) -> (u16, &'a Validator, Vec<u8>) {
    let phase = usize::try_from(slot % params.epoch_len).unwrap();
    let (validator, context) = match &expected.sealing {
        SealingSequence::Keys(keys) => (
            pool.iter().find(|v| v.keys.0 == keys[phase]).unwrap(),
            fallback_context(&expected.eta3),
        ),
        SealingSequence::Tickets(tickets) => {
            let context = ticket_context(&expected.eta3, tickets[phase].attempt);
            let validator = pool
                .iter()
                .find(|v| vrf_output(&v.secret, &context) == tickets[phase].id)
                .unwrap();
            (validator, context)
        }
    };
    let index = expected
        .active
        .iter()
        .position(|keys| *keys == validator.keys)
        .unwrap();
    (u16::try_from(index).unwrap(), validator, context)
}

/// Seals `draft` on `parent` with `validator` at `author_index` under `context`.
fn seal_with(
    params: &Params,
    parent: &VerifiedHeader,
    draft: Draft,
    author_index: u16,
    validator: &Validator,
    context: &[u8],
) -> Header {
    let mut header = Header {
        prior_state_root: [0x11; 32],
        extrinsic_hash: [0x22; 32],
        epoch_mark: draft.epoch_mark,
        tickets_mark: draft.tickets_mark,
        author_index,
        ..test_support::header(parent.hash, draft.slot)
    };
    let seal_output = vrf_output(&validator.secret, context);
    let entropy_context = [b"jam_entropy".as_slice(), &seal_output].concat();
    header.entropy_source = vrf_sign(&validator.secret, &entropy_context, &[]);
    let unsigned = header.encode_unsigned(params);
    header.seal = vrf_sign(&validator.secret, context, &unsigned);
    header
}

/// Seals `draft` on `parent` by the validator the Gray Paper designates.
fn seal(params: &Params, parent: &VerifiedHeader, draft: Draft, pool: &[Validator]) -> Header {
    let expected = expected(params, parent, draft.slot);
    let (index, validator, context) = author(params, &expected, pool, draft.slot);
    seal_with(params, parent, draft, index, validator, &context)
}

fn verify(
    params: &Params,
    parent: &VerifiedHeader,
    header: Header,
) -> Result<VerifiedHeader, VerifyError> {
    verify_header(params, parent, header, NOW)
}

fn extend(
    params: &Params,
    parent: &VerifiedHeader,
    draft: Draft,
    pool: &[Validator],
) -> VerifiedHeader {
    let header = seal(params, parent, draft, pool);
    verify(params, parent, header).unwrap()
}

/// A tickets mark for the epoch after `parent`'s: one ticket per slot, won by the
/// validators of `pool` (the parent's pending set) under the `η3'` of that epoch.
fn tickets_mark(params: &Params, parent: &VerifiedHeader, pool: &[Validator]) -> Vec<Ticket> {
    let eta3_next = parent.post_state.entropy()[2];
    (0..params.epoch_len)
        .map(|i| {
            let validator = &pool[usize::try_from(i).unwrap() % pool.len()];
            let attempt = u8::try_from(i % 3).unwrap();
            Ticket {
                id: vrf_output(&validator.secret, &ticket_context(&eta3_next, attempt)),
                attempt,
            }
        })
        .collect()
}

struct Sets {
    active: Vec<Validator>,
    pending: Vec<Validator>,
    next: Vec<Validator>,
    later: Vec<Validator>,
}

fn sets() -> Sets {
    Sets {
        active: validators(b"genesis active set"),
        pending: validators(b"genesis pending set"),
        next: validators(b"first epoch mark set"),
        later: validators(b"second epoch mark set"),
    }
}

fn all(sets: &Sets) -> Vec<&Validator> {
    [&sets.active, &sets.pending, &sets.next, &sets.later]
        .into_iter()
        .flatten()
        .collect()
}

fn genesis(params: &Params, sets: &Sets) -> VerifiedHeader {
    let entropy = [[0xa0; 32], [0xa1; 32], [0xa2; 32], [0xa3; 32]];
    let active = pairs(&sets.active);
    let sealing =
        SealingSequence::Keys(fallback_key_sequence(params, &entropy[2], &active).unwrap());
    let state = LightState::from_parts(entropy, active, pairs(&sets.pending), sealing, None, 0);
    let header = Header {
        author_index: u16::MAX,
        ..test_support::header([0; 32], 0)
    };
    let genesis = verified_genesis(params, header.clone(), state.clone());
    assert_eq!(genesis.hash, header.hash(params));
    assert_eq!(genesis.slot, 0);
    assert_eq!(genesis.post_state, state);
    assert!(!genesis.sealed_with_ticket && !genesis.epoch_changed && genesis.anchor);
    genesis
}

/// The tiny parameters, four validator sets and the genesis of the first.
type Setup = (Params, Sets, VerifiedHeader);

#[fixture]
fn setup() -> Setup {
    let params = tiny_params();
    let sets = sets();
    let genesis = genesis(&params, &sets);
    (params, sets, genesis)
}

// Positive synthetic chains.

fn decoded(params: &Params, block: &VerifiedHeader) -> Header {
    Header::decode(params, &block.encoded).unwrap()
}

impl crate::jam::tree::HeaderTree {
    // Expose the signing harness without making the verifier's test module public.
    pub(crate) fn signed_child_fixture() -> (Params, VerifiedHeader, Header, u64) {
        let (params, sets, root) = setup();
        let child = seal(&params, &root, draft(1), &sets.active);
        (params, root, child, NOW)
    }

    pub(crate) fn signed_markless_fixtures() -> (Params, VerifiedHeader, Vec<Header>, u64) {
        let (params, sets, root) = setup();
        let headers = (0u32..100)
            .map(|i| {
                let mut header = seal(&params, &root, draft(1), &sets.active);
                header.extrinsic_hash[..4].copy_from_slice(&i.to_le_bytes());
                let (_, validator, context) =
                    author(&params, &expected(&params, &root, 1), &sets.active, 1);
                header.seal = vrf_sign(
                    &validator.secret,
                    &context,
                    &header.encode_unsigned(&params),
                );
                header
            })
            .collect();
        (params, root, headers, NOW)
    }
}

#[rstest]
fn epoch_change_activates_pending_set_not_the_mark(setup: Setup) {
    let (params, sets, genesis) = setup;
    assert_ne!(
        genesis.post_state.epoch().active,
        genesis.post_state.epoch().pending
    );

    let h1 = extend(&params, &genesis, draft(3), &sets.active);
    assert!(!h1.epoch_changed && !h1.sealed_with_ticket && !h1.anchor);
    assert_eq!(h1.post_state.epoch().active, pairs(&sets.active));
    assert_eq!(h1.post_state.epoch().pending, pairs(&sets.pending));
    assert_eq!(
        h1.post_state.entropy()[1..],
        genesis.post_state.entropy()[1..]
    );
    assert_ne!(h1.post_state.entropy()[0], genesis.post_state.entropy()[0]);
    assert_eq!(h1.post_state.slot(), 3);
    assert_eq!(
        h1.post_state.epoch().sealing,
        genesis.post_state.epoch().sealing
    );

    // First epoch change: the genesis *pending* set seals, the mark's set queues.
    let d2 = draft(12).epoch(mark(&h1, &pairs(&sets.next)));
    let h2 = extend(&params, &h1, d2.clone(), &sets.pending);
    assert!(h2.epoch_changed && !h2.sealed_with_ticket);
    assert_eq!(h2.post_state.epoch().active, pairs(&sets.pending));
    assert_eq!(h2.post_state.epoch().pending, pairs(&sets.next));
    let eta = h1.post_state.entropy();
    assert_eq!(h2.post_state.entropy()[1..], [eta[0], eta[1], eta[2]]);
    assert_eq!(
        h2.post_state.epoch().sealing,
        SealingSequence::Keys(
            fallback_key_sequence(&params, &eta[1], &pairs(&sets.pending)).unwrap()
        )
    );
    assert_eq!(h2.post_state.pending_tickets(), None);
    let author_key =
        h2.post_state.epoch().active[usize::from(decoded(&params, &h2).author_index)].0;
    assert!(sets.pending.iter().any(|v| v.keys.0 == author_key));

    // The same header sealed as if the mark's set (or the old active set) had
    // become active is rejected.
    for wrong in [&sets.next, &sets.active] {
        let wrong_pairs = pairs(wrong);
        let sealing = fallback_key_sequence(&params, &eta[1], &wrong_pairs).unwrap();
        let wrong_expected = Expected {
            active: wrong_pairs,
            eta3: eta[2],
            sealing: SealingSequence::Keys(sealing),
        };
        let (index, validator, context) = author(&params, &wrong_expected, wrong, 12);
        let header = seal_with(&params, &h1, d2.clone(), index, validator, &context);
        assert!(matches!(
            verify(&params, &h1, header),
            Err(VerifyError::FallbackAuthorMismatch | VerifyError::BadSealSignature(_))
        ));
    }

    // Second epoch change: the mark's set from h2 seals, the new mark queues.
    let d3 = draft(24).epoch(mark(&h2, &pairs(&sets.later)));
    let h3 = extend(&params, &h2, d3, &sets.next);
    assert_eq!(h3.post_state.epoch().active, pairs(&sets.next));
    assert_eq!(h3.post_state.epoch().pending, pairs(&sets.later));
    let h4 = extend(&params, &h3, draft(25), &sets.next);
    assert_eq!(h4.post_state.epoch().active, pairs(&sets.next));
    assert_eq!(h4.post_state.epoch().sealing, h3.post_state.epoch().sealing);
    assert_eq!(h4.hash, decoded(&params, &h4).hash(&params));
    assert_eq!(h4.parent, h3.hash);
}

#[test]
fn shrinking_and_growing_sets_use_post_rotation_author_bounds() {
    let mut params = tiny_params();
    params.core_count = 4;
    params.max_validators = 12;
    for grow in [false, true] {
        let mut sets = sets();
        if grow {
            sets.pending.extend(validators(b"larger pending"));
        } else {
            sets.active.extend(validators(b"larger active"));
            sets.next.extend(validators(b"larger next"));
        }
        let root = genesis(&params, &sets);
        root.post_state.validate(&params).unwrap();
        // Two rotations exercise both sizes in the active position, including
        // a smaller pending mark while twelve validators are active.
        let mut parent = root;
        for (slot, active, next) in [
            (12, &sets.pending, &sets.next),
            (24, &sets.next, &sets.later),
        ] {
            let draft = draft(slot).epoch(mark(&parent, &pairs(next)));
            let expected = expected(&params, &parent, slot);
            let (_, signer, context) = author(&params, &expected, active, slot);
            let invalid = seal_with(
                &params,
                &parent,
                draft.clone(),
                u16::try_from(active.len()).unwrap(),
                signer,
                &context,
            );
            // The signature is authentic; only its index is outside the new set.
            assert!(
                crate::jam::crypto::bandersnatch_vrf_verify(
                    &signer.keys.0,
                    &context,
                    &invalid.encode_unsigned(&params),
                    &invalid.seal,
                )
                .is_ok()
            );
            assert_eq!(
                verify(&params, &parent, invalid),
                Err(VerifyError::AuthorIndexOutOfRange)
            );
            let child = extend(&params, &parent, draft, active);
            assert_eq!(child.post_state.epoch().active, pairs(active));
            assert_eq!(child.post_state.epoch().pending, pairs(next));
            child.post_state.validate(&params).unwrap();
            parent = child;
        }
    }
}

#[test]
fn epoch_marks_reject_illegal_variable_counts_before_rotation() {
    let mut params = tiny_params();
    params.core_count = 4;
    params.max_validators = 12;
    let sets = sets();
    let root = genesis(&params, &sets);
    for count in [0, 3, 5, 7, 13, 15] {
        let draft = draft(12).epoch(mark(&root, &vec![sets.next[0].keys; count]));
        let header = seal(&params, &root, draft, &sets.pending);
        assert_eq!(
            verify(&params, &root, header),
            Err(VerifyError::EpochMarkLength)
        );
    }
}

#[rstest]
fn tickets_mark_seals_the_next_epoch(setup: Setup) {
    let (params, sets, genesis) = setup;
    let tickets = tickets_mark(&params, &genesis, &sets.pending);

    let d1 = draft(10).tickets(tickets.clone());
    let h1 = extend(&params, &genesis, d1, &sets.active);
    assert!(!h1.sealed_with_ticket);
    assert_eq!(h1.post_state.pending_tickets(), Some(tickets.as_slice()));
    assert_eq!(
        h1.post_state.epoch().sealing,
        genesis.post_state.epoch().sealing
    );

    let h2 = extend(&params, &h1, draft(11), &sets.active);
    assert_eq!(h2.post_state.pending_tickets(), Some(tickets.as_slice()));

    let d3 = draft(12).epoch(mark(&h2, &pairs(&sets.next)));
    let h3 = extend(&params, &h2, d3, &sets.pending);
    assert!(h3.epoch_changed && h3.sealed_with_ticket);
    assert_eq!(
        h3.post_state.epoch().sealing,
        SealingSequence::Tickets(tickets.clone())
    );
    assert_eq!(h3.post_state.pending_tickets(), None);
    assert_eq!(h3.post_state.epoch().active, pairs(&sets.pending));

    let h4 = extend(&params, &h3, draft(17), &sets.pending);
    assert!(h4.sealed_with_ticket && !h4.epoch_changed);
    assert_eq!(
        h4.post_state.epoch().sealing,
        SealingSequence::Tickets(tickets)
    );

    // Without a tickets mark in the tail, the next epoch falls back to keys.
    let d5 = draft(24).epoch(mark(&h4, &pairs(&sets.later)));
    let h5 = extend(&params, &h4, d5, &sets.next);
    assert!(h5.epoch_changed && !h5.sealed_with_ticket);
    assert!(matches!(
        h5.post_state.epoch().sealing,
        SealingSequence::Keys(_)
    ));
}

#[test]
fn pre_tail_saturated_anchor_verifies_fallback_next_epoch() {
    let params = tiny_params();
    let sets = sets();
    let base = genesis(&params, &sets);
    let parent = extend(&params, &base, draft(9), &sets.active);
    let keys = |pairs: &[ValidatorPair]| {
        pairs
            .iter()
            .map(|&(bandersnatch, ed25519)| ValidatorKey {
                bandersnatch,
                ed25519,
                bls: [0; 144],
                metadata: [0; 128],
            })
            .collect()
    };
    let mut accumulator = tickets_mark(&params, &parent, &sets.pending);
    accumulator.sort_by_key(|ticket| ticket.id);
    let anchor = GenesisLightState {
        safrole: SafroleState {
            pending_validators: keys(&parent.post_state.epoch().pending),
            epoch_root: [0; 144],
            sealing: parent.post_state.epoch().sealing.clone(),
            ticket_accumulator: accumulator,
        },
        entropy: parent.post_state.entropy(),
        active_validators: keys(&parent.post_state.epoch().active),
        slot: parent.slot,
    };
    let state = LightState::from_anchor(&params, &anchor).unwrap();
    assert_eq!(state, parent.post_state);
    assert_eq!(state.pending_tickets(), None);
    let anchored = verified_genesis(&params, decoded(&params, &parent), state);
    let d = draft(12).epoch(mark(&parent, &pairs(&sets.next)));
    let header = seal(&params, &parent, d, &sets.pending);
    let verified = verify(&params, &anchored, header.clone()).unwrap();
    assert!(!verified.sealed_with_ticket && verified.epoch_changed);
    assert_eq!(verified, verify(&params, &parent, header).unwrap());
}

#[rstest]
fn skipped_epoch_discards_tickets(setup: Setup) {
    let (params, sets, genesis) = setup;
    let tickets = tickets_mark(&params, &genesis, &sets.pending);
    let d1 = draft(10).tickets(tickets.clone());
    let h1 = extend(&params, &genesis, d1, &sets.active);

    let d2 = draft(24).epoch(mark(&h1, &pairs(&sets.next)));
    let h2 = extend(&params, &h1, d2.clone(), &sets.pending);
    assert!(h2.epoch_changed && !h2.sealed_with_ticket);
    assert_eq!(h2.post_state.epoch().active, pairs(&sets.pending));
    assert_eq!(
        h2.post_state.epoch().sealing,
        SealingSequence::Keys(
            fallback_key_sequence(&params, &h1.post_state.entropy()[1], &pairs(&sets.pending))
                .unwrap()
        )
    );

    // Sealing the skipped-epoch header with the discarded tickets is rejected.
    let ticket_expected = Expected {
        active: pairs(&sets.pending),
        eta3: h1.post_state.entropy()[2],
        sealing: SealingSequence::Tickets(tickets),
    };
    let (index, validator, context) = author(&params, &ticket_expected, &sets.pending, 24);
    let header = seal_with(&params, &h1, d2, index, validator, &context);
    assert!(matches!(
        verify(&params, &h1, header),
        Err(VerifyError::FallbackAuthorMismatch | VerifyError::BadSealSignature(_))
    ));
}

#[rstest]
fn tickets_mark_position_rule(setup: Setup) {
    let (params, sets, genesis) = setup;
    let tickets = tickets_mark(&params, &genesis, &sets.pending);
    let with_mark = |slot: u32| draft(slot).tickets(tickets.clone());
    let seal_on = |parent: &VerifiedHeader, d: Draft| seal(&params, parent, d, &sets.active);

    // Allowed: parent phase < Y <= phase, same epoch, including skipped slots.
    assert!(verify(&params, &genesis, seal_on(&genesis, with_mark(10))).is_ok());
    assert!(verify(&params, &genesis, seal_on(&genesis, with_mark(11))).is_ok());
    let h9 = extend(&params, &genesis, draft(9), &sets.active);
    assert!(verify(&params, &h9, seal_on(&h9, with_mark(11))).is_ok());

    // Not the first tail block: parent already in the tail.
    let h10 = extend(&params, &genesis, draft(10), &sets.active);
    assert_eq!(
        verify(&params, &h10, seal_on(&h10, with_mark(11))),
        Err(VerifyError::TicketsMarkUnexpected)
    );
    // Before the tail.
    assert_eq!(
        verify(&params, &genesis, seal_on(&genesis, with_mark(5))),
        Err(VerifyError::TicketsMarkUnexpected)
    );
    // On an epoch change, with and without the epoch mark.
    let d = with_mark(12).epoch(mark(&h9, &pairs(&sets.next)));
    assert_eq!(
        verify(&params, &h9, seal(&params, &h9, d, &sets.pending)),
        Err(VerifyError::TicketsMarkUnexpected)
    );
    assert_eq!(
        verify(
            &params,
            &h9,
            seal(&params, &h9, with_mark(12), &sets.pending)
        ),
        Err(VerifyError::EpochMarkMissing)
    );

    // Right position, wrong length.
    for len in [0, 11, 13] {
        let d = draft(10).tickets(vec![tickets[0].clone(); len]);
        assert_eq!(
            verify(&params, &genesis, seal_on(&genesis, d)),
            Err(VerifyError::TicketsMarkLength)
        );
    }
}

#[rstest]
fn slot_time_tolerance(setup: Setup) {
    let (params, sets, genesis) = setup;
    let header = seal(&params, &genesis, draft(7), &sets.active);
    let start = JAM_COMMON_ERA + 7 * 6;
    assert!(verify_header(&params, &genesis, header.clone(), start - 6).is_ok());
    assert!(verify_header(&params, &genesis, header.clone(), start + 1_000_000).is_ok());
    assert_eq!(
        verify_header(&params, &genesis, header.clone(), start - 7),
        Err(VerifyError::SlotInFuture)
    );
    assert_eq!(
        verify_header(&params, &genesis, header.clone(), 0),
        Err(VerifyError::SlotInFuture)
    );
    assert!(verify_header(&params, &genesis, header, u64::MAX).is_ok());

    // Widened arithmetic: the largest slot and slot period start ~1.8e19 seconds
    // after the era, still in the future for a plausible clock (the time check
    // precedes everything that looks at the seal, so the broken seal is moot).
    let mut huge = params.clone();
    huge.slot_seconds = u32::MAX;
    let mut far = seal(&params, &genesis, draft(7), &sets.active);
    far.slot = u32::MAX;
    assert_eq!(
        verify_header(&huge, &genesis, far.clone(), JAM_COMMON_ERA + 1_000_000_000),
        Err(VerifyError::SlotInFuture)
    );
    assert_eq!(
        verify_header(&huge, &genesis, far, u64::MAX),
        Err(VerifyError::EpochMarkMissing)
    );
}

// Negative tests: one per `VerifyError` variant, in check order.

#[rstest]
fn rejects_invalid_parent_state(setup: Setup) {
    let (params, sets, genesis) = setup;
    let header = seal(&params, &genesis, draft(1), &sets.active);

    let mut zero_epoch = params.clone();
    zero_epoch.epoch_len = 0;
    assert_eq!(
        verify_header(&zero_epoch, &genesis, header.clone(), NOW),
        Err(VerifyError::InvalidParentState(StateError::ZeroEpochLength))
    );
    let mut zero_validators = params.clone();
    zero_validators.max_validators = 0;
    assert_eq!(
        verify_header(&zero_validators, &genesis, header.clone(), NOW),
        Err(VerifyError::InvalidParentState(
            StateError::ZeroValidatorCount
        ))
    );
    let mut empty = genesis.clone();
    empty.post_state.epoch_mut().pending.clear();
    assert_eq!(
        verify(&params, &empty, header.clone()),
        Err(VerifyError::InvalidParentState(
            StateError::EmptyValidatorSet
        ))
    );
    let mut short = genesis.clone();
    short.post_state.epoch_mut().sealing = SealingSequence::Keys(Vec::new());
    assert_eq!(
        verify(&params, &short, header.clone()),
        Err(VerifyError::InvalidParentState(StateError::SealingLength))
    );
    let mut bad_tickets = genesis;
    bad_tickets.post_state.set_pending_tickets(&[Ticket {
        id: [0; 32],
        attempt: 0,
    }]);
    assert_eq!(
        verify(&params, &bad_tickets, header),
        Err(VerifyError::InvalidParentState(StateError::SealingLength))
    );
}

#[rstest]
fn rejects_wrong_parent(setup: Setup) {
    let (params, sets, genesis) = setup;
    let mut header = seal(&params, &genesis, draft(1), &sets.active);
    header.parent[0] ^= 1;
    assert_eq!(
        verify(&params, &genesis, header),
        Err(VerifyError::ParentMismatch)
    );
}

#[rstest]
fn rejects_non_increasing_slot(setup: Setup) {
    let (params, sets, genesis) = setup;
    let h5 = extend(&params, &genesis, draft(5), &sets.active);
    for slot in [0, 4, 5] {
        let header = seal(&params, &h5, draft(slot), &sets.active);
        assert_eq!(
            verify(&params, &h5, header),
            Err(VerifyError::SlotNotIncreasing)
        );
    }
}

#[rstest]
fn rejects_epoch_mark_errors(setup: Setup) {
    let (params, sets, genesis) = setup;

    let header = seal(&params, &genesis, draft(12), &sets.pending);
    assert_eq!(
        verify(&params, &genesis, header),
        Err(VerifyError::EpochMarkMissing)
    );

    let d = draft(4).epoch(mark(&genesis, &pairs(&sets.next)));
    let header = seal(&params, &genesis, d, &sets.active);
    assert_eq!(
        verify(&params, &genesis, header),
        Err(VerifyError::EpochMarkUnexpected)
    );
}

#[rstest]
#[case::entropy(VerifyError::EpochMarkEntropyMismatch)]
#[case::tickets_entropy(VerifyError::EpochMarkTicketsEntropyMismatch)]
fn rejects_epoch_mark_entropy_mismatch(setup: Setup, #[case] error: VerifyError) {
    let (params, sets, genesis) = setup;
    for with_tickets in [false, true] {
        let mut d = draft(10);
        if with_tickets {
            d.tickets_mark = Some(tickets_mark(&params, &genesis, &sets.pending));
        }
        let parent = extend(&params, &genesis, d, &sets.active);
        // Consecutive and skipped epochs both use the prior state's entropy.
        for slot in [12, 24] {
            let mut d = draft(slot).epoch(mark(&parent, &pairs(&sets.next)));
            let good = seal(&params, &parent, d.clone(), &sets.pending);
            let verified = verify(&params, &parent, good.clone()).unwrap();
            assert_eq!(verified.sealed_with_ticket, with_tickets && slot == 12);

            let mark = d.epoch_mark.as_mut().unwrap();
            match error {
                VerifyError::EpochMarkEntropyMismatch => mark.entropy[0] ^= 1,
                VerifyError::EpochMarkTicketsEntropyMismatch => mark.tickets_entropy[0] ^= 1,
                _ => unreachable!(),
            }
            let expected = expected(&params, &parent, slot);
            let (index, validator, context) = author(&params, &expected, &sets.pending, slot);
            let bad = seal_with(&params, &parent, d, index, validator, &context);
            assert_eq!(bad.author_index, good.author_index);
            assert_ne!(bad.seal, good.seal);

            // Verify both signatures independently: only the mark field is wrong.
            let output = bandersnatch_vrf_verify(
                &validator.keys.0,
                &context,
                &bad.encode_unsigned(&params),
                &bad.seal,
            )
            .unwrap();
            let entropy_context = [b"jam_entropy".as_slice(), &output.0].concat();
            bandersnatch_vrf_verify(
                &validator.keys.0,
                &entropy_context,
                &[],
                &bad.entropy_source,
            )
            .unwrap();
            assert_eq!(verify(&params, &parent, bad), Err(error));
        }
    }
}

#[rstest]
fn rejects_author_errors(setup: Setup) {
    let (params, sets, genesis) = setup;
    let good = seal(&params, &genesis, draft(2), &sets.active);
    assert!(verify(&params, &genesis, good.clone()).is_ok());

    for index in [6, 7, u16::MAX] {
        let mut header = good.clone();
        header.author_index = index;
        assert_eq!(
            verify(&params, &genesis, header),
            Err(VerifyError::AuthorIndexOutOfRange)
        );
    }

    let mut header = good.clone();
    header.author_index = (good.author_index + 1) % 6;
    assert_eq!(
        verify(&params, &genesis, header),
        Err(VerifyError::FallbackAuthorMismatch)
    );
}

#[rstest]
fn rejects_bad_seal_signature(setup: Setup) {
    let (params, sets, genesis) = setup;
    let good = seal(&params, &genesis, draft(2), &sets.active);

    // Every mutation of the unsigned header not caught earlier breaks the seal.
    let mutations: [fn(&mut Header); 4] = [
        |h| h.prior_state_root[0] ^= 1,
        |h| h.extrinsic_hash[31] ^= 1,
        |h| h.offenders_mark.push([9; 32]),
        |h| h.entropy_source[40] ^= 1,
    ];
    for mutate in mutations {
        let mut header = good.clone();
        mutate(&mut header);
        assert_eq!(
            verify(&params, &genesis, header),
            Err(VerifyError::BadSealSignature(VrfError::VerificationFailed))
        );
    }
    for i in [0, 31, 32, 63, 64, 95] {
        let mut header = good.clone();
        header.seal[i] ^= 1;
        assert!(matches!(
            verify(&params, &genesis, header),
            Err(VerifyError::BadSealSignature(_))
        ));
    }
    let mut header = good.clone();
    header.seal = [0; 96];
    assert_eq!(
        verify(&params, &genesis, header),
        Err(VerifyError::BadSealSignature(VrfError::InvalidEncoding))
    );
    // Signed under the wrong entropy.
    let expected = expected(&params, &genesis, 2);
    let (index, validator, _) = author(&params, &expected, &sets.active, 2);
    let header = seal_with(
        &params,
        &genesis,
        draft(2),
        index,
        validator,
        &fallback_context(&[7; 32]),
    );
    assert_eq!(
        verify(&params, &genesis, header),
        Err(VerifyError::BadSealSignature(VrfError::VerificationFailed))
    );
}

#[rstest]
fn rejects_seal_ticket_mismatch(setup: Setup) {
    let (params, sets, genesis) = setup;
    let tickets = tickets_mark(&params, &genesis, &sets.pending);
    let d1 = draft(10).tickets(tickets.clone());
    let h1 = extend(&params, &genesis, d1, &sets.active);

    let d2 = draft(12).epoch(mark(&h1, &pairs(&sets.next)));
    let expected = expected(&params, &h1, 12);
    let (index, winner, context) = author(&params, &expected, &sets.pending, 12);
    let good = seal_with(&params, &h1, d2.clone(), index, winner, &context);
    assert!(verify(&params, &h1, good).unwrap().sealed_with_ticket);

    // A valid seal by another validator of the epoch under the ticket's context:
    // the VRF verifies but its output is not the winning ticket.
    let other_index = (index + 1) % 6;
    let other = &sets.pending[usize::from(other_index)];
    assert_ne!(other.keys, winner.keys);
    let header = seal_with(&params, &h1, d2.clone(), other_index, other, &context);
    assert_eq!(
        verify(&params, &h1, header),
        Err(VerifyError::SealTicketMismatch)
    );

    // The winner signing with another attempt does not even verify.
    let wrong_attempt = ticket_context(&expected.eta3, (tickets[0].attempt + 1) % 3);
    let header = seal_with(&params, &h1, d2, index, winner, &wrong_attempt);
    assert_eq!(
        verify(&params, &h1, header),
        Err(VerifyError::BadSealSignature(VrfError::VerificationFailed))
    );
}

#[rstest]
fn rejects_bad_entropy_signature(setup: Setup) {
    let (params, sets, genesis) = setup;
    let expected = expected(&params, &genesis, 2);
    let (index, validator, context) = author(&params, &expected, &sets.active, 2);
    let reseal = |header: &mut Header| {
        let unsigned = header.encode_unsigned(&params);
        header.seal = vrf_sign(&validator.secret, &context, &unsigned);
    };

    // Entropy source signed over the wrong seal output, the seal itself valid.
    let mut header = seal_with(&params, &genesis, draft(2), index, validator, &context);
    header.entropy_source = vrf_sign(&validator.secret, b"jam_entropy", &[]);
    reseal(&mut header);
    assert_eq!(
        verify(&params, &genesis, header.clone()),
        Err(VerifyError::BadEntropySignature(
            VrfError::VerificationFailed
        ))
    );

    // Entropy source signed by another validator over the right output.
    let other = &sets.active[usize::from((index + 1) % 6)];
    let seal_output = vrf_output(&validator.secret, &context);
    let entropy_context = [b"jam_entropy".as_slice(), &seal_output].concat();
    header.entropy_source = vrf_sign(&other.secret, &entropy_context, &[]);
    reseal(&mut header);
    assert_eq!(
        verify(&params, &genesis, header.clone()),
        Err(VerifyError::BadEntropySignature(
            VrfError::VerificationFailed
        ))
    );

    header.entropy_source = [0; 96];
    reseal(&mut header);
    assert_eq!(
        verify(&params, &genesis, header),
        Err(VerifyError::BadEntropySignature(VrfError::InvalidEncoding))
    );
}

#[test]
fn error_display_is_distinct() {
    let errors = [
        VerifyError::InvalidParentState(StateError::ZeroEpochLength),
        VerifyError::ParentMismatch,
        VerifyError::SlotNotIncreasing,
        VerifyError::SlotInFuture,
        VerifyError::EpochMarkMissing,
        VerifyError::EpochMarkUnexpected,
        VerifyError::EpochMarkLength,
        VerifyError::EpochMarkEntropyMismatch,
        VerifyError::EpochMarkTicketsEntropyMismatch,
        VerifyError::TicketsMarkUnexpected,
        VerifyError::TicketsMarkLength,
        VerifyError::AuthorIndexOutOfRange,
        VerifyError::FallbackAuthorMismatch,
        VerifyError::BadSealSignature(VrfError::VerificationFailed),
        VerifyError::SealTicketMismatch,
        VerifyError::BadEntropySignature(VrfError::InvalidEncoding),
    ];
    let texts: Vec<_> = errors.iter().map(|e| alloc::format!("{e}")).collect();
    for (i, text) in texts.iter().enumerate() {
        assert!(!text.is_empty());
        assert!(texts.iter().skip(i + 1).all(|other| other != text));
    }
}

// Fuzzing: `verify_header` is total over mutated headers.

fn mutate_bytes(rng: &mut rand::rngs::StdRng, bytes: &mut Vec<u8>) {
    for _ in 0..rng.gen_range(1..4) {
        match rng.gen_range(0..4) {
            0 if !bytes.is_empty() => {
                let i = rng.gen_range(0..bytes.len());
                bytes[i] ^= 1 << rng.gen_range(0..8);
            }
            1 if !bytes.is_empty() => {
                let i = rng.gen_range(0..bytes.len());
                bytes[i] = rng.r#gen();
            }
            2 => {
                let i = rng.gen_range(0..=bytes.len());
                bytes.insert(i, rng.r#gen());
            }
            _ if !bytes.is_empty() => {
                let i = rng.gen_range(0..bytes.len());
                bytes.remove(i);
            }
            _ => bytes.push(rng.r#gen()),
        }
    }
}

fn mutate_header(rng: &mut rand::rngs::StdRng, header: &mut Header, pool: &[ValidatorPair]) {
    match rng.gen_range(0..9) {
        0 => header.parent = rng.r#gen(),
        1 => header.slot = rng.r#gen::<u32>() >> rng.gen_range(0..32),
        2 => header.author_index = rng.gen_range(0..8),
        3 => {
            let len = rng.gen_range(0..8);
            header.epoch_mark = Some(EpochMark {
                entropy: rng.r#gen(),
                tickets_entropy: rng.r#gen(),
                validators: pool.iter().cycle().take(len).copied().collect(),
            });
        }
        4 => header.epoch_mark = None,
        5 => {
            let len = rng.gen_range(0..14);
            header.tickets_mark = Some(
                (0..len)
                    .map(|_| Ticket {
                        id: rng.r#gen(),
                        attempt: rng.gen_range(0..4),
                    })
                    .collect(),
            );
        }
        6 => header.tickets_mark = None,
        7 => header.seal[rng.gen_range(0..96)] ^= 1 << rng.gen_range(0..8),
        _ => header.entropy_source[rng.gen_range(0..96)] ^= 1 << rng.gen_range(0..8),
    }
}

#[rstest]
fn fuzzed_headers_never_panic(setup: Setup) {
    let (params, sets, genesis) = setup;
    let tickets = tickets_mark(&params, &genesis, &sets.pending);
    let d1 = draft(10).tickets(tickets);
    let h1 = extend(&params, &genesis, d1, &sets.active);
    let d2 = draft(12).epoch(mark(&h1, &pairs(&sets.next)));
    let h2 = extend(&params, &h1, d2, &sets.pending);
    let h3 = extend(&params, &h2, draft(13), &sets.pending);
    let seeds = [
        (&genesis, decoded(&params, &h1)),
        (&h1, decoded(&params, &h2)),
        (&h2, decoded(&params, &h3)),
    ];
    let pool: Vec<ValidatorPair> = all(&sets).into_iter().map(|v| v.keys).collect();
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xB3);
    let mut decoded = 0;
    let mut rejected = 0;
    for round in 0..3000 {
        let (parent, original) = &seeds[round % seeds.len()];
        let mut header = original.clone();
        if round % 2 == 0 {
            let mut bytes = header.encode(&params);
            mutate_bytes(&mut rng, &mut bytes);
            let Ok(mutated) = Header::decode(&params, &bytes) else {
                continue;
            };
            header = mutated;
            decoded += 1;
        } else {
            for _ in 0..rng.gen_range(1..3) {
                mutate_header(&mut rng, &mut header, &pool);
            }
        }
        let now = if rng.gen_bool(0.9) {
            NOW
        } else {
            rng.next_u64()
        };
        match verify_header(&params, parent, header, now) {
            Ok(verified) => assert_eq!(
                Header::decode(&params, &verified.encoded).unwrap(),
                *original
            ),
            Err(_) => rejected += 1,
        }
    }
    assert!(decoded > 100, "{decoded}");
    assert!(rejected > 1000, "{rejected}");

    // Degenerate parent states never panic either.
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xB4);
    for _ in 0..200 {
        let mut parent = genesis.clone();
        parent
            .post_state
            .epoch_mut()
            .active
            .truncate(rng.gen_range(0..7));
        parent
            .post_state
            .epoch_mut()
            .pending
            .truncate(rng.gen_range(0..7));
        parent
            .post_state
            .set_slot(rng.r#gen::<u32>() >> rng.gen_range(0..32));
        if rng.gen_bool(0.5) {
            parent.post_state.epoch_mut().sealing =
                SealingSequence::Keys(vec![rng.r#gen(); rng.gen_range(0..14)]);
        }
        let mut params = params.clone();
        if rng.gen_bool(0.2) {
            params.epoch_len = rng.gen_range(0..3);
        }
        let _ = verify_header(&params, &parent, seeds[0].1.clone(), NOW);
    }
}

// Signed GP 0.8.1 conformance traces, with their independent entropy and state roots.

fn trace_anchor(params: &Params, row: &serde_json::Value) -> VerifiedHeader {
    let header = Header::decode(params, &json_bytes(&row["header"])).unwrap();
    let state: Vec<_> = [4, 6, 8, 11]
        .into_iter()
        .map(|item| {
            let key = crate::jam::trie::state_key(item);
            let value = json_bytes(&row["state"][item.to_string()]);
            (key, value)
        })
        .collect();
    let anchor = GenesisLightState::from_state_items(
        params,
        state.iter().map(|(key, value)| (key, value.as_slice())),
    )
    .unwrap();
    verified_genesis(
        params,
        header,
        LightState::from_anchor(params, &anchor).unwrap(),
    )
}

#[rstest]
#[case::fallback("fallback", false)]
#[case::safrole("safrole", true)]
fn conformance_trace_authenticates_all_headers(#[case] trace: &str, #[case] ticket_seals: bool) {
    let params = tiny_params();
    let rows = load_json(
        &fixture_dir()
            .join("gp081")
            .join(alloc::format!("{trace}.json")),
    );
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 101);
    let mut previous = &rows[0];
    let mut tip = trace_anchor(&params, previous);
    let mut checkpoints = 0;
    let mut ticket_count = 0;
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xA5);
    for row in &rows[1..] {
        let bytes = json_bytes(&row["header"]);
        let header = Header::decode(&params, &bytes).unwrap();
        assert_eq!(header.encode(&params), bytes);
        assert_eq!(header.prior_state_root, json_array(&previous["root"]));
        let start = JAM_COMMON_ERA + u64::from(header.slot) * 6;
        let check = |header| verify_header(&params, &tip, header, NOW);

        let mut wrong_parent = header.clone();
        wrong_parent.parent[5] ^= 1;
        assert_eq!(check(wrong_parent), Err(VerifyError::ParentMismatch));
        assert_eq!(
            verify_header(&params, &tip, header.clone(), start - 7),
            Err(VerifyError::SlotInFuture)
        );
        let mut wrong_signature = header.clone();
        wrong_signature.seal[70] ^= 1;
        assert!(matches!(
            check(wrong_signature),
            Err(VerifyError::BadSealSignature(_))
        ));
        let mut wrong_entropy = header.clone();
        wrong_entropy.entropy_source[70] ^= 1;
        assert!(matches!(
            check(wrong_entropy),
            Err(VerifyError::BadSealSignature(_))
        ));
        for _ in 0..10 {
            let mut mutated = bytes.clone();
            mutate_bytes(&mut rng, &mut mutated);
            if let Ok(decoded) = Header::decode(&params, &mutated) {
                assert!(decoded == header || check(decoded).is_err());
            }
        }

        let next = check(header).unwrap_or_else(|error| panic!("{trace} {}: {error}", row["step"]));
        let expected_entropy =
            crate::jam::codec::decode_entropy(&json_bytes(&row["entropy"])).unwrap();
        assert_eq!(next.post_state().entropy(), expected_entropy);
        ticket_count += usize::from(next.sealed_with_ticket);
        if row.get("state").is_some() {
            let checkpoint = trace_anchor(&params, row);
            assert_eq!(checkpoint.hash, next.hash);
            assert_eq!(checkpoint.post_state, next.post_state);
            checkpoints += 1;
        }
        tip = next;
        previous = row;
    }
    assert!(checkpoints > 0);
    assert_eq!(ticket_count > 0, ticket_seals);
}
