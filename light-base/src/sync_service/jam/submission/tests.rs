// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

use super::*;
use serde_json::Value;

#[test]
fn gray_paper_shuffle_matches_official_vectors() {
    let fixtures: Vec<Value> = serde_json::from_str(include_str!("fixtures/shuffle.json")).unwrap();
    for case in fixtures {
        let entropy = hex::decode(case["entropy"].as_str().unwrap()).unwrap();
        let count = case["input"].as_u64().unwrap() as usize;
        let expected: Vec<usize> = serde_json::from_value(case["output"].clone()).unwrap();
        assert_eq!(
            shuffled((0..count).collect(), entropy.try_into().unwrap()),
            expected,
        );
    }
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

fn integer(value: &Value) -> u32 {
    value.as_u64().unwrap().try_into().unwrap()
}

#[test]
fn authenticated_assignments_and_context_offsets_match_tiny_and_full_vectors() {
    for (json, validators, work_package) in [
        (
            include_str!("fixtures/tiny.json"),
            include_bytes!("fixtures/tiny-validators.bin").as_slice(),
            include_bytes!("fixtures/tiny-work-package.bin").as_slice(),
        ),
        (
            include_str!("fixtures/full.json"),
            include_bytes!("fixtures/full-validators.bin").as_slice(),
            include_bytes!("fixtures/full-work-package.bin").as_slice(),
        ),
    ] {
        let fixture: Value = serde_json::from_str(json).unwrap();
        let context = Anchor::from_package(work_package).unwrap();
        assert_eq!(context.hash.as_slice(), bytes(&fixture["anchor"]));
        assert_eq!(context.root.as_slice(), bytes(&fixture["state_root"]));
        assert_eq!(context.slot, integer(&fixture["anchor_slot"]));
        assert_eq!(context.lookup_slot, integer(&fixture["lookup_slot"]));
        assert!(Anchor::from_package(&work_package[..200]).is_err());

        let shape = &fixture["protocol_parameters"];
        let core_count = integer(&shape["core_count"]) as u16;
        let mut encoded = [0; 122];
        encoded[24..26].copy_from_slice(&core_count.to_le_bytes());
        let mut params = Params::from_protocol_parameters(&encoded).unwrap();
        params.epoch_len = integer(&shape["epoch_period"]);
        params.rotation_period = integer(&shape["rotation_period"]) as u16;
        let slot = integer(&fixture["slot"]);
        let core = integer(&fixture["core"]) as u16;
        let rotation = Rotation::at(slot, &params).unwrap();
        let mut active = codec::decode_active_validators(&params, validators).unwrap();
        // The published metadata has no reachable endpoints. Assign distinct
        // loopback endpoints to its unchanged ordering of validator keys.
        for (index, validator) in active.iter_mut().enumerate() {
            validator.metadata[..16].copy_from_slice(&core::net::Ipv6Addr::LOCALHOST.octets());
            validator.metadata[16..18].copy_from_slice(&(40_000 + index as u16).to_le_bytes());
        }
        let expected_indexes: Vec<_> = fixture["credential_indexes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|index| integer(index) as usize)
            .collect();
        let expected_keys: Vec<_> = expected_indexes
            .iter()
            .map(|index| active[*index].ed25519)
            .collect();
        let mut offenders = alloc::vec![0, 0, 0, 1];
        offenders.extend(bytes(&fixture["offenders"][0]));
        let mut range = VerifiedRange {
            entries: alloc::vec![
                (OFFENDERS_KEY, offenders),
                (ENTROPY_KEY, bytes(&fixture["entropy"])),
                (VALIDATORS_KEY, codec::encode_active_validators(&active)),
            ],
            complete_to: VALIDATORS_KEY,
        };
        let routes = assigned_guarantors(&params, &range, &rotation, core).unwrap();
        assert_eq!(
            routes.iter().map(|(_, key)| *key).collect::<Vec<_>>(),
            expected_keys,
        );
        assert_eq!(
            routes
                .iter()
                .map(|(endpoint, _)| endpoint.port())
                .collect::<Vec<_>>(),
            expected_indexes
                .iter()
                .map(|index| 40_000 + *index as u16)
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            assigned_guarantors(&params, &range, &rotation, core_count)
                .unwrap_err()
                .message,
            "JAM core is inactive",
        );
        // Independently of which keys are excluded, assignment remains indexed
        // by their original validator ordering.
        range.entries[0].1[4..].copy_from_slice(&expected_keys[1]);
        let routes = assigned_guarantors(&params, &range, &rotation, core).unwrap();
        assert_eq!(
            routes.iter().map(|(_, key)| *key).collect::<Vec<_>>(),
            [expected_keys[0], expected_keys[2]],
        );
        let next_boundary = rotation.epoch * params.epoch_len
            + (rotation.index + 1) * u32::from(params.rotation_period);
        let next = Rotation::at(next_boundary, &params).unwrap();
        assert!(
            assigned_guarantors(&params, &range, &next, core)
                .unwrap()
                .iter()
                .all(|(_, key)| !expected_keys.contains(key))
        );
        range.complete_to = ENTROPY_KEY;
        assert!(assigned_guarantors(&params, &range, &rotation, core).is_err());
    }
}

#[test]
fn offender_record_requires_canonical_bounds_and_order() {
    let mut record = alloc::vec![0, 0, 0, 2];
    record.extend_from_slice(&[42; 32]);
    record.extend_from_slice(&[73; 32]);
    assert_eq!(
        codec::decode_offenders(&record).unwrap(),
        &[[42; 32], [73; 32]]
    );
    assert!(codec::decode_offenders(&record[..record.len() - 1]).is_err());
    for tail in [[0; 32], [42; 32]] {
        record[36..].copy_from_slice(&tail);
        assert!(codec::decode_offenders(&record).is_err());
    }
    assert!(codec::decode_offenders(&[0x80, 0, 0, 0, 0]).is_err());
    assert!(codec::decode_offenders(&[0, 0, 0, 0, 0]).is_err());
}
