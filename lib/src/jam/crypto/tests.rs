// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

use super::*;
use crate::jam::test_support::{fixture_dir, json_bytes, json_files, load_json};

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    hex::decode(hex).unwrap().try_into().unwrap()
}

#[test]
fn blake2b_vectors() {
    assert_eq!(
        blake2b_256(b""),
        bytes("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
    );
    assert_eq!(
        blake2b_256(b"abc"),
        bytes("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")
    );
}

#[test]
fn ed25519_rfc8032() {
    let public = bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let signature = bytes(concat!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    ));
    assert!(ed25519_verify(&public, b"", &signature));
    assert!(!ed25519_verify(&public, b"x", &signature));
    for i in 0..64 {
        let mut bad = signature;
        bad[i] ^= 1;
        assert!(!ed25519_verify(&public, b"", &bad));
    }
    let mut bad = public;
    bad[0] ^= 1;
    assert!(!ed25519_verify(&bad, b"", &signature));
    assert!(!ed25519_verify(&public, b"", &[255; 64]));
}

#[test]
fn ed25519_applies_zip215_to_noncanonical_encodings() {
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut signature = [0; 64];
    signature[..32].copy_from_slice(&identity);
    // ZIP-215 accepts these aliases. GRANDPA excludes small-order authority keys.
    let mut noncanonical = [255; 32];
    noncanonical[0] = 0xee; // y = p + 1, an alias of the identity.
    noncanonical[31] = 0x7f;
    let mut negative_zero = identity;
    negative_zero[31] = 0x80;
    for key in [identity, noncanonical, negative_zero] {
        assert!(ed25519_verify(&key, b"message", &signature));
        let mut alias_signature = signature;
        alias_signature[..32].copy_from_slice(&key);
        assert!(ed25519_verify(&identity, b"message", &alias_signature));
    }
}

fn signed() -> ([u8; 32], [u8; 96]) {
    let secret = bandersnatch::Secret::from_seed(blake2b_256(b"smoldot JAM encoding regression"));
    let input = bandersnatch::Input::new(b"context").unwrap();
    let output = secret.output(input);
    let proof = secret.prove_thin(bandersnatch::VrfIo { input, output }, b"aux");
    let mut public = [0; 32];
    secret
        .public()
        .serialize_compressed(&mut public[..])
        .unwrap();
    let mut signature = [0; 96];
    output.serialize_compressed(&mut signature[..32]).unwrap();
    proof.serialize_compressed(&mut signature[32..]).unwrap();
    (public, signature)
}

#[test]
fn canonical_encodings() {
    let (public, signature) = signed();
    assert!(bandersnatch_vrf_verify(&public, b"context", b"aux", &signature).is_ok());
    for range in [0..32, 32..64, 64..96] {
        let mut bad = signature;
        bad[range].fill(255);
        assert_eq!(
            bandersnatch_vrf_verify(&public, b"context", b"aux", &bad),
            Err(VrfError::InvalidEncoding)
        );
    }
    let mut identity = [0; 32];
    identity[0] = 1;
    // y=0 is a small-order point, y=1 is the identity, all-ones is invalid.
    for bad in [[0; 32], identity, [255; 32]] {
        assert_eq!(
            bandersnatch_vrf_verify(&bad, b"context", b"aux", &signature),
            Err(VrfError::InvalidEncoding)
        );
        let mut bad_signature = signature;
        bad_signature[..32].copy_from_slice(&bad);
        assert_eq!(
            bandersnatch_vrf_verify(&public, b"context", b"aux", &bad_signature),
            Err(VrfError::InvalidEncoding)
        );
    }
}

fn tampering(public: &[u8; 32], context: &[u8], aux: &[u8], signature: &[u8; 96]) {
    for i in 0..signature.len() {
        let mut bad = *signature;
        bad[i] ^= 1;
        assert!(bandersnatch_vrf_verify(public, context, aux, &bad).is_err());
    }
    for i in 0..public.len() {
        let mut bad = *public;
        bad[i] ^= 1;
        assert!(bandersnatch_vrf_verify(&bad, context, aux, signature).is_err());
    }
    let mut bad_context = context.to_vec();
    bad_context[0] ^= 1;
    assert!(bandersnatch_vrf_verify(public, &bad_context, aux, signature).is_err());
    let mut bad_aux = aux.to_vec();
    if let Some(first) = bad_aux.first_mut() {
        *first ^= 1;
    } else {
        bad_aux.push(1);
    }
    assert!(bandersnatch_vrf_verify(public, context, &bad_aux, signature).is_err());
}

#[test]
fn vrf_tampering() {
    let (public, signature) = signed();
    tampering(&public, b"context", b"aux", &signature);
}

#[test]
fn legacy_polkajam_seals_are_rejected() {
    let paths = json_files(&fixture_dir().join("polkajam/headers"));
    assert!(paths.len() >= 3);
    for path in paths {
        let fixture = load_json(&path);
        let field = |name: &str| json_bytes(&fixture[name]);
        let public: [u8; 32] = field("author_bandersnatch").try_into().unwrap();
        let seal: [u8; 96] = field("seal_signature_hex").try_into().unwrap();
        assert!(
            bandersnatch_vrf_verify(
                &public,
                &field("seal_context_hex"),
                &field("seal_aux_hex"),
                &seal,
            )
            .is_err()
        );
    }
}
