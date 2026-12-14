//! SP1 compressed (STARK) proof verification.
//!
//! Thin wrapper around `zkaleido-sp1-compressed-verifier`. Inside an SP1 guest that crate defers
//! the check to SP1's recursion (the host must pass the inner proof with
//! `SP1Stdin::write_proof`). Outside the zkVM it verifies the proof natively when the
//! `sp1-compressed-host` feature is on, and reports the predicate type as unsupported when it is
//! off.

use zkaleido_sp1_compressed_verifier::{Sp1CompressedError, parse_vk_digest, verify};

use crate::errors::{PredicateError, PredicateResult};
use crate::type_ids::PredicateTypeId;
use crate::verifier::PredicateVerifier;

/// SP1 compressed proof verifier.
///
/// ## Predicate Format
/// - **Condition**: SP1 program verifying-key digest (`HashableKey::hash_u32`), eight little-endian
///   `u32` words, 32 bytes
/// - **Witness**: bincode-encoded `SP1Proof::Compressed`; ignored inside the SP1 zkVM
/// - **Claim**: SP1 public values bytes
#[derive(Debug, Default)]
pub(crate) struct Sp1CompressedVerifier;

impl PredicateVerifier for Sp1CompressedVerifier {
    type Condition = [u32; 8];
    type Witness = Vec<u8>;

    fn parse_condition(&self, condition: &[u8]) -> PredicateResult<Self::Condition> {
        parse_vk_digest(condition).map_err(|e| PredicateError::ConditionParsingFailed {
            id: PredicateTypeId::Sp1Compressed,
            reason: e.to_string(),
        })
    }

    fn parse_witness(&self, witness: &[u8]) -> PredicateResult<Self::Witness> {
        Ok(witness.to_vec())
    }

    fn verify_inner(
        &self,
        vk_digest: &Self::Condition,
        claim: &[u8],
        proof: &Self::Witness,
    ) -> PredicateResult<()> {
        verify(vk_digest, claim, proof).map_err(|e| match e {
            Sp1CompressedError::HostVerifierDisabled => PredicateError::UnsupportedPredicateType {
                id: PredicateTypeId::Sp1Compressed,
                reason: "enable the 'sp1-compressed-host' feature to verify SP1 compressed \
                         proofs outside the zkVM"
                    .to_string(),
            },
            e => PredicateError::VerificationFailed {
                id: PredicateTypeId::Sp1Compressed,
                reason: e.to_string(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PredicateKey;
    use crate::test_utils::assert_predicate_parsing_failed;

    #[test]
    fn condition_must_be_32_bytes() {
        for len in [0, 31, 33] {
            let key = PredicateKey::try_new(PredicateTypeId::Sp1Compressed, vec![0; len]).unwrap();
            assert_predicate_parsing_failed(
                key.validate_condition(),
                PredicateTypeId::Sp1Compressed,
            );
        }
        let key = PredicateKey::try_new(PredicateTypeId::Sp1Compressed, vec![0; 32]).unwrap();
        key.validate_condition().unwrap();
    }

    #[test]
    #[cfg(not(feature = "sp1-compressed-host"))]
    fn host_verification_needs_feature() {
        let key = PredicateKey::try_new(PredicateTypeId::Sp1Compressed, vec![0; 32]).unwrap();
        match key.verify_claim_witness(b"claim", b"witness") {
            Err(PredicateError::UnsupportedPredicateType { id, reason }) => {
                assert_eq!(id, PredicateTypeId::Sp1Compressed);
                assert!(reason.contains("sp1-compressed-host"));
            }
            res => panic!("Expected UnsupportedPredicateType error, got: {res:?}"),
        }
    }

    #[cfg(feature = "sp1-compressed-host")]
    mod host {
        use zkaleido::ProofReceiptWithMetadata;

        use super::*;
        use crate::test_utils::assert_verification_failed;

        /// Vk digest of the `fibonacci` program the fixture proof was made with.
        const VK_DIGEST: [u8; 32] =
            *include_bytes!("../../data/proofs/fibonacci_SP1_v6.1.0.vk_digest.bin");

        fn load_key_claim_witness() -> (PredicateKey, Vec<u8>, Vec<u8>) {
            let proof = ProofReceiptWithMetadata::load(
                "data/proofs/fibonacci_SP1_v6.1.0.compressed.proof.bin",
            )
            .unwrap();
            let key =
                PredicateKey::try_new(PredicateTypeId::Sp1Compressed, VK_DIGEST.to_vec()).unwrap();
            let claim = proof.receipt().public_values().as_bytes().to_vec();
            let witness = proof.receipt().proof().as_bytes().to_vec();
            (key, claim, witness)
        }

        #[test]
        fn real_proof_is_accepted() {
            let (key, claim, witness) = load_key_claim_witness();
            key.verify_claim_witness(&claim, &witness).unwrap();
        }

        #[test]
        fn wrong_claim_is_rejected() {
            let (key, mut claim, witness) = load_key_claim_witness();
            claim[0] ^= 1;
            assert_verification_failed(
                key.verify_claim_witness(&claim, &witness),
                PredicateTypeId::Sp1Compressed,
            );
        }

        #[test]
        fn wrong_vk_digest_is_rejected() {
            let (_, claim, witness) = load_key_claim_witness();
            let mut vk_digest = VK_DIGEST;
            vk_digest[0] ^= 1;
            let key =
                PredicateKey::try_new(PredicateTypeId::Sp1Compressed, vk_digest.to_vec()).unwrap();
            assert_verification_failed(
                key.verify_claim_witness(&claim, &witness),
                PredicateTypeId::Sp1Compressed,
            );
        }

        #[test]
        fn garbage_witness_is_rejected() {
            let (key, claim, _) = load_key_claim_witness();
            assert_verification_failed(
                key.verify_claim_witness(&claim, b"not a proof"),
                PredicateTypeId::Sp1Compressed,
            );
        }
    }
}
