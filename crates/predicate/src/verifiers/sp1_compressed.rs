//! SP1 compressed (STARK) proof verification.
//!
//! Thin wrapper around `zkaleido-sp1-compressed-verifier`. Inside an SP1 guest that crate defers
//! the check to SP1's recursion (the guest must build `sp1-zkvm` with its `verify` feature, e.g.
//! through `zkaleido-sp1-guest-env/zkvm-verify`, and the host must pass the inner proof with
//! `SP1Stdin::write_proof`). Outside the zkVM it verifies the proof natively when the
//! `sp1-compressed-host` feature is on.

use zkaleido_sp1_compressed_verifier::{parse_vk_digest, verify};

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
        verify(vk_digest, claim, proof).map_err(|e| PredicateError::VerificationFailed {
            id: PredicateTypeId::Sp1Compressed,
            reason: e.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PredicateKey;
    use crate::test_utils::{assert_predicate_parsing_failed, assert_verification_failed};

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
    fn garbage_witness_is_rejected() {
        let key = PredicateKey::try_new(PredicateTypeId::Sp1Compressed, vec![0; 32]).unwrap();
        assert_verification_failed(
            key.verify_claim_witness(b"claim", b"not a proof"),
            PredicateTypeId::Sp1Compressed,
        );
    }
}
