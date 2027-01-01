//! Verification of SP1 Groth16 proofs wrapped over BLS12-381.

use zkaleido_sp1_groth16_bls12_381_verifier::{
    SP1Groth16Bls12381Verifier, Sp1Groth16Bls12381Proof,
};

use crate::errors::{PredicateError, PredicateResult};
use crate::type_ids::PredicateTypeId;
use crate::verifier::PredicateVerifier;

/// SP1 Groth16 proof verifier over BLS12-381.
///
/// ## Predicate Format
/// - **Condition**: `SP1Groth16Bls12381Verifier` (verifying key + program ID), as produced by
///   `to_compressed_bytes`. The uncompressed encoding does not fit in `MAX_CONDITION_LEN`.
/// - **Witness**: Groth16 proof bytes, in any encoding `Sp1Groth16Bls12381Proof::parse` accepts
/// - **Claim**: SP1 public values bytes
#[derive(Debug, Default)]
pub(crate) struct Sp1Groth16Bls12381Verifier;

impl PredicateVerifier for Sp1Groth16Bls12381Verifier {
    type Condition = SP1Groth16Bls12381Verifier;
    type Witness = Sp1Groth16Bls12381Proof;

    fn parse_condition(&self, condition: &[u8]) -> PredicateResult<Self::Condition> {
        SP1Groth16Bls12381Verifier::from_compressed_bytes(condition).map_err(|e| {
            PredicateError::ConditionParsingFailed {
                id: PredicateTypeId::Sp1Groth16Bls12381,
                reason: e.to_string(),
            }
        })
    }

    fn parse_witness(&self, witness: &[u8]) -> PredicateResult<Self::Witness> {
        Sp1Groth16Bls12381Proof::parse(witness).map_err(|e| PredicateError::WitnessParsingFailed {
            id: PredicateTypeId::Sp1Groth16Bls12381,
            reason: e.to_string(),
        })
    }

    fn verify_inner(
        &self,
        program: &Self::Condition,
        claim: &[u8],
        proof: &Self::Witness,
    ) -> PredicateResult<()> {
        program
            .verify_parsed(proof, claim)
            .map_err(|e| PredicateError::VerificationFailed {
                id: PredicateTypeId::Sp1Groth16Bls12381,
                reason: e.to_string(),
            })
    }
}

#[cfg(test)]
mod tests {
    use ssz::{Decode, Encode};

    use super::*;
    use crate::PredicateKey;
    use crate::test_utils::{
        assert_predicate_parsing_failed, assert_verification_failed, assert_witness_parsing_failed,
    };

    const ID: PredicateTypeId = PredicateTypeId::Sp1Groth16Bls12381;

    const VK: &[u8] = include_bytes!("../../data/proofs/sp1_groth16_vk_v6.1.0-dev_bls12_381.bin");
    const WITNESS: &[u8] =
        include_bytes!("../../data/proofs/fibonacci_SP1_v6.1.0-dev_bls12_381.proof.bin");
    const CLAIM: &[u8] = &[55, 0, 0, 0, 89, 0, 0, 0];
    const PROGRAM_VK_HASH: &str =
        "007060dbfebf63b4021307cec5fc2935d3c6c93d4c3328b7ee9b2cd2562b68eb";
    const VK_ROOT: &str = "002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352";

    fn verifier() -> SP1Groth16Bls12381Verifier {
        let bytes32 = |s: &str| hex::decode(s).unwrap().try_into().unwrap();
        SP1Groth16Bls12381Verifier::load(VK, bytes32(PROGRAM_VK_HASH), bytes32(VK_ROOT), true)
            .unwrap()
    }

    fn condition() -> Vec<u8> {
        verifier().to_compressed_bytes()
    }

    fn key(condition: Vec<u8>) -> PredicateKey {
        PredicateKey::try_new(ID, condition).unwrap()
    }

    #[test]
    fn test_sp1_groth16_bls12_381_predicate_verification() {
        let original = key(condition());
        original.validate_condition().unwrap();

        let from_ssz = PredicateKey::from_ssz_bytes(&original.as_ssz_bytes()).unwrap();
        let from_string: PredicateKey = original.to_string().parse().unwrap();
        for key in [&original, &from_ssz, &from_string] {
            assert_eq!(key, &original);
            key.verify_claim_witness(CLAIM, WITNESS).unwrap();
        }
    }

    #[test]
    fn test_sp1_groth16_bls12_381_invalid_condition() {
        let condition = condition();
        for malformed in [
            Vec::new(),
            condition[1..].to_vec(),
            [condition.as_slice(), &[0]].concat(),
        ] {
            let key = key(malformed);
            assert_predicate_parsing_failed(key.validate_condition(), ID);
            assert_predicate_parsing_failed(key.verify_claim_witness(CLAIM, WITNESS), ID);
        }
    }

    #[test]
    fn test_sp1_groth16_bls12_381_uncompressed_condition() {
        let condition = verifier().to_uncompressed_bytes();
        let parsed = Sp1Groth16Bls12381Verifier.parse_condition(&condition);
        assert_predicate_parsing_failed(parsed.map(|_| ()), ID);
        assert!(matches!(
            PredicateKey::try_new(ID, condition),
            Err(PredicateError::ConditionTooLong { .. })
        ));
    }

    #[test]
    fn test_sp1_groth16_bls12_381_invalid_witness() {
        let key = key(condition());
        let mut off_curve = WITNESS.to_vec();
        off_curve[95] ^= 1;
        for malformed in [&WITNESS[1..], &off_curve] {
            assert_witness_parsing_failed(key.verify_claim_witness(CLAIM, malformed), ID);
        }
    }

    #[test]
    fn test_sp1_groth16_bls12_381_invalid_claim() {
        let key = key(condition());
        for claim in [&CLAIM[1..], &[56, 0, 0, 0, 89, 0, 0, 0]] {
            assert_verification_failed(key.verify_claim_witness(claim, WITNESS), ID);
        }
    }
}
