//! SP1 compressed (STARK) proof verification.
//!
//! A guest verifying these predicates must build `sp1-zkvm` with its `verify` feature (for
//! example through `zkaleido-sp1-guest-env/zkvm-verify`), which provides the deferred-proof
//! syscall.
//!
//! Inside the SP1 zkVM the proof is checked by SP1 itself: the guest records the verifying-key
//! digest and the public-values digest through the `verify_sp1_proof` syscall, and the recursion
//! that proves the guest verifies the matching proof the host supplied through `SP1Stdin`. The
//! witness bytes play no part there. Everywhere else the witness is the bincode `SP1Proof`,
//! verified natively when the `sp1-compressed-host` feature is on and rejected when it is off.

use crate::errors::{PredicateError, PredicateResult};
use crate::type_ids::PredicateTypeId;
use crate::verifier::PredicateVerifier;

// Declared here rather than taken from `sp1-lib` so the predicate crate adds no SP1 crates to a
// host's dependency tree. Same declaration as `sp1_lib::syscall_verify_sp1_proof`.
#[cfg(target_os = "zkvm")]
unsafe extern "C" {
    fn syscall_verify_sp1_proof(vk_digest: &[u64; 4], pv_digest: &[u64; 4]);
}

/// Length of the condition: the program verifying-key digest as eight little-endian `u32` words.
const VK_DIGEST_LEN: usize = 32;

/// KoalaBear field modulus; a canonical verifying-key digest word is strictly below it.
const KOALABEAR_MODULUS: u32 = 0x7f00_0001;

/// SP1 compressed proof verifier.
///
/// ## Predicate Format
/// - **Condition**: SP1 program verifying-key digest (`HashableKey::hash_u32`), each word little
///   endian, 32 bytes
/// - **Witness**: bincode-encoded `SP1Proof::Compressed`; ignored inside the SP1 zkVM
/// - **Claim**: SP1 public values bytes
#[derive(Debug, Default)]
pub(crate) struct Sp1CompressedVerifier;

impl PredicateVerifier for Sp1CompressedVerifier {
    type Condition = [u32; 8];
    type Witness = Vec<u8>;

    fn parse_condition(&self, condition: &[u8]) -> PredicateResult<Self::Condition> {
        if condition.len() != VK_DIGEST_LEN {
            return Err(PredicateError::ConditionParsingFailed {
                id: PredicateTypeId::Sp1Compressed,
                reason: format!(
                    "expected {VK_DIGEST_LEN}-byte vk digest, got {} bytes",
                    condition.len()
                ),
            });
        }
        let mut digest = [0u32; 8];
        for (word, chunk) in digest.iter_mut().zip(condition.chunks_exact(4)) {
            *word = u32::from_le_bytes(chunk.try_into().expect("chunk is 4 bytes"));
            if *word >= KOALABEAR_MODULUS {
                return Err(PredicateError::ConditionParsingFailed {
                    id: PredicateTypeId::Sp1Compressed,
                    reason: format!("vk digest word {word:#010x} is not a canonical field element"),
                });
            }
        }
        Ok(digest)
    }

    fn parse_witness(&self, witness: &[u8]) -> PredicateResult<Self::Witness> {
        Ok(witness.to_vec())
    }

    #[cfg(target_os = "zkvm")]
    fn verify_inner(
        &self,
        vk_digest: &Self::Condition,
        claim: &[u8],
        _proof: &Self::Witness,
    ) -> PredicateResult<()> {
        use sha2::{Digest, Sha256};

        let pv_digest: [u8; 32] = Sha256::digest(claim).into();
        // SAFETY: both arrays are 32 bytes and every bit pattern is a valid `[u64; 4]`; the zkVM
        // target is little endian, which is the layout the syscall expects.
        let (vk_digest, pv_digest) = unsafe {
            (
                core::mem::transmute::<[u32; 8], [u64; 4]>(*vk_digest),
                core::mem::transmute::<[u8; 32], [u64; 4]>(pv_digest),
            )
        };
        // SAFETY: the symbol is provided by `sp1-zkvm` built with its `verify` feature, which the
        // guest must enable; it reads both digests and appends them to the deferred-proof digest.
        unsafe { syscall_verify_sp1_proof(&vk_digest, &pv_digest) };
        Ok(())
    }

    #[cfg(all(not(target_os = "zkvm"), feature = "sp1-compressed-host"))]
    fn verify_inner(
        &self,
        vk_digest: &Self::Condition,
        claim: &[u8],
        proof: &Self::Witness,
    ) -> PredicateResult<()> {
        let vk_bytes: Vec<u8> = vk_digest.iter().flat_map(|w| w.to_le_bytes()).collect();
        sp1_verifier::compressed::SP1CompressedVerifierRaw::verify_with_public_values(
            proof, claim, &vk_bytes,
        )
        .map_err(|e| PredicateError::VerificationFailed {
            id: PredicateTypeId::Sp1Compressed,
            reason: e.to_string(),
        })
    }

    #[cfg(all(not(target_os = "zkvm"), not(feature = "sp1-compressed-host")))]
    fn verify_inner(
        &self,
        _vk_digest: &Self::Condition,
        _claim: &[u8],
        _proof: &Self::Witness,
    ) -> PredicateResult<()> {
        Err(PredicateError::UnsupportedPredicateType {
            id: PredicateTypeId::Sp1Compressed,
            reason: "enable the 'sp1-compressed-host' feature to verify SP1 compressed proofs \
                     outside the zkVM"
                .to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::assert_predicate_parsing_failed;

    #[test]
    fn condition_must_be_32_bytes() {
        assert_predicate_parsing_failed(
            Sp1CompressedVerifier
                .parse_condition(&[0u8; 31])
                .map(|_| ()),
            PredicateTypeId::Sp1Compressed,
        );
        assert!(Sp1CompressedVerifier.parse_condition(&[0u8; 32]).is_ok());
    }

    #[test]
    fn condition_words_are_little_endian() {
        let mut bytes = [0u8; 32];
        bytes[0] = 1;
        bytes[31] = 0x7f;
        let digest = Sp1CompressedVerifier.parse_condition(&bytes).unwrap();
        assert_eq!(digest[0], 1);
        assert_eq!(digest[7], 0x7f00_0000);
    }

    #[test]
    fn non_canonical_condition_word_is_rejected() {
        let mut bytes = [0u8; 32];
        bytes[28..].copy_from_slice(&KOALABEAR_MODULUS.to_le_bytes());
        assert_predicate_parsing_failed(
            Sp1CompressedVerifier.parse_condition(&bytes).map(|_| ()),
            PredicateTypeId::Sp1Compressed,
        );
    }

    #[test]
    fn largest_canonical_condition_word_is_accepted() {
        let bytes: Vec<u8> = [KOALABEAR_MODULUS - 1; 8]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let digest = Sp1CompressedVerifier.parse_condition(&bytes).unwrap();
        assert_eq!(digest, [KOALABEAR_MODULUS - 1; 8]);
    }

    #[test]
    #[cfg(feature = "sp1-compressed-host")]
    fn garbage_witness_is_rejected() {
        use crate::PredicateKey;
        use crate::test_utils::assert_verification_failed;

        let key = PredicateKey::try_new(PredicateTypeId::Sp1Compressed, vec![0u8; 32]).unwrap();
        assert_verification_failed(
            key.verify_claim_witness(b"claim", b"not a proof"),
            PredicateTypeId::Sp1Compressed,
        );
    }
}
