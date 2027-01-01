//! Predicate type implementations.
//!
//! This module contains the individual implementations for each predicate type,
//! organized in separate files for better maintainability.

#[cfg(feature = "schnorr")]
pub(crate) mod schnorr;
#[cfg(feature = "sp1-groth16")]
pub(crate) mod sp1_groth16;
#[cfg(feature = "sp1-groth16-bls12-381")]
pub(crate) mod sp1_groth16_bls12_381;
pub(crate) mod verifier_type;

#[cfg(feature = "schnorr")]
pub(crate) use schnorr::SchnorrVerifier;
#[cfg(feature = "sp1-groth16")]
pub(crate) use sp1_groth16::Sp1Groth16Verifier;
#[cfg(feature = "sp1-groth16-bls12-381")]
pub(crate) use sp1_groth16_bls12_381::Sp1Groth16Bls12381Verifier;
pub(crate) use verifier_type::VerifierType;
