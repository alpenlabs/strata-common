//! Predicate key implementation and type registry.

use core::fmt;
use std::str::FromStr;

use crate::errors::{PredicateError, PredicateResult};
use crate::type_ids::PredicateTypeId;
use crate::verifiers::VerifierType;
use crate::{MAX_CONDITION_LEN, PredicateKey};

/// A zero-copy predicate key that borrows from a buffer.
///
/// This provides efficient parsing of predicate keys without allocation when you already have
/// the serialized bytes in memory. It references the same structure as [`PredicateKey`] but with
/// borrowed condition bytes instead of owned condition storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PredicateKeyBuf<'b> {
    /// The predicate type identifier.
    id: PredicateTypeId,
    /// Backend-specific predicate condition bytes.
    condition: &'b [u8],
}

impl PredicateKey {
    /// Creates a new predicate key from a type identifier and condition bytes.
    ///
    /// # Arguments
    /// * `id` - The predicate type identifier indicating which backend to use
    /// * `condition` - The backend-specific predicate condition bytes
    ///
    /// # Errors
    /// Returns [`PredicateError::ConditionTooLong`] if `condition` is longer than
    /// [`MAX_CONDITION_LEN`].
    pub fn try_new(id: PredicateTypeId, condition: Vec<u8>) -> PredicateResult<Self> {
        let len = condition.len();
        let condition = condition
            .try_into()
            .map_err(|_| PredicateError::ConditionTooLong { len })?;
        Ok(Self {
            id: id.as_u8(),
            condition,
        })
    }

    /// Returns the raw predicate type identifier.
    pub fn id(&self) -> u8 {
        self.id
    }

    /// Returns a reference to the predicate-specific condition bytes.
    pub fn condition(&self) -> &[u8] {
        &self.condition
    }

    /// Creates a predicate key that always accepts any witness for any claim.
    ///
    /// This is useful for testing scenarios where you need a predicate that
    /// unconditionally validates any input.
    pub fn always_accept() -> Self {
        Self::try_new(PredicateTypeId::AlwaysAccept, Vec::new())
            .expect("empty condition is always within the length limit")
    }

    /// Creates a predicate key that never accepts any witness for any claim.
    ///
    /// This represents an empty/invalid predicate that will reject all verification attempts.
    pub fn never_accept() -> Self {
        Self::try_new(PredicateTypeId::NeverAccept, Vec::new())
            .expect("empty condition is always within the length limit")
    }

    /// Attempts to borrow this predicate key as a `PredicateKeyBuf`.
    ///
    /// # Errors
    /// Returns an error if the raw type identifier doesn't map to a known [`PredicateTypeId`].
    /// This can't happen for a key built through [`PredicateKey::try_new`], but the SSZ-decoded
    /// `id` field is an unvalidated raw byte, so a key decoded from untrusted bytes (e.g.
    /// `from_ssz_bytes`) can carry an unregistered type.
    pub fn try_as_buf_ref(&self) -> PredicateResult<PredicateKeyBuf<'_>> {
        Ok(PredicateKeyBuf {
            id: self.id.try_into()?,
            condition: &self.condition,
        })
    }

    /// Checks that the condition bytes parse for this key's predicate type.
    ///
    /// See [`PredicateKeyBuf::validate_condition`].
    ///
    /// # Errors
    /// The errors of [`PredicateKeyBuf::validate_condition`], and
    /// [`PredicateError::InvalidPredicateType`] if the raw type identifier isn't registered.
    pub fn validate_condition(&self) -> PredicateResult<()> {
        self.try_as_buf_ref()?.validate_condition()
    }

    /// Verifies that a witness satisfies this predicate key for a given claim.
    ///
    /// # Arguments
    /// * `claim` - The claim bytes to verify against
    /// * `witness` - The witness bytes to verify
    ///
    /// # Returns
    /// * `Ok(())` if verification succeeds
    /// * `Err(PredicateError)` if verification fails or an error occurs
    pub fn verify_claim_witness(&self, claim: &[u8], witness: &[u8]) -> PredicateResult<()> {
        self.try_as_buf_ref()?.verify_claim_witness(claim, witness)
    }
}

/// Shared formatting helper for the two key types.
fn fmt_key(f: &mut fmt::Formatter<'_>, id: &dyn fmt::Display, condition: &[u8]) -> fmt::Result {
    write!(f, "{id}")?;
    if !condition.is_empty() {
        write!(f, ":{}", hex::encode(condition))?;
    }
    Ok(())
}

/// Formats a predicate key as `{type}` or, when the condition is non-empty,
/// `{type}:{hex_condition}` — for example `AlwaysAccept` or `Sp1Groth16:deadbeef`.
///
/// The type is written as `Unknown({id})` when the raw identifier isn't registered. That only
/// happens for keys decoded from untrusted bytes, and such a string doesn't parse back.
impl fmt::Display for PredicateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match PredicateTypeId::try_from(self.id) {
            Ok(id) => fmt_key(f, &id, self.condition()),
            Err(_) => fmt_key(f, &format_args!("Unknown({})", self.id), self.condition()),
        }
    }
}

/// Same format as [`PredicateKey`]'s, minus the `Unknown` case: the type is always registered.
impl fmt::Display for PredicateKeyBuf<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_key(f, &self.id, self.condition)
    }
}

impl FromStr for PredicateKey {
    type Err = PredicateError;

    /// Parses the format produced by [`fmt::Display`]: `{type}` or `{type}:{hex_condition}`.
    ///
    /// The input may be untrusted, so the encoded condition length is checked before decoding.
    /// Decoding first would allocate in proportion to the whole input just to report
    /// [`PredicateError::ConditionTooLong`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (id, condition) = match s.split_once(':') {
            Some((id, hex_condition)) => {
                // Two hex characters per byte, rounded up so an odd-length input (which `hex`
                // rejects anyway) isn't reported as shorter than it is.
                let len = hex_condition.len().div_ceil(2);
                if len > MAX_CONDITION_LEN as usize {
                    return Err(PredicateError::ConditionTooLong { len });
                }
                (id, hex::decode(hex_condition)?)
            }
            None => (s, Vec::new()),
        };

        Self::try_new(id.parse()?, condition)
    }
}

impl<'b> TryFrom<&'b [u8]> for PredicateKeyBuf<'b> {
    type Error = PredicateError;

    /// Creates a predicate key buffer from borrowed bytes with validation.
    ///
    /// The format is: `[id: u8][condition: bytes…]`. The first byte is validated against
    /// the [`PredicateTypeId`] registry and the remaining bytes are exposed as the predicate
    /// condition payload.
    fn try_from(bytes: &'b [u8]) -> Result<Self, Self::Error> {
        if bytes.is_empty() {
            return Err(PredicateError::MissingPredicateType);
        }

        let id = PredicateTypeId::try_from(bytes[0])?;
        let condition = &bytes[1..];
        if condition.len() > MAX_CONDITION_LEN as usize {
            return Err(PredicateError::ConditionTooLong {
                len: condition.len(),
            });
        }

        Ok(Self { id, condition })
    }
}

impl<'b> PredicateKeyBuf<'b> {
    /// Returns the predicate type identifier.
    pub fn id(&self) -> PredicateTypeId {
        self.id
    }

    /// Returns the predicate-specific condition bytes.
    pub fn condition(&self) -> &[u8] {
        self.condition
    }

    /// Returns the raw predicate key bytes.
    ///
    /// The format is: [id: u8][condition: bytes...]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(1 + self.condition.len());
        bytes.push(self.id.as_u8());
        bytes.extend_from_slice(self.condition);
        bytes
    }

    /// Converts this borrowed predicate key into an owned [`PredicateKey`].
    ///
    /// This allocates and copies the buffer condition bytes.
    pub fn to_owned(&self) -> PredicateKey {
        PredicateKey {
            id: self.id.as_u8(),
            // Every `PredicateKeyBuf` is built either from `TryFrom<&[u8]>` (which enforces the
            // length bound) or from `PredicateKey::try_as_buf_ref` (whose condition is already a
            // bounded `VariableList`), so this can never exceed `MAX_CONDITION_LEN`.
            condition: self
                .condition
                .to_vec()
                .try_into()
                .expect("condition length bounded by construction"),
        }
    }

    /// Verifies that a witness satisfies this predicate key for a given claim.
    ///
    /// # Arguments
    /// * `claim` - The claim bytes to verify against
    /// * `witness` - The witness bytes to verify
    ///
    /// # Returns
    /// * `Ok(())` if verification succeeds
    /// * `Err(PredicateError)` if verification fails or an error occurs
    pub fn verify_claim_witness(&self, claim: &[u8], witness: &[u8]) -> PredicateResult<()> {
        let verifier = VerifierType::try_from(self.id)?;
        verifier.verify_claim_witness(self.condition(), claim, witness)
    }

    /// Checks that the condition bytes parse for this key's predicate type.
    ///
    /// This parses the condition the same way verification does, but checks no claim or
    /// witness. Use it to reject a malformed key where it enters the system, such as config or
    /// an update, instead of at its first verification. Decoding and construction don't run
    /// this check, so a key can hold a condition that never verifies.
    ///
    /// A key that passes can still be the wrong key. For example, it can be a well-formed SP1
    /// verifying key for a different program.
    ///
    /// `NeverAccept` and `AlwaysAccept` ignore their condition, so any condition passes.
    ///
    /// # Errors
    /// - [`PredicateError::ConditionParsingFailed`] if the condition doesn't parse.
    /// - [`PredicateError::UnsupportedPredicateType`] if the feature for this predicate type is
    ///   off. The condition is then unchecked, not valid.
    pub fn validate_condition(&self) -> PredicateResult<()> {
        VerifierType::try_from(self.id)?.validate_condition(self.condition)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use ssz::view::DecodeView;
    use ssz::{Decode, Encode};

    use super::*;
    use crate::PredicateKeyRef;
    use crate::test_utils::{bounded_condition_strategy, predicate_key_strategy};

    #[test]
    fn proptest_predicate_key_roundtrip() {
        proptest!(|(predkey in predicate_key_strategy())| {
            let condition = predkey.condition().to_vec();
            let id: PredicateTypeId = predkey.id().try_into().unwrap();
            let predkey = PredicateKey::try_new(id, condition.clone()).unwrap();
            let buf = predkey.try_as_buf_ref().unwrap();

            prop_assert_eq!(buf.id(), id);
            prop_assert_eq!(buf.condition(), condition.as_slice());

            let serialized = buf.to_bytes();
            prop_assert_eq!(serialized.first(), Some(&id.as_u8()));
            prop_assert_eq!(&serialized[1..], condition.as_slice());

            let reparsed = PredicateKeyBuf::try_from(serialized.as_slice()).unwrap();
            prop_assert_eq!(reparsed.id(), id);
            prop_assert_eq!(reparsed.condition(), condition.as_slice());

            let owned = reparsed.to_owned();
            prop_assert_eq!(owned.id(), predkey.id());
            prop_assert_eq!(owned.condition(), predkey.condition());
        });
    }

    #[test]
    fn proptest_rejects_invalid_type_id() {
        proptest!(|(
            invalid_type in any::<u8>().prop_filter(
                "invalid predicate type",
                |&id| PredicateTypeId::try_from(id).is_err(),
            ),
            condition in bounded_condition_strategy(64)
        )| {
            let mut bytes = Vec::with_capacity(1 + condition.len());
            bytes.push(invalid_type);
            bytes.extend(condition);

            let result = PredicateKeyBuf::try_from(bytes.as_slice());
            prop_assert!(matches!(result, Err(PredicateError::InvalidPredicateType(id)) if id == invalid_type));
        });
    }

    #[test]
    fn proptest_ssz_roundtrip() {
        proptest!(|(predkey in predicate_key_strategy())| {
            let ssz_bytes = predkey.as_ssz_bytes();

            // Decode via owned SSZ type
            let decoded = PredicateKey::from_ssz_bytes(&ssz_bytes).unwrap();
            prop_assert_eq!(&predkey, &decoded);

            // Decode via zero-copy view
            let view = PredicateKeyRef::from_ssz_bytes(&ssz_bytes).unwrap();
            let owned_from_view = view.to_owned();
            prop_assert_eq!(&predkey, &owned_from_view);
        });
    }

    #[test]
    fn proptest_display_fromstr_roundtrip() {
        proptest!(|(predkey in predicate_key_strategy())| {
            let parsed: PredicateKey = predkey.to_string().parse().unwrap();
            prop_assert_eq!(&predkey, &parsed);

            // The borrowed key prints identically to the owned one.
            prop_assert_eq!(predkey.try_as_buf_ref().unwrap().to_string(), predkey.to_string());
        });
    }

    #[test]
    fn test_display_format() {
        assert_eq!(PredicateKey::always_accept().to_string(), "AlwaysAccept");
        assert_eq!(PredicateKey::never_accept().to_string(), "NeverAccept");

        let predkey =
            PredicateKey::try_new(PredicateTypeId::Sp1Groth16, vec![0xde, 0xad, 0xbe, 0xef])
                .unwrap();
        assert_eq!(predkey.to_string(), "Sp1Groth16:deadbeef");
    }

    #[test]
    fn test_display_unregistered_type_id() {
        // Patch the type byte of a valid encoding to 30, which isn't a registered type. SSZ decode
        // doesn't validate `id`, so this is what a key built from untrusted bytes looks like.
        let valid =
            PredicateKey::try_new(PredicateTypeId::Sp1Groth16, vec![0xde, 0xad, 0xbe, 0xef])
                .unwrap();
        let mut ssz_bytes = valid.as_ssz_bytes();
        ssz_bytes[0] = 30;

        let predkey = PredicateKey::from_ssz_bytes(&ssz_bytes).unwrap();
        assert_eq!(predkey.id(), 30);
        assert!(PredicateTypeId::try_from(predkey.id()).is_err());

        // `Display` can't fail, so it renders the unregistered type rather than refusing.
        assert_eq!(predkey.to_string(), "Unknown(30):deadbeef");

        // The rendered string is deliberately not parseable back, and the fallible paths that
        // predate `Display` still reject the key outright.
        assert!(predkey.to_string().parse::<PredicateKey>().is_err());
        assert!(predkey.try_as_buf_ref().is_err());
    }

    #[test]
    fn test_from_str_rejects_bad_input() {
        assert!(matches!(
            "NotAType".parse::<PredicateKey>(),
            Err(PredicateError::UnknownPredicateTypeName(_))
        ));
        assert!(matches!(
            "Sp1Groth16:nothex".parse::<PredicateKey>(),
            Err(PredicateError::InvalidHexCondition(_))
        ));
    }

    #[test]
    fn test_from_str_rejects_oversized_condition_before_decoding() {
        let oversized = "00".repeat(MAX_CONDITION_LEN as usize + 1);
        let input = format!("AlwaysAccept:{oversized}");

        assert!(matches!(
            input.parse::<PredicateKey>(),
            Err(PredicateError::ConditionTooLong { len })
            if len == MAX_CONDITION_LEN as usize + 1
        ));

        // A condition exactly at the limit still parses.
        let at_limit = "00".repeat(MAX_CONDITION_LEN as usize);
        let predkey: PredicateKey = format!("AlwaysAccept:{at_limit}").parse().unwrap();
        assert_eq!(predkey.condition().len(), MAX_CONDITION_LEN as usize);
    }

    #[test]
    fn test_missing_type_prefix() {
        let result = PredicateKeyBuf::try_from(&[][..]);
        assert!(matches!(result, Err(PredicateError::MissingPredicateType)));
    }

    #[test]
    fn test_try_new_rejects_oversized_condition() {
        let oversized = vec![0u8; MAX_CONDITION_LEN as usize + 1];
        let result = PredicateKey::try_new(PredicateTypeId::AlwaysAccept, oversized);
        assert!(matches!(
            result,
            Err(PredicateError::ConditionTooLong { len })
            if len == MAX_CONDITION_LEN as usize + 1
        ));
    }

    #[test]
    fn test_try_from_rejects_oversized_condition() {
        let mut bytes = vec![PredicateTypeId::AlwaysAccept.as_u8()];
        bytes.extend(vec![0u8; MAX_CONDITION_LEN as usize + 1]);

        let result = PredicateKeyBuf::try_from(bytes.as_slice());
        assert!(matches!(
            result,
            Err(PredicateError::ConditionTooLong { len })
            if len == MAX_CONDITION_LEN as usize + 1
        ));
    }

    #[test]
    fn proptest_validate_condition_accepts_any_trivial_condition() {
        proptest!(|(
            id in prop_oneof![Just(PredicateTypeId::NeverAccept), Just(PredicateTypeId::AlwaysAccept)],
            condition in bounded_condition_strategy(64),
        )| {
            let predkey = PredicateKey::try_new(id, condition).unwrap();
            predkey.validate_condition().unwrap();
            predkey.try_as_buf_ref().unwrap().validate_condition().unwrap();
        });
    }

    #[test]
    fn test_validate_condition_rejects_unregistered_type_id() {
        let predkey = PredicateKey {
            id: u8::MAX,
            condition: Vec::new().try_into().unwrap(),
        };

        match predkey.validate_condition() {
            Err(PredicateError::InvalidPredicateType(id)) => assert_eq!(id, u8::MAX),
            res => panic!("Expected InvalidPredicateType, got: {res:?}"),
        }
    }

    #[test]
    #[cfg(not(feature = "schnorr"))]
    fn test_unsupported_schnorr_gives_helpful_error() {
        let predkey = PredicateKey::try_new(PredicateTypeId::Bip340Schnorr, vec![0u8; 32]).unwrap();
        let claim = b"test claim";
        let witness = b"test witness";

        for result in [
            predkey.verify_claim_witness(claim, witness),
            predkey.validate_condition(),
        ] {
            match result {
                Err(PredicateError::UnsupportedPredicateType { id, reason }) => {
                    assert_eq!(id, PredicateTypeId::Bip340Schnorr);
                    assert!(reason.contains("schnorr"));
                }
                _ => panic!("Expected UnsupportedPredicateType error, got: {result:?}"),
            }
        }
    }

    #[test]
    #[cfg(not(feature = "sp1-groth16"))]
    fn test_unsupported_sp1_gives_helpful_error() {
        let predkey = PredicateKey::try_new(PredicateTypeId::Sp1Groth16, vec![0u8; 32]).unwrap();
        let claim = b"test claim";
        let witness = b"test witness";

        for result in [
            predkey.verify_claim_witness(claim, witness),
            predkey.validate_condition(),
        ] {
            match result {
                Err(PredicateError::UnsupportedPredicateType { id, reason }) => {
                    assert_eq!(id, PredicateTypeId::Sp1Groth16);
                    assert!(reason.contains("sp1-groth16"));
                }
                _ => panic!("Expected UnsupportedPredicateType error, got: {result:?}"),
            }
        }
    }

    #[test]
    #[cfg(not(feature = "sp1-groth16-bls12-381"))]
    fn test_unsupported_sp1_bls12_381_gives_helpful_error() {
        let predkey =
            PredicateKey::try_new(PredicateTypeId::Sp1Groth16Bls12381, vec![0u8; 32]).unwrap();
        let claim = b"test claim";
        let witness = b"test witness";

        for result in [
            predkey.verify_claim_witness(claim, witness),
            predkey.validate_condition(),
        ] {
            match result {
                Err(PredicateError::UnsupportedPredicateType { id, reason }) => {
                    assert_eq!(id, PredicateTypeId::Sp1Groth16Bls12381);
                    assert!(reason.contains("sp1-groth16-bls12-381"));
                }
                _ => panic!("Expected UnsupportedPredicateType error, got: {result:?}"),
            }
        }
    }
}
