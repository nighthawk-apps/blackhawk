//! Strict readers for the three Round-2 objects.
//!
//! Keys and ciphertexts travel in `fhe` 0.1.1's protobuf encoding. Each has
//! one valid length and one valid field order, so the readers accept exactly
//! that encoding: no unknown, repeated, missing or reordered fields, no
//! overlong integers, and no coefficient at or above its modulus. Nothing is
//! allocated before the length is checked.

use super::ring::Row;
use crate::params::{OmrError, PIR_DEGREE};
use fhe_math::zq::Modulus;

/// `fhe`'s label for the form a polynomial had in memory. The coefficients on
/// the wire are always the plain ones.
#[derive(Clone, Copy)]
pub(super) enum Label {
    Ciphertext = 2,
    Key = 3,
}

pub(super) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], OmrError> {
        let (head, rest) = self.0.split_at_checked(n).ok_or("truncated field")?;
        self.0 = rest;
        Ok(head)
    }

    /// The next bytes must be exactly `bytes`.
    pub fn expect(&mut self, bytes: &[u8]) -> Result<(), OmrError> {
        if self.take(bytes.len())? != bytes {
            return Err("unexpected field".into());
        }
        Ok(())
    }

    /// A minimally encoded integer of at most 21 bits.
    pub fn varint(&mut self) -> Result<usize, OmrError> {
        let mut value = 0;
        for shift in [0, 7, 14] {
            let byte = self.take(1)?[0];
            value |= usize::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                if byte == 0 && shift > 0 {
                    return Err("overlong integer".into());
                }
                return Ok(value);
            }
        }
        Err("integer too large".into())
    }

    /// A length-delimited field with this one-byte key.
    pub fn field(&mut self, key: u8) -> Result<Reader<'a>, OmrError> {
        self.expect(&[key])?;
        let len = self.varint()?;
        self.take(len).map(Reader)
    }

    pub fn seed(&mut self, key: u8) -> Result<[u8; 32], OmrError> {
        let field = self.field(key)?;
        field
            .0
            .try_into()
            .map_err(|_| "seed is not 32 bytes".into())
    }

    pub fn end(&self) -> Result<(), OmrError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("trailing bytes".into())
        }
    }

    /// A polynomial: its coefficients modulo each of `moduli`.
    pub fn poly(
        &mut self,
        key: u8,
        label: Label,
        moduli: &[Modulus],
    ) -> Result<Vec<Row>, OmrError> {
        let mut p = self.field(key)?;
        p.expect(&[0x08, label as u8])?;
        p.expect(&[0x10])?;
        if p.varint()? != PIR_DEGREE {
            return Err("polynomial has the wrong degree".into());
        }
        let mut coefficients = p.field(0x1A)?;
        // fhe's "variable time" flag, always set on public polynomials.
        p.expect(&[0x20, 0x01])?;
        p.end()?;
        let rows = moduli
            .iter()
            .map(|q| {
                let bytes = coefficients.take(q.serialization_length(PIR_DEGREE))?;
                let row = q.deserialize_vec(bytes);
                if row.len() != PIR_DEGREE || row.iter().any(|&c| c >= **q) {
                    return Err(OmrError::from("coefficient out of range"));
                }
                Ok(row)
            })
            .collect::<Result<_, _>>()?;
        coefficients.end()?;
        Ok(rows)
    }
}
