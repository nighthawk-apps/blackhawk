//! Fixed tables for arithmetic modulo the Round-2 moduli.

use crate::params::{pir_bfv_params, OmrError, PIR_DEGREE, PIR_EXPANSION_LEVEL, PIR_MODULI};
use fhe::bfv::BfvParameters;
use fhe_math::ntt::NttOperator;
use fhe_math::rq::{traits::TryConvertFrom, Poly, Representation, SubstitutionExponent};
use fhe_math::zq::Modulus;
use std::sync::{Arc, OnceLock};

/// One residue polynomial: `PIR_DEGREE` values below its modulus.
pub(super) type Row = Vec<u64>;

/// Values with their Shoup quotients, for fast multiplication by constants.
pub(super) struct Shoup {
    pub v: Row,
    pub s: Row,
}

pub(super) struct Ring {
    pub params: Arc<BfvParameters>,
    /// The moduli of [`PIR_MODULI`]. The last one is the key-switching modulus.
    pub q: [Modulus; 3],
    pub ntt: [NttOperator; 3],
    pub levels: Vec<ExpansionLevel>,
    /// Inverse of the key-switching modulus, with its Shoup quotient.
    pub p_inv: [(u64, u64); 2],
}

/// Tables of one level of the expansion tree.
pub(super) struct ExpansionLevel {
    /// Galois exponent of this level's key.
    pub exponent: usize,
    /// Its action on NTT values: output `i` is input `perm[i]`.
    pub perm: Vec<u32>,
    /// The monomial `-X^(N - 2^level)`, in NTT form.
    pub monomial: [Shoup; 2],
}

static RING: OnceLock<Result<Ring, OmrError>> = OnceLock::new();

/// Hash of the NTT of `X` modulo each modulus. NTT values are on the wire
/// (seeded polynomials are drawn in NTT form), so their order is frozen. The
/// `tfhe-ntt` feature of `fhe` uses another order.
const NTT_ORDER: &str = "591a0eef7cae2bc56e77209dcebec299f03ab3c1c5619df0f9fcf3912634bdde";

pub(super) fn ring() -> Result<&'static Ring, OmrError> {
    RING.get_or_init(Ring::new).as_ref().map_err(Clone::clone)
}

/// The residue rows of a polynomial.
pub(super) fn rows(p: &Poly) -> Vec<Row> {
    p.coefficients()
        .outer_iter()
        .map(|r| r.iter().copied().collect())
        .collect()
}

pub(super) fn shoup(q: &Modulus, v: Row) -> Shoup {
    let s = q.shoup_vec(&v);
    Shoup { v, s }
}

pub(super) fn pair<T>(items: Vec<T>) -> Result<[T; 2], OmrError> {
    items
        .try_into()
        .map_err(|_| "Round-2 polynomial has the wrong number of residues".into())
}

fn err(e: impl std::fmt::Display) -> OmrError {
    format!("Round-2 ring setup: {e}").into()
}

impl Ring {
    fn new() -> Result<Self, OmrError> {
        let params = pir_bfv_params()?;
        let modulus = |i: usize| Modulus::new(PIR_MODULI[i]).map_err(err);
        let q = [modulus(0)?, modulus(1)?, modulus(2)?];
        let ntt =
            |i: usize| NttOperator::new(&q[i], PIR_DEGREE).ok_or_else(|| err("modulus has no NTT"));
        let ntt = [ntt(0)?, ntt(1)?, ntt(2)?];

        let mut hasher = blake3::Hasher::new();
        for op in &ntt {
            let mut x = vec![0u64; PIR_DEGREE];
            x[1] = 1;
            op.forward(&mut x);
            for v in x {
                hasher.update(&v.to_le_bytes());
            }
        }
        let order = hasher.finalize().to_hex();
        if order.as_str() != NTT_ORDER {
            return Err(err(format!(
                "fhe was built with another NTT order ({order}); disable its `tfhe-ntt` feature"
            )));
        }

        let ctx = params.context_at_level(1).map_err(err)?;
        let levels = (0..PIR_EXPANSION_LEVEL)
            .map(|level| {
                let exponent = (PIR_DEGREE >> level) + 1;
                // Substituting a polynomial whose NTT values are their own
                // positions shows where each value goes.
                let positions: Vec<u64> = (0..2 * PIR_DEGREE as u64)
                    .map(|i| i % PIR_DEGREE as u64)
                    .collect();
                let element = SubstitutionExponent::new(ctx, exponent).map_err(err)?;
                let moved = Poly::try_convert_from(positions, ctx, true, Representation::Ntt)
                    .and_then(|p| p.substitute(&element))
                    .map_err(err)?;
                let [perm, _] = pair(rows(&moved))?;

                let mut monomial = vec![0i64; PIR_DEGREE];
                monomial[PIR_DEGREE - (1 << level)] = -1;
                let mut monomial = Poly::try_convert_from(
                    monomial.as_slice(),
                    ctx,
                    true,
                    Representation::PowerBasis,
                )
                .map_err(err)?;
                monomial.change_representation(Representation::Ntt);
                let [m0, m1] = pair(rows(&monomial))?;
                Ok(ExpansionLevel {
                    exponent,
                    perm: perm.into_iter().map(|i| i as u32).collect(),
                    monomial: [shoup(&q[0], m0), shoup(&q[1], m1)],
                })
            })
            .collect::<Result<_, OmrError>>()?;

        let p_inv = |m: &Modulus| {
            let inv = m
                .inv(m.reduce(PIR_MODULI[2]))
                .ok_or_else(|| err("moduli are not coprime"))?;
            Ok::<_, OmrError>((inv, m.shoup(inv)))
        };
        let p_inv = [p_inv(&q[0])?, p_inv(&q[1])?];
        Ok(Self {
            params,
            q,
            ntt,
            levels,
            p_inv,
        })
    }
}
