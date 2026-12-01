/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * Negacyclic NTT over Z_q[X]/(X^N + 1) for q = 1_032_193 (N = 1024 and D = 4096)
 * plus dense 20-bit and 60-bit coefficient bit-packers.
 */

use crate::params::{BFV_DEGREE, CLUE_N, CLUE_Q};
use std::sync::OnceLock;

/// Primitive 2048th root of unity mod `CLUE_Q` (`psi^1024 == q - 1 mod q`).
const PSI_1024: u64 = 92_312;

/// Primitive 8192th root of unity mod `CLUE_Q` (`psi^4096 == q - 1 mod q`).
const PSI_4096: u64 = 97_058;

#[inline]
pub(crate) fn mod_pow(mut base: u64, mut exp: u64, modulus: u64) -> u64 {
    let mut acc = 1u64;
    base %= modulus;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = ((acc as u128 * base as u128) % modulus as u128) as u64;
        }
        base = ((base as u128 * base as u128) % modulus as u128) as u64;
        exp >>= 1;
    }
    acc
}

pub(crate) fn mod_inv(a: u64, modulus: u64) -> Option<u64> {
    let a = a % modulus;
    if a == 0 {
        return None;
    }
    // Extended Euclidean algorithm handles any modulus (prime or odd composite).
    let (mut t, mut new_t) = (0i128, 1i128);
    let (mut r, mut new_r) = (modulus as i128, a as i128);
    while new_r != 0 {
        let q = r / new_r;
        (t, new_t) = (new_t, t - q * new_t);
        (r, new_r) = (new_r, r - q * new_r);
    }
    if r != 1 {
        return None;
    }
    if t < 0 {
        t += modulus as i128;
    }
    Some(t as u64)
}

#[inline]
pub(crate) fn center_u64_to_i64(v: u64, q: u64) -> i64 {
    let half = q / 2;
    if v > half {
        (v as i64) - (q as i64)
    } else {
        v as i64
    }
}

pub(crate) struct NttPlan {
    n: usize,
    q: u64,
    inv_n: u64,
    bitrev: Vec<usize>,
    psi_pows: Vec<u64>,
    psi_inv_pows: Vec<u64>,
    omega_fwd: Vec<u64>,
    omega_inv: Vec<u64>,
}

impl NttPlan {
    fn new(n: usize, psi: u64) -> Self {
        let q = CLUE_Q;
        assert!(n.is_power_of_two() && n >= 2);
        assert_eq!(
            mod_pow(psi, n as u64, q),
            q - 1,
            "psi^(n) must equal -1 mod q"
        );

        let omega = ((psi as u128 * psi as u128) % q as u128) as u64;
        let psi_inv = mod_inv(psi, q).expect("psi invertible mod q");
        let omega_inv_root = mod_inv(omega, q).expect("omega invertible mod q");
        let inv_n = mod_inv(n as u64, q).expect("n invertible mod q");

        let log_n = n.trailing_zeros();
        let bitrev: Vec<usize> = (0..n)
            .map(|i| i.reverse_bits() >> (usize::BITS - log_n))
            .collect();

        let mut psi_pows = Vec::with_capacity(n);
        let mut psi_inv_pows = Vec::with_capacity(n);
        let (mut cur, mut cur_inv) = (1u64, 1u64);
        for _ in 0..n {
            psi_pows.push(cur);
            psi_inv_pows.push(cur_inv);
            cur = ((cur as u128 * psi as u128) % q as u128) as u64;
            cur_inv = ((cur_inv as u128 * psi_inv as u128) % q as u128) as u64;
        }

        // Per-stage root powers for iterative Cooley-Tukey DIT FFT/NTT.
        let mut omega_fwd = Vec::with_capacity(n);
        let mut omega_inv = Vec::with_capacity(n);
        let mut m = 2usize;
        while m <= n {
            let step_fwd = mod_pow(omega, (n / m) as u64, q);
            let step_inv = mod_pow(omega_inv_root, (n / m) as u64, q);
            let (mut wf, mut wi) = (1u64, 1u64);
            for _ in 0..(m / 2) {
                omega_fwd.push(wf);
                omega_inv.push(wi);
                wf = ((wf as u128 * step_fwd as u128) % q as u128) as u64;
                wi = ((wi as u128 * step_inv as u128) % q as u128) as u64;
            }
            m <<= 1;
        }

        Self {
            n,
            q,
            inv_n,
            bitrev,
            psi_pows,
            psi_inv_pows,
            omega_fwd,
            omega_inv,
        }
    }

    #[inline]
    fn cyclic_ntt(&self, a: &mut [u64], roots: &[u64]) {
        let n = self.n;
        let q = self.q;
        debug_assert_eq!(a.len(), n);

        for (i, &rev) in self.bitrev.iter().enumerate() {
            if i < rev {
                a.swap(i, rev);
            }
        }

        let mut root_base = 0usize;
        let mut half = 1usize;
        while half < n {
            let step = half << 1;
            let stage_roots = &roots[root_base..root_base + half];
            for chunk in a.chunks_exact_mut(step) {
                let (lo, hi) = chunk.split_at_mut(half);
                for j in 0..half {
                    let u = lo[j];
                    let v = ((hi[j] as u128 * stage_roots[j] as u128) % q as u128) as u64;
                    let sum = u + v;
                    lo[j] = if sum >= q { sum - q } else { sum };
                    hi[j] = if u >= v { u - v } else { u + q - v };
                }
            }
            root_base += half;
            half = step;
        }
    }

    /// Forward negacyclic NTT: maps polynomial `a mod (X^N + 1)` to evaluations at `psi^{2*k + 1}`.
    pub(crate) fn forward(&self, a: &mut [u64]) {
        debug_assert_eq!(a.len(), self.n);
        let q = self.q;
        for (ai, &p) in a.iter_mut().zip(&self.psi_pows) {
            *ai = ((*ai % q) as u128 * p as u128 % q as u128) as u64;
        }
        self.cyclic_ntt(a, &self.omega_fwd);
    }

    /// Inverse negacyclic NTT: maps evaluations back to coefficient basis mod `(X^N + 1)`.
    pub(crate) fn inverse(&self, a: &mut [u64]) {
        debug_assert_eq!(a.len(), self.n);
        let q = self.q;
        self.cyclic_ntt(a, &self.omega_inv);
        for (ai, &pinv) in a.iter_mut().zip(&self.psi_inv_pows) {
            let scaled = (*ai as u128 * self.inv_n as u128) % q as u128;
            *ai = (scaled * pinv as u128 % q as u128) as u64;
        }
    }

    /// Multiply `a * s mod (X^N + 1, q)` in O(N log N).
    pub(crate) fn mul_mod_signed(&self, a: &[u64], s: &[i64]) -> Vec<u64> {
        let q = self.q;
        let q_i = q as i64;
        let mut a_ntt: Vec<u64> = a.iter().map(|&v| v % q).collect();
        let mut s_ntt: Vec<u64> = s.iter().map(|&v| v.rem_euclid(q_i) as u64).collect();
        self.forward(&mut a_ntt);
        self.forward(&mut s_ntt);
        for (x, y) in a_ntt.iter_mut().zip(&s_ntt) {
            *x = (*x as u128 * *y as u128 % q as u128) as u64;
        }
        self.inverse(&mut a_ntt);
        a_ntt
    }
}

static NTT_1024: OnceLock<NttPlan> = OnceLock::new();
static NTT_4096: OnceLock<NttPlan> = OnceLock::new();

pub(crate) fn ntt_1024() -> &'static NttPlan {
    NTT_1024.get_or_init(|| NttPlan::new(CLUE_N, PSI_1024))
}

pub(crate) fn ntt_4096() -> &'static NttPlan {
    NTT_4096.get_or_init(|| NttPlan::new(BFV_DEGREE, PSI_4096))
}

/// Bit-pack `vals` (each strictly `< 2^20`) into `ceil(vals.len() * 20 / 8)` bytes.
pub(crate) fn pack_20bit(vals: &[u64], out: &mut Vec<u8>) {
    out.reserve((vals.len() * 20).div_ceil(8));
    let mut i = 0;
    while i + 1 < vals.len() {
        let a = vals[i] as u32;
        let b = vals[i + 1] as u32;
        debug_assert!(a < CLUE_Q as u32 && b < CLUE_Q as u32);
        let packed: u64 = (a as u64) | ((b as u64) << 20);
        out.extend_from_slice(&packed.to_le_bytes()[..5]);
        i += 2;
    }
    if i < vals.len() {
        let a = vals[i] as u32;
        debug_assert!(a < CLUE_Q as u32);
        out.extend_from_slice(&a.to_le_bytes()[..3]);
    }
}

/// Unpack `count` 20-bit values from dense little-endian packing, checking `< CLUE_Q`.
pub(crate) fn unpack_20bit(bytes: &[u8], count: usize) -> Result<Vec<u64>, String> {
    let expected = (count * 20).div_ceil(8);
    if bytes.len() != expected {
        return Err(format!(
            "packed 20-bit length {} != expected {expected}",
            bytes.len()
        ));
    }
    let mut out = Vec::with_capacity(count);
    let mut off = 0usize;
    let mut rem = count;
    while rem >= 2 {
        let mut buf = [0u8; 8];
        buf[..5].copy_from_slice(&bytes[off..off + 5]);
        let word = u64::from_le_bytes(buf);
        let a = word & 0xF_FFFF;
        let b = (word >> 20) & 0xF_FFFF;
        if a >= CLUE_Q || b >= CLUE_Q {
            return Err("unpacked 20-bit coefficient >= q".into());
        }
        out.push(a);
        out.push(b);
        off += 5;
        rem -= 2;
    }
    if rem == 1 {
        let mut buf = [0u8; 4];
        buf[..3].copy_from_slice(&bytes[off..off + 3]);
        let word = u32::from_le_bytes(buf);
        if (word >> 20) != 0 {
            return Err("non-zero padding bits in packed 20-bit tail".into());
        }
        let a = (word & 0xF_FFFF) as u64;
        if a >= CLUE_Q {
            return Err("unpacked 20-bit tail coefficient >= q".into());
        }
        out.push(a);
    }
    Ok(out)
}

/// Exact byte length of `count` packed 60-bit coefficients.
#[inline]
pub(crate) fn packed_60bit_len(count: usize) -> usize {
    (count * 60).div_ceil(8)
}

/// Bit-pack `vals` (each `< 2^60`) into `ceil(vals.len() * 60 / 8)` bytes.
pub(crate) fn pack_60bit(vals: &[u64], out: &mut Vec<u8>) {
    out.reserve(packed_60bit_len(vals.len()));
    let mut i = 0;
    while i + 1 < vals.len() {
        let a = vals[i];
        let b = vals[i + 1];
        debug_assert!(a < (1u64 << 60) && b < (1u64 << 60));
        let word: u128 = (a as u128) | ((b as u128) << 60);
        out.extend_from_slice(&word.to_le_bytes()[..15]);
        i += 2;
    }
    if i < vals.len() {
        let a = vals[i];
        debug_assert!(a < (1u64 << 60));
        out.extend_from_slice(&a.to_le_bytes()[..8]);
    }
}

/// Unpack `count` 60-bit values, rejecting any coefficient `>= q_mod`.
pub(crate) fn unpack_60bit(bytes: &[u8], count: usize, q_mod: u64) -> Result<Vec<u64>, String> {
    let expected = packed_60bit_len(count);
    if bytes.len() != expected {
        return Err(format!(
            "packed 60-bit length {} != expected {expected}",
            bytes.len()
        ));
    }
    let mut out = Vec::with_capacity(count);
    let mut off = 0usize;
    let mut rem = count;
    let mask60: u128 = (1u128 << 60) - 1;
    while rem >= 2 {
        let mut buf = [0u8; 16];
        buf[..15].copy_from_slice(&bytes[off..off + 15]);
        let word = u128::from_le_bytes(buf);
        let a = (word & mask60) as u64;
        let b = ((word >> 60) & mask60) as u64;
        if a >= q_mod || b >= q_mod {
            return Err("unpacked 60-bit coefficient >= Q_0".into());
        }
        out.push(a);
        out.push(b);
        off += 15;
        rem -= 2;
    }
    if rem == 1 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[off..off + 8]);
        let a = u64::from_le_bytes(buf);
        if a >= q_mod {
            return Err("unpacked 60-bit tail coefficient >= Q_0".into());
        }
        out.push(a);
    }
    Ok(out)
}
