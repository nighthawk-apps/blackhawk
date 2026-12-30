//! Server side: selection-vector expansion and the bucket dot products.
//!
//! [`CompactPirDatabase::answer`] computes what `fhe` computes with
//! `EvaluationKey::expands` followed by `dot_product_scalar`, and returns the
//! same bytes. It is faster because it runs subtrees in parallel, skips
//! positions that hold no plaintext, uses fewer NTTs per key switch, and adds
//! each leaf to its bucket at once instead of keeping every expanded
//! ciphertext.
//!
//! Position `p` of a query is expansion index `bitrev(p)`. The tree splits on
//! the lowest index bit first, so a subtree covers consecutive positions.
//!
//! Everything here is public to the server. What is skipped depends on the
//! bucket layout only, never on a query's content.

use super::ring::{pair, ring, rows, shoup, Ring, Row, Shoup};
use super::wire::{Label, Reader};
use super::{PIR_EVAL_KEY_WIRE_LEN, PIR_QUERY_CIPHERTEXT_BYTES, PIR_RESPONSE_CIPHERTEXT_BYTES};
use crate::params::{
    OmrError, PIR_BUCKETS, PIR_DEGREE, PIR_EVAL_KEY_VERSION, PIR_EXPANSION_LEVEL, PIR_MODULI,
    PIR_POSITIONS_PER_QUERY, PIR_SLOT_BYTES, SCHEME_UNIFOMR_V4,
};
use crate::pbc::BucketLayout;
use crate::pir_message::PirMessage;
use fhe::bfv::Ciphertext;
use fhe_math::rq::{traits::TryConvertFrom, Poly, Representation};
use fhe_traits::Serialize;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use rayon::prelude::*;
use std::sync::Arc;

/// Subtrees of this many positions or fewer run on one thread.
const SEQUENTIAL_POSITIONS: usize = 32;

/// A parsed evaluation key, ready for [`CompactPirDatabase::answer`].
pub struct CompactPirEvalKey {
    network: u8,
    /// `[level][digit][part][modulus]`
    levels: Vec<[[[Shoup; 3]; 2]; 2]>,
}

fn triple(q: &[fhe_math::zq::Modulus; 3], rows: Vec<Row>) -> Result<[Shoup; 3], OmrError> {
    let [a, b, c]: [Row; 3] = rows
        .try_into()
        .map_err(|_| "evaluation key polynomial has the wrong number of residues")?;
    Ok([shoup(&q[0], a), shoup(&q[1], b), shoup(&q[2], c)])
}

impl CompactPirEvalKey {
    /// Parse an uploaded key of exactly [`PIR_EVAL_KEY_WIRE_LEN`] bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OmrError> {
        if bytes.len() != PIR_EVAL_KEY_WIRE_LEN {
            return Err(format!(
                "evaluation key is {} bytes (expected {PIR_EVAL_KEY_WIRE_LEN})",
                bytes.len()
            )
            .into());
        }
        let ring = ring()?;
        let network = bytes[1];
        let mut r = Reader::new(bytes);
        r.expect(&[PIR_EVAL_KEY_VERSION, network, SCHEME_UNIFOMR_V4])?;
        let mut levels: Vec<Option<_>> = (0..PIR_EXPANSION_LEVEL).map(|_| None).collect();
        // One Galois key per level. fhe writes them in no particular order.
        for _ in 0..PIR_EXPANSION_LEVEL {
            let mut galois = r.field(0x12)?;
            let mut switching = galois.field(0x0A)?;
            let c0 = [
                switching.poly(0x0A, Label::Key, &ring.q)?,
                switching.poly(0x0A, Label::Key, &ring.q)?,
            ];
            let seed = switching.seed(0x1A)?;
            switching.expect(&[0x20, 0x01])?; // ciphertext level 1; key level 0 is omitted
            switching.end()?;
            galois.expect(&[0x10])?;
            let exponent = galois.varint()?;
            galois.end()?;
            let level = ring
                .levels
                .iter()
                .position(|l| l.exponent == exponent)
                .ok_or("evaluation key has an unknown exponent")?;
            if levels[level].is_some() {
                return Err("evaluation key repeats an exponent".into());
            }
            levels[level] = Some((c0, seed));
        }
        r.expect(&[0x18, 0x01])?; // ciphertext level 1; key level 0 is omitted
        r.end()?;
        // The slow part starts only once the whole key is known to be well formed.
        let levels = levels
            .into_iter()
            .map(|level| {
                let (c0, seed) = level.ok_or("evaluation key lacks a level")?;
                Self::digits(ring, c0, seed)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { network, levels })
    }

    /// Key-switching key in NTT form: `c0` from the wire, `c1` from the seed.
    fn digits(
        ring: &Ring,
        c0: [Vec<Row>; 2],
        seed: [u8; 32],
    ) -> Result<[[[Shoup; 3]; 2]; 2], OmrError> {
        let ctx = ring
            .params
            .context_at_level(0)
            .map_err(|e| format!("evaluation key context: {e}"))?;
        let mut seeds = ChaCha8Rng::from_seed(seed);
        let mut digit = |mut c0: Vec<Row>| {
            for (op, row) in ring.ntt.iter().zip(&mut c0) {
                op.forward(row);
            }
            let mut seed = [0u8; 32];
            seeds.fill_bytes(&mut seed);
            let c1 = Poly::random_from_seed(ctx, Representation::Ntt, seed);
            Ok::<_, OmrError>([triple(&ring.q, c0)?, triple(&ring.q, rows(&c1))?])
        };
        let [first, second] = c0;
        Ok([digit(first)?, digit(second)?])
    }

    /// Network byte the wallet put in the key.
    pub fn network(&self) -> u8 {
        self.network
    }

    /// Approximate heap bytes (7.5 MiB).
    pub fn approx_bytes(&self) -> usize {
        // Two digits, two parts, three moduli, values and quotients.
        self.levels.len() * 2 * 2 * 3 * 2 * PIR_DEGREE * size_of::<u64>()
    }
}

/// A ciphertext in NTT form: `[part][modulus]`.
struct Node([[Row; 2]; 2]);

/// Parsed query ciphertexts of one request.
pub struct CompactPirQuery(Vec<Node>);

impl CompactPirQuery {
    /// Parse the ciphertexts of a request. At most [`PIR_BUCKETS`] ciphertexts
    /// of exactly [`PIR_QUERY_CIPHERTEXT_BYTES`] bytes are read.
    pub fn parse<C: AsRef<[u8]>>(ciphertexts: &[C]) -> Result<Self, OmrError> {
        if !(1..=PIR_BUCKETS).contains(&ciphertexts.len()) {
            return Err(format!(
                "request has {} query ciphertexts (expected 1 to {PIR_BUCKETS})",
                ciphertexts.len()
            )
            .into());
        }
        let ring = ring()?;
        ciphertexts
            .iter()
            .map(|ct| Self::parse_one(ring, ct.as_ref()))
            .collect::<Result<_, _>>()
            .map(Self)
    }

    fn parse_one(ring: &Ring, bytes: &[u8]) -> Result<Node, OmrError> {
        if bytes.len() != PIR_QUERY_CIPHERTEXT_BYTES {
            return Err(format!(
                "query ciphertext is {} bytes (expected {PIR_QUERY_CIPHERTEXT_BYTES})",
                bytes.len()
            )
            .into());
        }
        // Fresh and seeded at level 1: one polynomial and the seed of the other.
        let mut r = Reader::new(bytes);
        let mut c0 = r.poly(0x0A, Label::Ciphertext, &ring.q[..2])?;
        let seed = r.seed(0x12)?;
        r.expect(&[0x18, 0x01])?;
        r.end()?;
        for (op, row) in ring.ntt.iter().zip(&mut c0) {
            op.forward(row);
        }
        let ctx = ring
            .params
            .context_at_level(1)
            .map_err(|e| format!("query context: {e}"))?;
        let c1 = Poly::random_from_seed(ctx, Representation::Ntt, seed);
        Ok(Node([pair(c0)?, pair(rows(&c1))?]))
    }

    /// Number of ciphertexts.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The messages of one window, laid out in buckets.
///
/// Messages are kept once, as given. Plaintexts are encoded while a request is
/// answered, so the window costs little more than its messages.
pub struct CompactPirDatabase {
    layout: BucketLayout,
    messages: Arc<Vec<Vec<u8>>>,
}

impl CompactPirDatabase {
    /// `messages[slot]` is the encoded [`PirMessage`] of a Round-1 slot, and
    /// `window_end_hash` the hash of the window's last block. Every message
    /// must decode, because wallets reject a window with one that does not.
    pub fn new(messages: Arc<Vec<Vec<u8>>>, window_end_hash: &[u8; 32]) -> Result<Self, OmrError> {
        for (slot, message) in messages.iter().enumerate() {
            PirMessage::decode(message).map_err(|e| format!("message {slot}: {e}"))?;
        }
        Ok(Self {
            layout: BucketLayout::new(messages.len(), window_end_hash)?,
            messages,
        })
    }

    pub fn layout(&self) -> &BucketLayout {
        &self.layout
    }

    /// Approximate heap bytes, for cache accounting.
    pub fn approx_bytes(&self) -> usize {
        let messages: usize = self
            .messages
            .iter()
            .map(|m| m.capacity() + size_of::<Vec<u8>>())
            .sum();
        messages + self.layout.approx_bytes()
    }

    /// Answer a request with [`PIR_BUCKETS`] ciphertexts of
    /// [`PIR_RESPONSE_CIPHERTEXT_BYTES`] bytes, one per bucket.
    ///
    /// Runs on the current rayon pool. Callers bound how many run at once.
    pub fn answer(
        &self,
        key: &CompactPirEvalKey,
        query: &CompactPirQuery,
    ) -> Result<Vec<Vec<u8>>, OmrError> {
        self.sums(key, query)?
            .into_par_iter()
            .map(|mut ct| {
                ct.switch_to_level(2)
                    .map_err(|e| format!("response level: {e}"))?;
                let bytes = ct.to_bytes();
                debug_assert_eq!(bytes.len(), PIR_RESPONSE_CIPHERTEXT_BYTES);
                Ok(bytes)
            })
            .collect()
    }

    /// The bucket sums at level 1, before the final modulus switch.
    fn sums(
        &self,
        key: &CompactPirEvalKey,
        query: &CompactPirQuery,
    ) -> Result<Vec<Ciphertext>, OmrError> {
        if query.len() != self.layout.query_ciphertexts() {
            return Err(format!(
                "request has {} query ciphertexts (expected {} for this window)",
                query.len(),
                self.layout.query_ciphertexts()
            )
            .into());
        }
        let job = Job {
            ring: ring()?,
            key,
            db: self,
        };
        let parts: Vec<Vec<Sum>> = query
            .0
            .par_iter()
            .enumerate()
            .map(|(i, node)| {
                let mut sums = Vec::new();
                // Copied here because the walk works in place.
                let root = Node(node.0.clone());
                job.walk(root, 0, i * PIR_POSITIONS_PER_QUERY, &mut sums);
                sums
            })
            .collect();
        let mut buckets: Vec<Option<Sum>> = (0..PIR_BUCKETS).map(|_| None).collect();
        for sum in parts.into_iter().flatten() {
            match &mut buckets[sum.bucket] {
                Some(total) => total.add(&sum),
                empty => *empty = Some(sum),
            }
        }
        buckets.into_par_iter().map(|sum| job.reduce(sum)).collect()
    }
}

/// Partial dot product of one bucket: `[2 * part + modulus]`, not yet reduced.
/// 1,024 products of two 36-bit values stay below 2^82.
struct Sum {
    bucket: usize,
    rows: [Vec<u128>; 4],
}

impl Sum {
    fn new(bucket: usize) -> Self {
        Self {
            bucket,
            rows: std::array::from_fn(|_| vec![0; PIR_DEGREE]),
        }
    }

    fn add(&mut self, other: &Self) {
        for (a, b) in self.rows.iter_mut().zip(&other.rows) {
            for (x, y) in a.iter_mut().zip(b) {
                *x += y;
            }
        }
    }
}

struct Job<'a> {
    ring: &'a Ring,
    key: &'a CompactPirEvalKey,
    db: &'a CompactPirDatabase,
}

impl Job<'_> {
    /// Whether any plaintext sits in positions `lo..hi`. Bucket `b` owns the
    /// `M` positions from `b * M` and fills them from the start.
    fn used(&self, lo: usize, hi: usize) -> bool {
        let m = self.db.layout.bucket_plaintexts();
        (lo / m..hi.div_ceil(m).min(PIR_BUCKETS)).any(|b| {
            let filled = self.plaintexts(b);
            lo.max(b * m) < hi.min(b * m + filled)
        })
    }

    fn plaintexts(&self, bucket: usize) -> usize {
        self.db
            .layout
            .members(bucket)
            .len()
            .div_ceil(crate::params::PIR_SLOTS_PER_PLAINTEXT)
    }

    /// Expand the subtree of `node`, which covers the positions from `lo` that
    /// level `level` leaves, and add its leaves to `sums`.
    fn walk(&self, mut node: Node, level: usize, lo: usize, sums: &mut Vec<Sum>) {
        let span = PIR_POSITIONS_PER_QUERY >> level;
        if !self.used(lo, lo + span) {
            return;
        }
        if level == PIR_EXPANSION_LEVEL {
            self.leaf(&node, lo, sums);
            return;
        }
        let mid = lo + span / 2;
        let high = self.split(&mut node, level, self.used(mid, lo + span));
        let Some(high) = high else {
            self.walk(node, level + 1, lo, sums);
            return;
        };
        if span <= SEQUENTIAL_POSITIONS {
            self.walk(node, level + 1, lo, sums);
            self.walk(high, level + 1, mid, sums);
            return;
        }
        let mut right = Vec::new();
        rayon::join(
            || self.walk(node, level + 1, lo, sums),
            || self.walk(high, level + 1, mid, &mut right),
        );
        let mut right = right.into_iter().peekable();
        // The halves share at most one bucket: the left's last, the right's first.
        if let Some(last) = sums.last_mut() {
            if let Some(first) = right.next_if(|s| s.bucket == last.bucket) {
                last.add(&first);
            }
        }
        sums.extend(right);
    }

    /// Replace `node` by its even child and return the odd one if wanted.
    fn split(&self, node: &mut Node, level: usize, want_high: bool) -> Option<Node> {
        let moved = self.rotate(node, level);
        let high = want_high.then(|| {
            Node(std::array::from_fn(|part| {
                std::array::from_fn(|j| {
                    let m = &self.ring.q[j];
                    let mono = &self.ring.levels[level].monomial[j];
                    let a = node.0[part][j].iter().zip(&moved.0[part][j]);
                    a.zip(mono.v.iter().zip(&mono.s))
                        .map(|((&x, &y), (&v, &s))| m.mul_shoup(x + PIR_MODULI[j] - y, v, s))
                        .collect()
                })
            }))
        });
        for (part, moved) in node.0.iter_mut().zip(&moved.0) {
            for ((row, moved), m) in part.iter_mut().zip(moved).zip(&self.ring.q) {
                m.add_vec(row, moved);
            }
        }
        high
    }

    /// Apply the automorphism of `level` and switch back to the original key.
    fn rotate(&self, node: &Node, level: usize) -> Node {
        let Ring { q, ntt, p_inv, .. } = self.ring;
        let perm = &self.ring.levels[level].perm;
        let permute = |r: &Row| -> Row { perm.iter().map(|&i| r[i as usize]).collect() };

        // Multiply each residue ("digit") of the second part by the key, over
        // all three moduli.
        let mut acc: [[Row; 3]; 2] =
            std::array::from_fn(|_| std::array::from_fn(|_| vec![0u64; PIR_DEGREE]));
        for (i, digit) in self.key.levels[level].iter().enumerate() {
            let values = permute(&node.0[1][i]);
            let mut coefficients = values.clone();
            ntt[i].backward(&mut coefficients);
            for j in 0..3 {
                let converted;
                let digit_row = if i == j {
                    &values
                } else {
                    let mut row = coefficients.clone();
                    q[j].reduce_vec(&mut row);
                    ntt[j].forward(&mut row);
                    converted = row;
                    &converted
                };
                for (acc, key) in acc.iter_mut().zip(digit) {
                    let key = key[j].v.iter().zip(&key[j].s);
                    for ((a, &x), (&v, &s)) in acc[j].iter_mut().zip(digit_row).zip(key) {
                        // A lazy product is below 2q, so two of them are below 4q.
                        *a += q[j].lazy_mul_shoup(x, v, s);
                    }
                }
            }
        }

        // Divide by the key-switching modulus, rounding to nearest.
        let half = PIR_MODULI[2] / 2;
        let mut out = acc.map(|[r0, r1, mut last]| {
            q[2].reduce_vec(&mut last);
            ntt[2].backward(&mut last);
            for x in &mut last {
                *x = q[2].add(*x, half);
            }
            let scale = |j: usize, mut row: Row| {
                let m = &q[j];
                let minus_half = PIR_MODULI[j] - m.reduce(half);
                let mut rest: Row = last.iter().map(|&x| m.reduce(x) + minus_half).collect();
                m.reduce_vec(&mut rest);
                ntt[j].forward(&mut rest);
                let (inv, inv_s) = p_inv[j];
                for (x, &r) in row.iter_mut().zip(&rest) {
                    *x = m.mul_shoup(*x + PIR_MODULI[j] - r, inv, inv_s);
                }
                row
            };
            [scale(0, r0), scale(1, r1)]
        });
        for (j, row) in out[0].iter_mut().enumerate() {
            q[j].add_vec(row, &permute(&node.0[0][j]));
        }
        Node(out)
    }

    /// Add the product of an expanded ciphertext and its plaintext.
    fn leaf(&self, node: &Node, position: usize, sums: &mut Vec<Sum>) {
        let m = self.db.layout.bucket_plaintexts();
        let bucket = position / m;
        let plaintext = self.plaintext(bucket, position % m);
        if sums.last().is_none_or(|s| s.bucket != bucket) {
            sums.push(Sum::new(bucket));
        }
        let Some(sum) = sums.last_mut() else { return };
        for (part, c) in node.0.iter().enumerate() {
            for j in 0..2 {
                let products = c[j].iter().zip(&plaintext[j]);
                for (acc, (&x, &y)) in sum.rows[2 * part + j].iter_mut().zip(products) {
                    *acc += u128::from(x) * u128::from(y);
                }
            }
        }
    }

    /// Encode one plaintext: up to seven slots, two bytes per coefficient.
    fn plaintext(&self, bucket: usize, index: usize) -> [Row; 2] {
        let mut coefficients = vec![0u64; PIR_DEGREE];
        let slots = self.db.layout.plaintext_slots(bucket, index);
        for (slot, out) in slots
            .iter()
            .zip(coefficients.as_chunks_mut::<{ PIR_SLOT_BYTES / 2 }>().0)
        {
            let message = &self.db.messages[*slot as usize];
            out[0] = message.len() as u64;
            for (c, bytes) in out[1..].iter_mut().zip(message.chunks(2)) {
                *c = u64::from(bytes[0]) | u64::from(bytes.get(1).copied().unwrap_or(0)) << 8;
            }
        }
        // 16-bit values are already reduced modulo both moduli.
        let mut second = coefficients.clone();
        self.ring.ntt[0].forward(&mut coefficients);
        self.ring.ntt[1].forward(&mut second);
        [coefficients, second]
    }

    /// Reduce a bucket's sum to a level-1 ciphertext. A bucket without
    /// messages gives an all-zero ciphertext of the same encoded length.
    fn reduce(&self, sum: Option<Sum>) -> Result<Ciphertext, OmrError> {
        let ctx = self
            .ring
            .params
            .context_at_level(1)
            .map_err(|e| format!("response context: {e}"))?;
        let part = |p: usize| {
            let values: Vec<u64> = match &sum {
                None => vec![0; 2 * PIR_DEGREE],
                Some(s) => (0..2)
                    .flat_map(|j| s.rows[2 * p + j].iter().map(move |&x| (j, x)))
                    .map(|(j, x)| self.ring.q[j].reduce_u128(x))
                    .collect(),
            };
            Poly::try_convert_from(values, ctx, true, Representation::Ntt)
        };
        let polys = [part(0), part(1)]
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("response polynomial: {e}"))?;
        Ciphertext::new(polys, &self.ring.params)
            .map_err(|e| format!("response ciphertext: {e}").into())
    }
}
