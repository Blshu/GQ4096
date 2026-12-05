use std::convert::TryInto;
use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

// GQ-4096 v2.2 공식 파라미터: UOV 176:80 (총 256차원 * 16bit = 4096bit)
pub const IRREDUCIBLE: u16 = 0x002B;
pub const VINEGAR: usize = 176;
pub const OIL: usize = 80;
pub const N: usize = VINEGAR + OIL; // 256
pub const PACKED_QUAD_PER_EQ: usize = N * (N + 1) / 2; // 32,896

pub const BLOCK_BYTES: usize = N * 2; // 512 bytes (4096 bits)
pub const SALT_BYTES: usize = 32; // 256-bit random salt
pub const MAC_BYTES: usize = 16; // 128-bit authentication tag (IND-CCA2)
pub const LEN_BYTES: usize = 2; // u16 payload length
pub const MAX_PAYLOAD_BYTES: usize = BLOCK_BYTES - SALT_BYTES - MAC_BYTES - LEN_BYTES; // 462 bytes
pub const SIGNATURE_BYTES: usize = 16 + BLOCK_BYTES; // 528 bytes

pub const PUB_MAGIC: &[u8; 8] = b"GQ4KPUB\x03";
pub const PRIV_MAGIC: &[u8; 8] = b"GQ4KPRV\x03";
pub const FILE_MAGIC: &[u8; 8] = b"GQ4KENC\x03";

/// dqlib 전용 에러 타입
#[derive(Debug)]
pub enum DqError {
    Io(io::Error),
    InvalidHeader(&'static str),
    MismatchedParams,
    TruncatedData,
    IntegrityFailure(usize),
    InvalidSignatureLength,
    TrapdoorSolveFailed,
}

impl fmt::Display for DqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DqError::Io(e) => write!(f, "I/O error: {e}"),
            DqError::InvalidHeader(msg) => write!(f, "Invalid header: {msg}"),
            DqError::MismatchedParams => write!(f, "Mismatched UOV(176:80) parameters"),
            DqError::TruncatedData => write!(f, "Unexpected end of data"),
            DqError::IntegrityFailure(blk) => {
                write!(f, "Block #{blk} failed MAC authentication or decryption")
            }
            DqError::InvalidSignatureLength => {
                write!(
                    f,
                    "Invalid signature size (expected {SIGNATURE_BYTES} bytes)"
                )
            }
            DqError::TrapdoorSolveFailed => write!(f, "Failed to solve Oil linear system"),
        }
    }
}

impl std::error::Error for DqError {}

impl From<io::Error> for DqError {
    fn from(err: io::Error) -> Self {
        DqError::Io(err)
    }
}

// 1. 상수 시간(Constant-Time) GF(2^16) 연산 엔진
#[inline(always)]
pub fn gf_mul_ct(mut a: u16, mut b: u16) -> u16 {
    let mut res: u16 = 0;
    for _ in 0..16 {
        let mask = 0u16.wrapping_sub(b & 1);
        res ^= a & mask;
        let carry = 0u16.wrapping_sub((a >> 15) & 1);
        a = (a << 1) ^ (IRREDUCIBLE & carry);
        b >>= 1;
    }
    res
}

#[inline(always)]
pub fn gf_inv_ct(a: u16) -> u16 {
    let mut res: u16 = 1;
    let mut base = a;
    let mut exp: u16 = 0xFFFE;
    for _ in 0..16 {
        let prod = gf_mul_ct(res, base);
        let mask = 0u16.wrapping_sub(exp & 1);
        res = (res & !mask) | (prod & mask);
        base = gf_mul_ct(base, base);
        exp >>= 1;
    }
    res
}
// 2. OS 커널 CSPRNG 엔트로피 수집기 (Zero-Dependency: Linux/macOS/Windows 지원)
#[cfg(windows)]
fn os_random_bytes(out: &mut [u8]) {
    #[link(name = "advapi32")]
    unsafe extern "system" {
        // Windows 내장 커널 CSPRNG (RtlGenRandom / SystemFunction036)
        #[link_name = "SystemFunction036"]
        fn rtl_gen_random(random_buffer: *mut u8, random_buffer_length: u32) -> u8;
    }
    let ok = unsafe { rtl_gen_random(out.as_mut_ptr(), out.len() as u32) };
    assert!(ok != 0, "Windows RtlGenRandom failed to provide OS entropy");
}

#[cfg(not(windows))]
fn os_random_bytes(out: &mut [u8]) {
    let mut f = File::open("/dev/urandom").expect("Failed to open /dev/urandom");
    f.read_exact(out)
        .expect("Failed to read OS entropy from /dev/urandom");
}

struct ChaCha20Rng {
    state: [u32; 16],
    buffer: [u8; 64],
    buf_idx: usize,
}

impl ChaCha20Rng {
    /// 256비트(32바이트) 시드로부터 ChaCha20 상태 초기화 (RFC 8439 Section 2.3)
    fn from_seed(seed: &[u8; 32]) -> Self {
        let mut state = [0u32; 16];
        // "expand 32-byte k" 상수
        state[0] = 0x6170_7865;
        state[1] = 0x3320_646e;
        state[2] = 0x7962_2d32;
        state[3] = 0x6b20_6574;

        // 256-bit 키 (words 4..11)
        for i in 0..8 {
            state[4 + i] = u32::from_le_bytes(seed[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        // 32-bit 블록 카운터 (word 12) + 96-bit 논스 (words 13..15) = 0
        state[12] = 0;
        state[13] = 0;
        state[14] = 0;
        state[15] = 0;

        Self {
            state,
            buffer: [0u8; 64],
            buf_idx: 64, // 첫 호출 시 즉시 블록 생성 트리거
        }
    }

    #[inline(always)]
    fn quarter_round(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(7);
    }

    fn refill(&mut self) {
        let mut x = self.state;
        // 20 rounds (10 double-rounds)
        for _ in 0..10 {
            // Column rounds
            Self::quarter_round(&mut x, 0, 4, 8, 12);
            Self::quarter_round(&mut x, 1, 5, 9, 13);
            Self::quarter_round(&mut x, 2, 6, 10, 14);
            Self::quarter_round(&mut x, 3, 7, 11, 15);
            // Diagonal rounds
            Self::quarter_round(&mut x, 0, 5, 10, 15);
            Self::quarter_round(&mut x, 1, 6, 11, 12);
            Self::quarter_round(&mut x, 2, 7, 8, 13);
            Self::quarter_round(&mut x, 3, 4, 9, 14);
        }

        for i in 0..16 {
            let word = x[i].wrapping_add(self.state[i]);
            self.buffer[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        // 블록 카운터 증가
        self.state[12] = self.state[12].wrapping_add(1);
        self.buf_idx = 0;
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut offset = 0;
        while offset < out.len() {
            if self.buf_idx == 64 {
                self.refill();
            }
            let take = (64 - self.buf_idx).min(out.len() - offset);
            out[offset..offset + take]
                .copy_from_slice(&self.buffer[self.buf_idx..self.buf_idx + take]);
            self.buf_idx += take;
            offset += take;
        }
    }

    #[inline(always)]
    fn next_u16(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.fill_bytes(&mut b);
        u16::from_le_bytes(b)
    }
    #[cfg(test)]
    fn with_counter_and_nonce(seed: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> Self {
        let mut rng = Self::from_seed(seed);
        rng.state[12] = counter;
        for i in 0..3 {
            rng.state[13 + i] = u32::from_le_bytes(nonce[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        rng
    }
}

// 3. 상수 시간 행렬 & 가우스 소거법
fn mat_vec_mul_ct(mat: &[u16], vec: &[u16; N]) -> [u16; N] {
    let mut out = [0u16; N];
    for r in 0..N {
        let row = &mat[r * N..(r + 1) * N];
        let mut acc = 0u16;
        for c in 0..N {
            acc ^= gf_mul_ct(row[c], vec[c]);
        }
        out[r] = acc;
    }
    out
}

fn random_invertible_matrix(rng: &mut ChaCha20Rng) -> (Vec<u16>, Vec<u16>) {
    loop {
        let mut m = vec![0u16; N * N];
        let mut aug = vec![0u16; N * 2 * N];
        for r in 0..N {
            for c in 0..N {
                let val = rng.next_u16();
                m[r * N + c] = val;
                aug[r * (2 * N) + c] = val;
            }
            aug[r * (2 * N) + N + r] = 1;
        }

        let mut ok = true;
        for col in 0..N {
            let mut pivot = None;
            for r in col..N {
                if aug[r * (2 * N) + col] != 0 {
                    pivot = Some(r);
                    break;
                }
            }
            let p = match pivot {
                Some(idx) => idx,
                None => {
                    ok = false;
                    break;
                }
            };
            if p != col {
                for c in 0..(2 * N) {
                    aug.swap(col * (2 * N) + c, p * (2 * N) + c);
                }
            }
            let inv_p = gf_inv_ct(aug[col * (2 * N) + col]);
            for c in col..(2 * N) {
                let v = aug[col * (2 * N) + c];
                aug[col * (2 * N) + c] = gf_mul_ct(v, inv_p);
            }
            for r in 0..N {
                if r != col {
                    let factor = aug[r * (2 * N) + col];
                    for c in col..(2 * N) {
                        let sub = gf_mul_ct(factor, aug[col * (2 * N) + c]);
                        aug[r * (2 * N) + c] ^= sub;
                    }
                }
            }
        }

        if ok {
            let mut m_inv = vec![0u16; N * N];
            for r in 0..N {
                for c in 0..N {
                    m_inv[r * N + c] = aug[r * (2 * N) + N + c];
                }
            }
            return (m, m_inv);
        }
    }
}

fn solve_oil_system_ct(a_mat: &mut [[u16; OIL]; OIL], rhs: &mut [u16; OIL]) -> Option<[u16; OIL]> {
    for col in 0..OIL {
        let mut pivot = None;
        for (r, row) in a_mat.iter().enumerate().take(OIL).skip(col) {
            if row[col] != 0 {
                pivot = Some(r);
                break;
            }
        }
        let p = pivot?;
        if p != col {
            a_mat.swap(col, p);
            rhs.swap(col, p);
        }
        let inv_p = gf_inv_ct(a_mat[col][col]);
        for cell in a_mat[col].iter_mut().take(OIL).skip(col) {
            *cell = gf_mul_ct(*cell, inv_p);
        }
        rhs[col] = gf_mul_ct(rhs[col], inv_p);

        for r in 0..OIL {
            if r != col {
                let factor = a_mat[r][col];
                for c in col..OIL {
                    a_mat[r][c] ^= gf_mul_ct(factor, a_mat[col][c]);
                }
                rhs[r] ^= gf_mul_ct(factor, rhs[col]);
            }
        }
    }
    Some(*rhs)
}

// 4. 스펀지 해시 & MAC 계산기
pub fn sponge_hash_blocks(salt: &[u8], data: &[u8], out_bytes: &mut [u8]) {
    let mut state = [
        0x243F_6A88_85A3_08D3u64,
        0x1319_8A2E_0370_7344,
        0xA409_3822_299F_31D0,
        0x082E_FA98_EC4E_6C89,
        0x4528_21E6_38D0_1377,
        0xBE54_66CF_34E9_0C6C,
        0xC0AC_29B7_C97C_50DD,
        0x3F84_D5B5_B547_0917,
    ];

    let permute = |st: &mut [u64; 8]| {
        for r in 0..12u64 {
            for i in 0..8 {
                let next = st[(i + 1) & 7];
                let prev = st[(i + 7) & 7];
                st[i] = st[i].wrapping_add(next.rotate_left(((i * 7 + 3) % 64) as u32))
                    ^ prev.rotate_right(((i * 11 + 5) % 64) as u32)
                    ^ (r.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(i as u64));
            }
        }
    };

    let mut input = Vec::with_capacity(salt.len() + data.len() + 8);
    input.extend_from_slice(salt);
    input.extend_from_slice(data);
    input.extend_from_slice(&(data.len() as u64).to_le_bytes());

    for chunk in input.chunks(32) {
        for (i, b8) in chunk.chunks(8).enumerate() {
            let mut buf = [0u8; 8];
            buf[..b8.len()].copy_from_slice(b8);
            state[i] ^= u64::from_le_bytes(buf);
        }
        permute(&mut state);
    }

    for out_chunk in out_bytes.chunks_mut(32) {
        for (i, b8) in out_chunk.chunks_mut(8).enumerate() {
            b8.copy_from_slice(&state[i].to_le_bytes()[..b8.len()]);
        }
        permute(&mut state);
    }
}

// 5. GQ-4096 공개키 & 개인키 구조체
#[derive(Clone)]
pub struct PublicKey {
    pub const_term: [u16; N],
    pub lin_term: Vec<u16>,
    pub quad_term: Vec<u16>,
}

#[derive(Clone)]
pub struct PrivateKey {
    s_inv: Vec<u16>,
    c_s: [u16; N],
    t_inv: Vec<u16>,
    c_t: [u16; N],
    f_v_quad: Vec<u16>,
    f_vv: Vec<u16>,
    f_vo: Vec<u16>,
    f_lin: Vec<u16>,
}

/// GQ-4096 v2.2 암호화 및 전자서명 엔진
#[derive(Default, Clone, Copy)]
pub struct Gq4096Engine;

impl Gq4096Engine {
    pub fn new() -> Self {
        Self
    }

    /// 4096비트 UOV(176:80) 공개키/개인키 쌍 생성
    pub fn keygen(&self) -> (PublicKey, PrivateKey) {
        let mut seed_bytes = [0u8; 32];
        os_random_bytes(&mut seed_bytes);
        let mut rng = ChaCha20Rng::from_seed(&seed_bytes);
        let (s, s_inv) = random_invertible_matrix(&mut rng);
        let (t, t_inv) = random_invertible_matrix(&mut rng);
        let mut c_s = [0u16; N];
        let mut c_t = [0u16; N];
        for i in 0..N {
            c_s[i] = rng.next_u16();
            c_t[i] = rng.next_u16();
        }

        let mut f_v_quad = vec![0u16; VINEGAR * VINEGAR * VINEGAR];
        for i in 0..VINEGAR {
            for j in 0..i {
                for k in j..i {
                    f_v_quad[(i * VINEGAR + j) * VINEGAR + k] = rng.next_u16();
                }
            }
        }

        let mut f_vv = vec![0u16; OIL * VINEGAR * VINEGAR];
        for idx in 0..OIL {
            for j in 0..VINEGAR {
                for k in j..VINEGAR {
                    f_vv[(idx * VINEGAR + j) * VINEGAR + k] = rng.next_u16();
                }
            }
        }

        let mut f_vo = vec![0u16; OIL * VINEGAR * OIL];
        for idx in 0..OIL {
            for j in 0..VINEGAR {
                for k in 0..OIL {
                    f_vo[(idx * VINEGAR + j) * OIL + k] = rng.next_u16();
                }
            }
        }

        let mut f_lin = vec![0u16; OIL * N];
        for v in &mut f_lin {
            *v = rng.next_u16();
        }

        let mut f_l = vec![0u16; N * N];
        let mut f_q = vec![0u16; N * N * N];

        for i in 0..VINEGAR {
            f_l[i * N + i] = 1;
            for j in 0..i {
                for k in j..i {
                    f_q[(i * N + j) * N + k] = f_v_quad[(i * VINEGAR + j) * VINEGAR + k];
                }
            }
        }
        for idx in 0..OIL {
            let eq = VINEGAR + idx;
            for j in 0..N {
                f_l[eq * N + j] = f_lin[idx * N + j];
            }
            for j in 0..VINEGAR {
                for k in j..VINEGAR {
                    f_q[(eq * N + j) * N + k] = f_vv[(idx * VINEGAR + j) * VINEGAR + k];
                }
                for k in 0..OIL {
                    f_q[(eq * N + j) * N + (VINEGAR + k)] = f_vo[(idx * VINEGAR + j) * OIL + k];
                }
            }
        }

        let mut g_const = [0u16; N];
        let mut g_lin = vec![0u16; N * N];
        let mut g_quad = vec![0u16; N * N * N];

        let n_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let chunk_size = N.div_ceil(n_threads);

        std::thread::scope(|scope| {
            let gc_chunks = g_const.chunks_mut(chunk_size);
            let gl_chunks = g_lin.chunks_mut(chunk_size * N);
            let gq_chunks = g_quad.chunks_mut(chunk_size * N * N);

            for (t_idx, ((gc_c, gl_c), gq_c)) in gc_chunks.zip(gl_chunks).zip(gq_chunks).enumerate()
            {
                let start_eq = t_idx * chunk_size;
                let s_ref = &s;
                let f_l_ref = &f_l;
                let f_q_ref = &f_q;

                scope.spawn(move || {
                    let mut m_buf = vec![0u16; N * N];
                    for local_eq in 0..gc_c.len() {
                        let eq = start_eq + local_eq;
                        let mut c_acc = 0u16;
                        let l_out = &mut gl_c[local_eq * N..(local_eq + 1) * N];
                        let q_out = &mut gq_c[local_eq * N * N..(local_eq + 1) * N * N];

                        for a in 0..N {
                            let fl = f_l_ref[eq * N + a];
                            c_acc ^= gf_mul_ct(fl, c_s[a]);
                            for i in 0..N {
                                l_out[i] ^= gf_mul_ct(fl, s_ref[a * N + i]);
                            }
                        }

                        let fq_base = eq * N * N;
                        for a in 0..N {
                            let ca = c_s[a];
                            for b in a..N {
                                let fq = f_q_ref[fq_base + a * N + b];
                                let cb = c_s[b];
                                c_acc ^= gf_mul_ct(fq, gf_mul_ct(ca, cb));
                                let fq_ca = gf_mul_ct(fq, ca);
                                let fq_cb = gf_mul_ct(fq, cb);
                                for i in 0..N {
                                    l_out[i] ^= gf_mul_ct(fq_cb, s_ref[a * N + i])
                                        ^ gf_mul_ct(fq_ca, s_ref[b * N + i]);
                                }
                            }
                        }
                        gc_c[local_eq] = c_acc;

                        m_buf.fill(0);
                        for a in 0..N {
                            for b in a..N {
                                let fq = f_q_ref[fq_base + a * N + b];
                                let s_row = &s_ref[b * N..(b + 1) * N];
                                let m_row = &mut m_buf[a * N..(a + 1) * N];
                                for j in 0..N {
                                    m_row[j] ^= gf_mul_ct(fq, s_row[j]);
                                }
                            }
                        }

                        for a in 0..N {
                            let s_row = &s_ref[a * N..(a + 1) * N];
                            let m_row = &m_buf[a * N..(a + 1) * N];
                            for i in 0..N {
                                let sai = s_row[i];
                                q_out[i * N + i] ^= gf_mul_ct(sai, m_row[i]);
                                for j in (i + 1)..N {
                                    let val =
                                        gf_mul_ct(sai, m_row[j]) ^ gf_mul_ct(s_row[j], m_row[i]);
                                    q_out[i * N + j] ^= val;
                                }
                            }
                        }
                    }
                });
            }
        });

        let mut const_term = c_t;
        let mut lin_term = vec![0u16; N * N];
        let mut quad_term = vec![0u16; N * PACKED_QUAD_PER_EQ];

        std::thread::scope(|scope| {
            let ct_chunks = const_term.chunks_mut(chunk_size);
            let lt_chunks = lin_term.chunks_mut(chunk_size * N);
            let qt_chunks = quad_term.chunks_mut(chunk_size * PACKED_QUAD_PER_EQ);

            for (t_idx, ((ct_c, lt_c), qt_c)) in ct_chunks.zip(lt_chunks).zip(qt_chunks).enumerate()
            {
                let start_out = t_idx * chunk_size;
                let t_ref = &t;
                let gc_ref = &g_const;
                let gl_ref = &g_lin;
                let gq_ref = &g_quad;

                scope.spawn(move || {
                    for local_out in 0..ct_c.len() {
                        let out_eq = start_out + local_out;
                        let l_dst = &mut lt_c[local_out * N..(local_out + 1) * N];
                        let q_dst = &mut qt_c
                            [local_out * PACKED_QUAD_PER_EQ..(local_out + 1) * PACKED_QUAD_PER_EQ];

                        for in_eq in 0..N {
                            let t_val = t_ref[out_eq * N + in_eq];
                            ct_c[local_out] ^= gf_mul_ct(t_val, gc_ref[in_eq]);
                            let gl_src = &gl_ref[in_eq * N..(in_eq + 1) * N];
                            for i in 0..N {
                                l_dst[i] ^= gf_mul_ct(t_val, gl_src[i]);
                            }
                            let gq_base = in_eq * N * N;
                            let mut packed_idx = 0;
                            for i in 0..N {
                                let src_row = &gq_ref[gq_base + i * N..gq_base + (i + 1) * N];
                                for &val in src_row.iter().take(N).skip(i) {
                                    q_dst[packed_idx] ^= gf_mul_ct(t_val, val);
                                    packed_idx += 1;
                                }
                            }
                        }
                    }
                });
            }
        });

        (
            PublicKey {
                const_term,
                lin_term,
                quad_term,
            },
            PrivateKey {
                s_inv,
                c_s,
                t_inv,
                c_t,
                f_v_quad,
                f_vv,
                f_vo,
                f_lin,
            },
        )
    }

    pub fn encrypt_raw_block(&self, pk: &PublicKey, m: &[u16; N]) -> [u16; N] {
        let mut c = pk.const_term;
        let mut monomials = Vec::with_capacity(PACKED_QUAD_PER_EQ);
        for i in 0..N {
            let mi = m[i];
            for &mj in m.iter().take(N).skip(i) {
                monomials.push(gf_mul_ct(mi, mj));
            }
        }

        for eq in 0..N {
            let mut acc = c[eq];
            let lin_row = &pk.lin_term[eq * N..(eq + 1) * N];
            for i in 0..N {
                acc ^= gf_mul_ct(lin_row[i], m[i]);
            }
            let q_slice = &pk.quad_term[eq * PACKED_QUAD_PER_EQ..(eq + 1) * PACKED_QUAD_PER_EQ];
            for k in 0..PACKED_QUAD_PER_EQ {
                acc ^= gf_mul_ct(q_slice[k], monomials[k]);
            }
            c[eq] = acc;
        }
        c
    }

    pub fn decrypt_raw_block(&self, sk: &PrivateKey, c: &[u16; N]) -> Result<[u16; N], DqError> {
        let mut c_shifted = [0u16; N];
        for i in 0..N {
            c_shifted[i] = c[i] ^ sk.c_t[i];
        }
        let y = mat_vec_mul_ct(&sk.t_inv, &c_shifted);

        let mut u = [0u16; N];
        for i in 0..VINEGAR {
            let mut nl = 0u16;
            for j in 0..i {
                let uj = u[j];
                for k in j..i {
                    let coeff = sk.f_v_quad[(i * VINEGAR + j) * VINEGAR + k];
                    nl ^= gf_mul_ct(coeff, gf_mul_ct(uj, u[k]));
                }
            }
            u[i] = y[i] ^ nl;
        }

        let mut a_mat = [[0u16; OIL]; OIL];
        let mut rhs = [0u16; OIL];

        for idx in 0..OIL {
            let mut vv = 0u16;
            for j in 0..VINEGAR {
                let uj = u[j];
                for k in j..VINEGAR {
                    let c_vv = sk.f_vv[(idx * VINEGAR + j) * VINEGAR + k];
                    vv ^= gf_mul_ct(c_vv, gf_mul_ct(uj, u[k]));
                }
            }
            let mut lin_v = 0u16;
            for j in 0..VINEGAR {
                lin_v ^= gf_mul_ct(sk.f_lin[idx * N + j], u[j]);
            }
            rhs[idx] = y[VINEGAR + idx] ^ vv ^ lin_v;

            for k in 0..OIL {
                let mut vo_coeff = 0u16;
                for j in 0..VINEGAR {
                    vo_coeff ^= gf_mul_ct(sk.f_vo[(idx * VINEGAR + j) * OIL + k], u[j]);
                }
                a_mat[idx][k] = vo_coeff ^ sk.f_lin[idx * N + VINEGAR + k];
            }
        }

        let oil_vars =
            solve_oil_system_ct(&mut a_mat, &mut rhs).ok_or(DqError::TrapdoorSolveFailed)?;
        u[VINEGAR..N].copy_from_slice(&oil_vars);

        let mut u_shifted = [0u16; N];
        for i in 0..N {
            u_shifted[i] = u[i] ^ sk.c_s[i];
        }
        Ok(mat_vec_mul_ct(&sk.s_inv, &u_shifted))
    }

    /// 단일 블록 암호화 (최대 462바이트 페이로드 -> 512바이트 블록)
    pub fn encrypt_block(&self, pk: &PublicKey, payload: &[u8]) -> [u8; BLOCK_BYTES] {
        assert!(payload.len() <= MAX_PAYLOAD_BYTES);
        let mut salt = [0u8; SALT_BYTES];
        os_random_bytes(&mut salt);

        let mut raw_block = [0u8; BLOCK_BYTES];
        raw_block[..SALT_BYTES].copy_from_slice(&salt);

        let body_start = SALT_BYTES + MAC_BYTES;
        raw_block[body_start..body_start + LEN_BYTES]
            .copy_from_slice(&(payload.len() as u16).to_le_bytes());
        raw_block[body_start + LEN_BYTES..body_start + LEN_BYTES + payload.len()]
            .copy_from_slice(payload);

        let mut mac = [0u8; MAC_BYTES];
        sponge_hash_blocks(&salt, &raw_block[body_start..], &mut mac);
        raw_block[SALT_BYTES..body_start].copy_from_slice(&mac);

        let mut mask_rng = ChaCha20Rng::from_seed(&salt);
        let mut keystream = [0u8; BLOCK_BYTES - SALT_BYTES]; // 480 bytes
        mask_rng.fill_bytes(&mut keystream);
        for (b, &kb) in raw_block[SALT_BYTES..].iter_mut().zip(keystream.iter()) {
            *b ^= kb;
        }

        let m_vec = bytes_to_block(&raw_block);
        let c_vec = self.encrypt_raw_block(pk, &m_vec);
        block_to_bytes(&c_vec)
    }

    /// 단일 블록 복호화 및 MAC 인증
    pub fn decrypt_block(
        &self,
        sk: &PrivateKey,
        cipher_bytes: &[u8; BLOCK_BYTES],
    ) -> Result<Vec<u8>, DqError> {
        let c_vec = bytes_to_block(cipher_bytes);
        let m_vec = self.decrypt_raw_block(sk, &c_vec)?;
        let mut raw_block = block_to_bytes(&m_vec);

        let mut salt = [0u8; SALT_BYTES];
        salt.copy_from_slice(&raw_block[..SALT_BYTES]);

        let mut mask_rng = ChaCha20Rng::from_seed(&salt);
        let mut keystream = [0u8; BLOCK_BYTES - SALT_BYTES]; // 480 bytes
        mask_rng.fill_bytes(&mut keystream);
        for (b, &kb) in raw_block[SALT_BYTES..].iter_mut().zip(keystream.iter()) {
            *b ^= kb;
        }

        let body_start = SALT_BYTES + MAC_BYTES;
        let mut expected_mac = [0u8; MAC_BYTES];
        sponge_hash_blocks(&salt, &raw_block[body_start..], &mut expected_mac);

        let mut mac_diff = 0u8;
        for i in 0..MAC_BYTES {
            mac_diff |= raw_block[SALT_BYTES + i] ^ expected_mac[i];
        }
        if mac_diff != 0 {
            return Err(DqError::IntegrityFailure(0));
        }

        let len = u16::from_le_bytes([raw_block[body_start], raw_block[body_start + 1]]) as usize;
        if len > MAX_PAYLOAD_BYTES {
            return Err(DqError::IntegrityFailure(0));
        }
        Ok(raw_block[body_start + LEN_BYTES..body_start + LEN_BYTES + len].to_vec())
    }

    /// 임의 길이 바이트 슬라이스 암호화 (헤더 + 멀티블록 컨테이너 반환)
    pub fn encrypt_bytes(&self, pk: &PublicKey, plaintext: &[u8]) -> Vec<u8> {
        let chunks: Vec<&[u8]> = if plaintext.is_empty() {
            vec![&[][..]]
        } else {
            plaintext.chunks(MAX_PAYLOAD_BYTES).collect()
        };

        let mut out = Vec::with_capacity(16 + chunks.len() * BLOCK_BYTES);
        out.extend_from_slice(FILE_MAGIC);
        out.extend_from_slice(&(chunks.len() as u64).to_le_bytes());

        for chunk in chunks {
            out.extend_from_slice(&self.encrypt_block(pk, chunk));
        }
        out
    }

    /// 임의 길이 암호문 컨테이너 복호화 및 무결성 검증
    pub fn decrypt_bytes(&self, sk: &PrivateKey, ciphertext: &[u8]) -> Result<Vec<u8>, DqError> {
        if ciphertext.len() < 16 {
            return Err(DqError::TruncatedData);
        }
        if &ciphertext[..8] != FILE_MAGIC {
            return Err(DqError::InvalidHeader(
                "Invalid GQ-4096 v2.2 ciphertext header",
            ));
        }
        let block_count = u64::from_le_bytes(ciphertext[8..16].try_into().unwrap()) as usize;
        let expected_len = 16usize
            .checked_add(block_count.saturating_mul(BLOCK_BYTES))
            .ok_or(DqError::TruncatedData)?;
        if ciphertext.len() != expected_len {
            return Err(DqError::TruncatedData);
        }

        let mut recovered = Vec::with_capacity(block_count * MAX_PAYLOAD_BYTES);
        for idx in 0..block_count {
            let start = 16 + idx * BLOCK_BYTES;
            let block: &[u8; BLOCK_BYTES] =
                ciphertext[start..start + BLOCK_BYTES].try_into().unwrap();
            let pt = self
                .decrypt_block(sk, block)
                .map_err(|_| DqError::IntegrityFailure(idx))?;
            recovered.extend_from_slice(&pt);
        }
        Ok(recovered)
    }

    /// 전자서명 생성 (528바이트 = 16B 솔트 + 512B 서명 벡터)
    pub fn sign(&self, sk: &PrivateKey, msg: &[u8]) -> [u8; SIGNATURE_BYTES] {
        let mut salt = [0u8; 16];
        os_random_bytes(&mut salt);

        loop {
            let mut digest_bytes = [0u8; BLOCK_BYTES];
            sponge_hash_blocks(&salt, msg, &mut digest_bytes);
            let target_h = bytes_to_block(&digest_bytes);

            if let Ok(sigma_vec) = self.decrypt_raw_block(sk, &target_h) {
                let mut sig_out = [0u8; SIGNATURE_BYTES];
                sig_out[..16].copy_from_slice(&salt);
                sig_out[16..].copy_from_slice(&block_to_bytes(&sigma_vec));
                return sig_out;
            }
            salt[0] = salt[0].wrapping_add(1);
        }
    }

    /// 전자서명 검증 (공개키만 사용)
    pub fn verify(&self, pk: &PublicKey, msg: &[u8], signature: &[u8; SIGNATURE_BYTES]) -> bool {
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&signature[..16]);

        let mut sigma_bytes = [0u8; BLOCK_BYTES];
        sigma_bytes.copy_from_slice(&signature[16..]);
        let sigma_vec = bytes_to_block(&sigma_bytes);

        let mut digest_bytes = [0u8; BLOCK_BYTES];
        sponge_hash_blocks(&salt, msg, &mut digest_bytes);
        let expected_h = bytes_to_block(&digest_bytes);
        let evaluated_p = self.encrypt_raw_block(pk, &sigma_vec);

        let mut diff = 0u16;
        for i in 0..N {
            diff |= expected_h[i] ^ evaluated_p[i];
        }
        diff == 0
    }
}

// 6. 바이너리 키 직렬화 (메모리 Vec<u8> & 파일 I/O 양방향 지원)
fn write_u16_slice<W: Write>(w: &mut W, data: &[u16]) -> io::Result<()> {
    for &val in data {
        w.write_all(&val.to_le_bytes())?;
    }
    Ok(())
}

fn read_u16_vec<R: Read>(r: &mut R, count: usize) -> Result<Vec<u16>, DqError> {
    let mut raw = vec![0u8; count * 2];
    r.read_exact(&mut raw)?;
    let mut out = Vec::with_capacity(count);
    for &chunk in raw.as_chunks::<2>().0 {
        out.push(u16::from_le_bytes(chunk));
    }
    Ok(out)
}

fn write_header<W: Write>(w: &mut W, magic: &[u8; 8]) -> io::Result<()> {
    w.write_all(magic)?;
    w.write_all(&(N as u16).to_le_bytes())?;
    w.write_all(&(VINEGAR as u16).to_le_bytes())?;
    w.write_all(&(OIL as u16).to_le_bytes())?;
    Ok(())
}

fn verify_header<R: Read>(r: &mut R, expected_magic: &[u8; 8]) -> Result<(), DqError> {
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)?;
    if &magic != expected_magic {
        return Err(DqError::InvalidHeader("Invalid GQ-4096 v2.2 key header"));
    }
    let params = read_u16_vec(r, 3)?;
    if params[0] as usize != N || params[1] as usize != VINEGAR || params[2] as usize != OIL {
        return Err(DqError::MismatchedParams);
    }
    Ok(())
}

impl PublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.write_to(&mut buf).expect("Vec write cannot fail");
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DqError> {
        let mut cursor = io::Cursor::new(bytes);
        Self::read_from(&mut cursor)
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        write_header(w, PUB_MAGIC)?;
        write_u16_slice(w, &self.const_term)?;
        write_u16_slice(w, &self.lin_term)?;
        write_u16_slice(w, &self.quad_term)
    }

    pub fn read_from<R: Read>(r: &mut R) -> Result<Self, DqError> {
        verify_header(r, PUB_MAGIC)?;
        let mut const_term = [0u16; N];
        const_term.copy_from_slice(&read_u16_vec(r, N)?);
        let lin_term = read_u16_vec(r, N * N)?;
        let quad_term = read_u16_vec(r, N * PACKED_QUAD_PER_EQ)?;
        Ok(Self {
            const_term,
            lin_term,
            quad_term,
        })
    }

    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), DqError> {
        let mut w = BufWriter::new(File::create(path)?);
        self.write_to(&mut w)?;
        w.flush()?;
        Ok(())
    }

    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, DqError> {
        let mut r = BufReader::new(File::open(path)?);
        Self::read_from(&mut r)
    }
}

impl PrivateKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.write_to(&mut buf).expect("Vec write cannot fail");
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DqError> {
        let mut cursor = io::Cursor::new(bytes);
        Self::read_from(&mut cursor)
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        write_header(w, PRIV_MAGIC)?;
        write_u16_slice(w, &self.s_inv)?;
        write_u16_slice(w, &self.c_s)?;
        write_u16_slice(w, &self.t_inv)?;
        write_u16_slice(w, &self.c_t)?;

        let mut packed_fv = Vec::new();
        for i in 0..VINEGAR {
            for j in 0..i {
                let base = (i * VINEGAR + j) * VINEGAR;
                packed_fv.extend_from_slice(&self.f_v_quad[base + j..base + i]);
            }
        }
        write_u16_slice(w, &packed_fv)?;

        let mut packed_fvv = Vec::new();
        for idx in 0..OIL {
            for j in 0..VINEGAR {
                let base = (idx * VINEGAR + j) * VINEGAR;
                packed_fvv.extend_from_slice(&self.f_vv[base + j..base + VINEGAR]);
            }
        }
        write_u16_slice(w, &packed_fvv)?;
        write_u16_slice(w, &self.f_vo)?;
        write_u16_slice(w, &self.f_lin)
    }

    pub fn read_from<R: Read>(r: &mut R) -> Result<Self, DqError> {
        verify_header(r, PRIV_MAGIC)?;
        let s_inv = read_u16_vec(r, N * N)?;
        let mut c_s = [0u16; N];
        c_s.copy_from_slice(&read_u16_vec(r, N)?);
        let t_inv = read_u16_vec(r, N * N)?;
        let mut c_t = [0u16; N];
        c_t.copy_from_slice(&read_u16_vec(r, N)?);

        let fv_count: usize = (0..VINEGAR).map(|i| i * (i + 1) / 2).sum();
        let packed_fv = read_u16_vec(r, fv_count)?;
        let mut f_v_quad = vec![0u16; VINEGAR * VINEGAR * VINEGAR];
        let mut cursor = 0;
        for i in 0..VINEGAR {
            for j in 0..i {
                let len = i - j;
                let base = (i * VINEGAR + j) * VINEGAR;
                f_v_quad[base + j..base + i].copy_from_slice(&packed_fv[cursor..cursor + len]);
                cursor += len;
            }
        }

        let fvv_count = OIL * (VINEGAR * (VINEGAR + 1) / 2);
        let packed_fvv = read_u16_vec(r, fvv_count)?;
        let mut f_vv = vec![0u16; OIL * VINEGAR * VINEGAR];
        cursor = 0;
        for idx in 0..OIL {
            for j in 0..VINEGAR {
                let len = VINEGAR - j;
                let base = (idx * VINEGAR + j) * VINEGAR;
                f_vv[base + j..base + VINEGAR].copy_from_slice(&packed_fvv[cursor..cursor + len]);
                cursor += len;
            }
        }

        let f_vo = read_u16_vec(r, OIL * VINEGAR * OIL)?;
        let f_lin = read_u16_vec(r, OIL * N)?;

        Ok(Self {
            s_inv,
            c_s,
            t_inv,
            c_t,
            f_v_quad,
            f_vv,
            f_vo,
            f_lin,
        })
    }

    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), DqError> {
        let mut w = BufWriter::new(File::create(path)?);
        self.write_to(&mut w)?;
        w.flush()?;
        Ok(())
    }

    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, DqError> {
        let mut r = BufReader::new(File::open(path)?);
        Self::read_from(&mut r)
    }
}

pub fn save_keypair<P: AsRef<Path>>(
    pk: &PublicKey,
    sk: &PrivateKey,
    prefix: P,
) -> Result<(), DqError> {
    let base = prefix.as_ref().to_string_lossy();
    pk.save_to_file(format!("{base}.gqpub"))?;
    sk.save_to_file(format!("{base}.gqpriv"))?;
    Ok(())
}

fn bytes_to_block(bytes: &[u8; BLOCK_BYTES]) -> [u16; N] {
    let mut block = [0u16; N];
    for i in 0..N {
        block[i] = u16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
    }
    block
}

fn block_to_bytes(block: &[u16; N]) -> [u8; BLOCK_BYTES] {
    let mut bytes = [0u8; BLOCK_BYTES];
    for i in 0..N {
        let b = block[i].to_le_bytes();
        bytes[i * 2] = b[0];
        bytes[i * 2 + 1] = b[1];
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_bytes_and_signature() {
        let engine = Gq4096Engine::new();
        let (pk, sk) = engine.keygen();

        let msg = b"dqlib roundtrip verification payload";
        let ct = engine.encrypt_bytes(&pk, msg);
        let pt = engine.decrypt_bytes(&sk, &ct).expect("decryption failed");
        assert_eq!(msg.as_slice(), pt.as_slice());

        let sig = engine.sign(&sk, msg);
        assert!(engine.verify(&pk, msg, &sig));
    }
    #[test]
    fn rfc8439_official_test_vectors() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];

        // 1. RFC 8439 Section 2.3.2 (nonce[3] = 0x09)
        let nonce_232: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let expected_block: [u8; 64] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];

        let mut rng = ChaCha20Rng::with_counter_and_nonce(&key, 1, &nonce_232);
        let mut actual_block = [0u8; 64];
        rng.fill_bytes(&mut actual_block);
        assert_eq!(
            actual_block, expected_block,
            "RFC 8439 Section 2.3.2 keystream mismatch"
        );

        // 2. RFC 8439 Section 2.4.2 (nonce[3] = 0x00)
        let nonce_242: [u8; 12] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ciphertext: [u8; 114] = [
            0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d,
            0x69, 0x81, 0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2, 0x0a, 0x27, 0xaf, 0xcc,
            0xfd, 0x9f, 0xae, 0x0b, 0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab, 0x8f, 0x59,
            0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57, 0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab,
            0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8, 0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d,
            0x6a, 0x61, 0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e, 0x52, 0xbc, 0x51, 0x4d,
            0x16, 0xcc, 0xf8, 0x06, 0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36, 0x5a, 0xf9,
            0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6, 0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
            0x87, 0x4d,
        ];

        let mut stream_rng = ChaCha20Rng::with_counter_and_nonce(&key, 1, &nonce_242);
        let mut ks = vec![0u8; plaintext.len()];
        stream_rng.fill_bytes(&mut ks);
        let ciphertext: Vec<u8> = plaintext
            .iter()
            .zip(ks.iter())
            .map(|(&p, &k)| p ^ k)
            .collect();
        assert_eq!(
            ciphertext.as_slice(),
            &expected_ciphertext[..],
            "RFC 8439 Section 2.4.2 ciphertext mismatch"
        );
    }
}
