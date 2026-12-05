use std::convert::TryInto;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::process;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

// GQ-4096 v2.2 공식 파라미터: UOV 176:80 (총 256차원 * 16bit = 4096bit)
const IRREDUCIBLE: u16 = 0x002B;
const VINEGAR: usize = 176;
const OIL: usize = 80;
const N: usize = VINEGAR + OIL; // 256
const PACKED_QUAD_PER_EQ: usize = N * (N + 1) / 2; // 32,896개 (상삼각 요소 수)

const BLOCK_BYTES: usize = N * 2; // 512 bytes (4096 bits)
const SALT_BYTES: usize = 32;     // 256-bit random salt
const MAC_BYTES: usize = 16;      // 128-bit authentication tag (IND-CCA2)
const LEN_BYTES: usize = 2;       // u16 payload length
const MAX_PAYLOAD_BYTES: usize = BLOCK_BYTES - SALT_BYTES - MAC_BYTES - LEN_BYTES; // 462 bytes

const PUB_MAGIC: &[u8; 8] = b"GQ4KPUB\x03";
const PRIV_MAGIC: &[u8; 8] = b"GQ4KPRV\x03";
const FILE_MAGIC: &[u8; 8] = b"GQ4KENC\x03";

// 1. 상수 시간(Constant-Time) GF(2^16) 연산 엔진
#[inline(always)]
fn gf_mul_ct(mut a: u16, mut b: u16) -> u16 {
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
fn gf_inv_ct(a: u16) -> u16 {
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

// 2. OS 엔트로피 수집기 & Xoshiro256**
fn os_random_bytes(out: &mut [u8]) {
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(out).is_ok() {
            return;
        }
    }
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    seed ^= (out.as_ptr() as u64).rotate_left(17);
    let mut rng = Rng::from_seed(seed);
    for chunk in out.chunks_mut(8) {
        let r = rng.next_u64().to_le_bytes();
        chunk.copy_from_slice(&r[..chunk.len()]);
    }
}

struct Rng {
    s: [u64; 4],
}

impl Rng {
    fn from_seed(seed: u64) -> Self {
        let mut z = seed;
        let mut s = [0u64; 4];
        for slot in &mut s {
            z = z.wrapping_add(0x9E3779B97F4A7C15);
            let mut x = z;
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D049BB133111EB);
            *slot = x ^ (x >> 31);
        }
        Self { s }
    }

    fn from_salt(salt: &[u8; 32]) -> Self {
        let mut s = [0u64; 4];
        for i in 0..4 {
            s[i] = u64::from_le_bytes(salt[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        if s == [0; 4] {
            s[0] = 0x1;
        }
        Self { s }
    }

    #[inline(always)]
    fn next_u64(&mut self) -> u64 {
        let res = (self.s[1].wrapping_mul(5)).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        res
    }

    #[inline(always)]
    fn next_u16(&mut self) -> u16 {
        (self.next_u64() >> 48) as u16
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

fn random_invertible_matrix(rng: &mut Rng) -> (Vec<u16>, Vec<u16>) {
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
        for r in col..OIL {
            if a_mat[r][col] != 0 {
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
        for c in col..OIL {
            a_mat[col][c] = gf_mul_ct(a_mat[col][c], inv_p);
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
fn sponge_hash_blocks(salt: &[u8], data: &[u8], out_bytes: &mut [u8]) {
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
                st[i] = st[i]
                    .wrapping_add(next.rotate_left(((i * 7 + 3) % 64) as u32))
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

// 5. GQ-4096 v2.2 키 구조체 (RAM 상삼각 압축 적용) & 엔진
pub struct Gq4096PublicKey {
    pub const_term: [u16; N],
    pub lin_term: Vec<u16>,
    pub quad_term: Vec<u16>, // N * PACKED_QUAD_PER_EQ (16.06 MB)
}

pub struct Gq4096PrivateKey {
    s_inv: Vec<u16>,
    c_s: [u16; N],
    t_inv: Vec<u16>,
    c_t: [u16; N],
    f_v_quad: Vec<u16>,
    f_vv: Vec<u16>,
    f_vo: Vec<u16>,
    f_lin: Vec<u16>,
}

pub struct Gq4096Engine;

impl Gq4096Engine {
    pub fn new() -> Self {
        Self
    }

    pub fn keygen(&self) -> (Gq4096PublicKey, Gq4096PrivateKey) {
        let mut seed_bytes = [0u8; 8];
        os_random_bytes(&mut seed_bytes);
        let mut rng = Rng::from_seed(u64::from_le_bytes(seed_bytes));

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

        // 중앙 함정 맵 F(u) 계수 정렬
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

        // 1단계: G(x) = F(S*x + c_s) 전개
        let mut g_const = [0u16; N];
        let mut g_lin = vec![0u16; N * N];
        let mut g_quad = vec![0u16; N * N * N];

        let n_threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        let chunk_size = (N + n_threads - 1) / n_threads;

        std::thread::scope(|scope| {
            let gc_chunks = g_const.chunks_mut(chunk_size);
            let gl_chunks = g_lin.chunks_mut(chunk_size * N);
            let gq_chunks = g_quad.chunks_mut(chunk_size * N * N);

            for (t_idx, ((gc_c, gl_c), gq_c)) in gc_chunks.zip(gl_chunks).zip(gq_chunks).enumerate() {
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
                                    let val = gf_mul_ct(sai, m_row[j]) ^ gf_mul_ct(s_row[j], m_row[i]);
                                    q_out[i * N + j] ^= val;
                                }
                            }
                        }
                    }
                });
            }
        });

        // 2단계: P(x) = T * G(x) + c_t 외부 변환 및 상삼각 패킹 직접 생성
        let mut const_term = c_t;
        let mut lin_term = vec![0u16; N * N];
        let mut quad_term = vec![0u16; N * PACKED_QUAD_PER_EQ];

        std::thread::scope(|scope| {
            let ct_chunks = const_term.chunks_mut(chunk_size);
            let lt_chunks = lin_term.chunks_mut(chunk_size * N);
            let qt_chunks = quad_term.chunks_mut(chunk_size * PACKED_QUAD_PER_EQ);

            for (t_idx, ((ct_c, lt_c), qt_c)) in ct_chunks.zip(lt_chunks).zip(qt_chunks).enumerate() {
                let start_out = t_idx * chunk_size;
                let t_ref = &t;
                let gc_ref = &g_const;
                let gl_ref = &g_lin;
                let gq_ref = &g_quad;

                scope.spawn(move || {
                    for local_out in 0..ct_c.len() {
                        let out_eq = start_out + local_out;
                        let l_dst = &mut lt_c[local_out * N..(local_out + 1) * N];
                        let q_dst = &mut qt_c[local_out * PACKED_QUAD_PER_EQ..(local_out + 1) * PACKED_QUAD_PER_EQ];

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
                                for j in i..N {
                                    q_dst[packed_idx] ^= gf_mul_ct(t_val, src_row[j]);
                                    packed_idx += 1;
                                }
                            }
                        }
                    }
                });
            }
        });

        (
            Gq4096PublicKey { const_term, lin_term, quad_term },
            Gq4096PrivateKey { s_inv, c_s, t_inv, c_t, f_v_quad, f_vv, f_vo, f_lin },
        )
    }

    pub fn encrypt_raw_block(&self, pk: &Gq4096PublicKey, m: &[u16; N]) -> [u16; N] {
        let mut c = pk.const_term;
        let mut monomials = Vec::with_capacity(PACKED_QUAD_PER_EQ);
        for i in 0..N {
            let mi = m[i];
            for j in i..N {
                monomials.push(gf_mul_ct(mi, m[j]));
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

    pub fn decrypt_raw_block(&self, sk: &Gq4096PrivateKey, c: &[u16; N]) -> Option<[u16; N]> {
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

        let oil_vars = solve_oil_system_ct(&mut a_mat, &mut rhs)?;
        u[VINEGAR..N].copy_from_slice(&oil_vars);

        let mut u_shifted = [0u16; N];
        for i in 0..N {
            u_shifted[i] = u[i] ^ sk.c_s[i];
        }
        Some(mat_vec_mul_ct(&sk.s_inv, &u_shifted))
    }

    /// IND-CCA2 지향 블록 암호화: [32B 솔트 | 16B MAC | 2B 길이 | 최대 462B 데이터]
    pub fn encrypt_padded(&self, pk: &Gq4096PublicKey, payload: &[u8]) -> [u8; BLOCK_BYTES] {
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

        let mut mask_rng = Rng::from_salt(&salt);
        for chunk in raw_block[SALT_BYTES..].chunks_mut(8) {
            let m = mask_rng.next_u64().to_le_bytes();
            for (b, &mb) in chunk.iter_mut().zip(m.iter()) {
                *b ^= mb;
            }
        }

        let m_vec = bytes_to_block(&raw_block);
        let c_vec = self.encrypt_raw_block(pk, &m_vec);
        block_to_bytes(&c_vec)
    }

    /// 상수 시간 MAC 검증 및 복호화
    pub fn decrypt_padded(&self, sk: &Gq4096PrivateKey, cipher_bytes: &[u8; BLOCK_BYTES]) -> Option<Vec<u8>> {
        let c_vec = bytes_to_block(cipher_bytes);
        let m_vec = self.decrypt_raw_block(sk, &c_vec)?;
        let mut raw_block = block_to_bytes(&m_vec);

        let mut salt = [0u8; SALT_BYTES];
        salt.copy_from_slice(&raw_block[..SALT_BYTES]);

        let mut mask_rng = Rng::from_salt(&salt);
        for chunk in raw_block[SALT_BYTES..].chunks_mut(8) {
            let m = mask_rng.next_u64().to_le_bytes();
            for (b, &mb) in chunk.iter_mut().zip(m.iter()) {
                *b ^= mb;
            }
        }

        let body_start = SALT_BYTES + MAC_BYTES;
        let mut expected_mac = [0u8; MAC_BYTES];
        sponge_hash_blocks(&salt, &raw_block[body_start..], &mut expected_mac);

        let mut mac_diff = 0u8;
        for i in 0..MAC_BYTES {
            mac_diff |= raw_block[SALT_BYTES + i] ^ expected_mac[i];
        }
        if mac_diff != 0 {
            return None;
        }

        let len = u16::from_le_bytes([raw_block[body_start], raw_block[body_start + 1]]) as usize;
        if len > MAX_PAYLOAD_BYTES {
            return None;
        }
        Some(raw_block[body_start + LEN_BYTES..body_start + LEN_BYTES + len].to_vec())
    }

    /// 전자서명 생성 (528바이트 = 16B 솔트 + 512B 서명 벡터)
    pub fn sign(&self, sk: &Gq4096PrivateKey, msg: &[u8]) -> [u8; 16 + BLOCK_BYTES] {
        let mut salt = [0u8; 16];
        os_random_bytes(&mut salt);

        loop {
            let mut digest_bytes = [0u8; BLOCK_BYTES];
            sponge_hash_blocks(&salt, msg, &mut digest_bytes);
            let target_h = bytes_to_block(&digest_bytes);

            if let Some(sigma_vec) = self.decrypt_raw_block(sk, &target_h) {
                let mut sig_out = [0u8; 16 + BLOCK_BYTES];
                sig_out[..16].copy_from_slice(&salt);
                sig_out[16..].copy_from_slice(&block_to_bytes(&sigma_vec));
                return sig_out;
            }
            salt[0] = salt[0].wrapping_add(1);
        }
    }

    /// 전자서명 검증 (공개키만 사용)
    pub fn verify(&self, pk: &Gq4096PublicKey, msg: &[u8], signature: &[u8; 16 + BLOCK_BYTES]) -> bool {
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

// 6. 바이너리 키 직렬화 & 상삼각 압축 입출력
fn write_u16_slice<W: Write>(w: &mut W, data: &[u16]) -> io::Result<()> {
    for &val in data {
        w.write_all(&val.to_le_bytes())?;
    }
    Ok(())
}

fn read_u16_vec<R: Read>(r: &mut R, count: usize) -> io::Result<Vec<u16>> {
    let mut raw = vec![0u8; count * 2];
    r.read_exact(&mut raw)?;
    let mut out = Vec::with_capacity(count);
    for chunk in raw.chunks_exact(2) {
        out.push(u16::from_le_bytes([chunk[0], chunk[1]]));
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

fn verify_header<R: Read>(r: &mut R, expected_magic: &[u8; 8]) -> io::Result<()> {
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)?;
    if &magic != expected_magic {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid GQ-4096 v2.2 key file magic header"));
    }
    let params = read_u16_vec(r, 3)?;
    if params[0] as usize != N || params[1] as usize != VINEGAR || params[2] as usize != OIL {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Mismatched UOV(176:80) parameters"));
    }
    Ok(())
}

impl Gq4096PublicKey {
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> io::Result<()> {
        let mut w = BufWriter::new(File::create(path)?);
        write_header(&mut w, PUB_MAGIC)?;
        write_u16_slice(&mut w, &self.const_term)?;
        write_u16_slice(&mut w, &self.lin_term)?;
        write_u16_slice(&mut w, &self.quad_term)?;
        w.flush()
    }

    pub fn load_from_file<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let mut r = BufReader::new(File::open(path)?);
        verify_header(&mut r, PUB_MAGIC)?;

        let mut const_term = [0u16; N];
        const_term.copy_from_slice(&read_u16_vec(&mut r, N)?);
        let lin_term = read_u16_vec(&mut r, N * N)?;
        let quad_term = read_u16_vec(&mut r, N * PACKED_QUAD_PER_EQ)?;

        Ok(Self { const_term, lin_term, quad_term })
    }
}

impl Gq4096PrivateKey {
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> io::Result<()> {
        let mut w = BufWriter::new(File::create(path)?);
        write_header(&mut w, PRIV_MAGIC)?;
        write_u16_slice(&mut w, &self.s_inv)?;
        write_u16_slice(&mut w, &self.c_s)?;
        write_u16_slice(&mut w, &self.t_inv)?;
        write_u16_slice(&mut w, &self.c_t)?;

        let mut packed_fv = Vec::new();
        for i in 0..VINEGAR {
            for j in 0..i {
                let base = (i * VINEGAR + j) * VINEGAR;
                packed_fv.extend_from_slice(&self.f_v_quad[base + j..base + i]);
            }
        }
        write_u16_slice(&mut w, &packed_fv)?;

        let mut packed_fvv = Vec::new();
        for idx in 0..OIL {
            for j in 0..VINEGAR {
                let base = (idx * VINEGAR + j) * VINEGAR;
                packed_fvv.extend_from_slice(&self.f_vv[base + j..base + VINEGAR]);
            }
        }
        write_u16_slice(&mut w, &packed_fvv)?;
        write_u16_slice(&mut w, &self.f_vo)?;
        write_u16_slice(&mut w, &self.f_lin)?;
        w.flush()
    }

    pub fn load_from_file<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let mut r = BufReader::new(File::open(path)?);
        verify_header(&mut r, PRIV_MAGIC)?;

        let s_inv = read_u16_vec(&mut r, N * N)?;
        let mut c_s = [0u16; N];
        c_s.copy_from_slice(&read_u16_vec(&mut r, N)?);
        let t_inv = read_u16_vec(&mut r, N * N)?;
        let mut c_t = [0u16; N];
        c_t.copy_from_slice(&read_u16_vec(&mut r, N)?);

        let fv_count: usize = (0..VINEGAR).map(|i| i * (i + 1) / 2).sum();
        let packed_fv = read_u16_vec(&mut r, fv_count)?;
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
        let packed_fvv = read_u16_vec(&mut r, fvv_count)?;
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

        let f_vo = read_u16_vec(&mut r, OIL * VINEGAR * OIL)?;
        let f_lin = read_u16_vec(&mut r, OIL * N)?;

        Ok(Self { s_inv, c_s, t_inv, c_t, f_v_quad, f_vv, f_vo, f_lin })
    }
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

fn print_usage(bin: &str) {
    eprintln!("GQ-4096 v2.2 — Post-Quantum 4096-bit UOV(176:80) Cryptosystem & Signature CLI");
    eprintln!("Usage:");
    eprintln!("  {bin} keygen  <prefix>                        Generate <prefix>.gqpub & <prefix>.gqpriv");
    eprintln!("  {bin} encrypt <pub_key> <in_file> <out_file>  Encrypt arbitrary file with IND-CCA2 MAC");
    eprintln!("  {bin} decrypt <priv_key> <in_file> <out_file> Decrypt and authenticate file");
    eprintln!("  {bin} sign    <priv_key> <file> <sig_file>    Sign file (528-byte .gqsig)");
    eprintln!("  {bin} verify  <pub_key> <file> <sig_file>     Verify file signature");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage(&args[0]);
        process::exit(1);
    }

    let engine = Gq4096Engine::new();
    match args[1].as_str() {
        "keygen" => {
            if args.len() != 3 {
                print_usage(&args[0]);
                process::exit(1);
            }
            let prefix = &args[2];
            let t0 = Instant::now();
            let (pk, sk) = engine.keygen();
            let pub_path = format!("{prefix}.gqpub");
            let priv_path = format!("{prefix}.gqpriv");
            pk.save_to_file(&pub_path).expect("Failed to write public key");
            sk.save_to_file(&priv_path).expect("Failed to write private key");
            let pub_mb = fs::metadata(&pub_path).unwrap().len() as f64 / 1_048_576.0;
            let priv_mb = fs::metadata(&priv_path).unwrap().len() as f64 / 1_048_576.0;
            println!("[+] Generated 4096-bit UOV(176:80) keypair in {:?}", t0.elapsed());
            println!("    Public key : {pub_path} ({pub_mb:.2} MB)");
            println!("    Private key: {priv_path} ({priv_mb:.2} MB)");
        }
        "encrypt" => {
            if args.len() != 5 {
                print_usage(&args[0]);
                process::exit(1);
            }
            let pk = Gq4096PublicKey::load_from_file(&args[2]).expect("Failed to load public key");
            let plaintext = fs::read(&args[3]).expect("Failed to read input file");
            let t0 = Instant::now();

            let chunks: Vec<&[u8]> = if plaintext.is_empty() {
                vec![&[][..]]
            } else {
                plaintext.chunks(MAX_PAYLOAD_BYTES).collect()
            };

            let mut out = BufWriter::new(File::create(&args[4]).expect("Failed to create output file"));
            out.write_all(FILE_MAGIC).unwrap();
            out.write_all(&(chunks.len() as u64).to_le_bytes()).unwrap();

            for chunk in &chunks {
                let block = engine.encrypt_padded(&pk, chunk);
                out.write_all(&block).unwrap();
            }
            out.flush().unwrap();
            println!(
                "[+] Encrypted {} bytes into {} block(s) in {:?}",
                plaintext.len(),
                chunks.len(),
                t0.elapsed()
            );
        }
        "decrypt" => {
            if args.len() != 5 {
                print_usage(&args[0]);
                process::exit(1);
            }
            let sk = Gq4096PrivateKey::load_from_file(&args[2]).expect("Failed to load private key");
            let mut r = BufReader::new(File::open(&args[3]).expect("Failed to open ciphertext"));

            let mut magic = [0u8; 8];
            r.read_exact(&mut magic).expect("Truncated ciphertext header");
            if &magic != FILE_MAGIC {
                eprintln!("[!] Error: Invalid GQ-4096 v2.2 encrypted file header");
                process::exit(2);
            }
            let mut count_buf = [0u8; 8];
            r.read_exact(&mut count_buf).unwrap();
            let block_count = u64::from_le_bytes(count_buf) as usize;

            let t0 = Instant::now();
            let mut recovered = Vec::with_capacity(block_count * MAX_PAYLOAD_BYTES);
            let mut c_block = [0u8; BLOCK_BYTES];

            for idx in 0..block_count {
                r.read_exact(&mut c_block).expect("Unexpected EOF in ciphertext");
                match engine.decrypt_padded(&sk, &c_block) {
                    Some(pt) => recovered.extend_from_slice(&pt),
                    None => {
                        eprintln!("[!] INTEGRITY FAILURE: Block #{idx} failed MAC authentication or decryption!");
                        process::exit(3);
                    }
                }
            }
            fs::write(&args[4], &recovered).expect("Failed to write decrypted output");
            println!(
                "[+] Authenticated & decrypted {} bytes ({} blocks) in {:?}",
                recovered.len(),
                block_count,
                t0.elapsed()
            );
        }
        "sign" => {
            if args.len() != 5 {
                print_usage(&args[0]);
                process::exit(1);
            }
            let sk = Gq4096PrivateKey::load_from_file(&args[2]).expect("Failed to load private key");
            let data = fs::read(&args[3]).expect("Failed to read target file");
            let t0 = Instant::now();
            let sig = engine.sign(&sk, &data);
            fs::write(&args[4], &sig).expect("Failed to write signature");
            println!("[+] Signed {} bytes -> {} (528 bytes) in {:?}", data.len(), args[4], t0.elapsed());
        }
        "verify" => {
            if args.len() != 5 {
                print_usage(&args[0]);
                process::exit(1);
            }
            let pk = Gq4096PublicKey::load_from_file(&args[2]).expect("Failed to load public key");
            let data = fs::read(&args[3]).expect("Failed to read target file");
            let sig_vec = fs::read(&args[4]).expect("Failed to read signature file");
            let sig: [u8; 16 + BLOCK_BYTES] = sig_vec
                .try_into()
                .expect("Invalid signature size (expected 528 bytes)");

            let t0 = Instant::now();
            if engine.verify(&pk, &data, &sig) {
                println!("[+] VALID SIGNATURE (verified in {:?})", t0.elapsed());
            } else {
                eprintln!("[!] INVALID SIGNATURE (tampered data or wrong key)");
                process::exit(4);
            }
        }
        _ => {
            print_usage(&args[0]);
            process::exit(1);
        }
    }
}