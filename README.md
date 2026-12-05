# GQ-4096 (v2.2)

**Galois Quadratic Trapdoor Cryptosystem & Post-Quantum Signature Engine (4096-bit)**

초등학생이 만든 외부 의존성(Zero-Dependency) 없이 순수 Rust 표준 라이브러리만으로 바닥부터 구현한 **4096비트 다변수 이차식(Multivariate Quadratic) 비대칭 암호화 및 양자내성 전자서명 엔진**입니다. 유한체 $\mathbb{F}_{2^{16}}$ 위의 불균형 Oil-Vinegar(**UOV 176:80**) 트랩도어 구조를 기반으로 설계되었습니다.

---

## 🔬 암호학적 아키텍처

* **기저 유한체 (Base Field):** $\mathbb{F}_{2^{16}} = GF(2)[x] / (x^{16} + x^5 + x^3 + x + 1)$ (`0x1002B`)
* **상태 차원 (State Dimension):** $N = 256$개 원소 ($256 \times 16\text{bit} = \mathbf{4096\text{-bit}}$ 블록 크기)
* **트랩도어 구조:** 불균형 Oil-Vinegar (**UOV 176:80**)
  * $V = 176$개의 삼각 비선형 Vinegar 변수
  * $O = 80$개의 이중선형 Oil 변수 (Kipnis-Shamir 및 교차 공격에 대응하는 2.2배 비대칭 비율)
* **사이드채널 방어:** 룩업 테이블(`log`/`exp`)과 조건 분기를 배제한 **상수 시간(Constant-Time)** $GF(2^{16})$ 곱셈 및 페르마 소정리 기반 역원 연산 적용
* **IND-CCA2 인증 패딩:** 512바이트 블록당 `[32B OS 랜덤 솔트 | 16B 스펀지 MAC | 2B 페이로드 길이 | 최대 462B 데이터]` 구조로 암호문 변조 및 패딩 오라클 차단
* **메모리 및 포맷 압축:** 상삼각 행렬 패킹($i \le j$)을 RAM 구조체와 바이너리 직렬화(`.gqpub`)에 동시에 적용해 공개키 용량을 32.00 MB에서 **16.19 MB**로 절감

---

## ⚡ 실측 벤치마크 (Release 빌드 기준)

네이티브 CPU 최적화(`rustc --edition 2021 -C opt-level=3 -C target-cpu=native`) 환경 측정 결과입니다:

| 연산 항목 | 소요 시간 | 산출물 / 블록 크기 |
| :--- | :---: | :---: |
| **키 생성 (`UOV 176:80`)** | `~445 ms – 2.0 s` | `.gqpub`: `16.19 MB` / `.gqpriv`: `6.77 MB` |
| **블록 암호화 (`IND-CCA2`)** | `4.84 ms` | `512 bytes` (4096-bit 블록) |
| **블록 복호화 (`MAC + Solve`)** | `23.86 ms` | 블록당 최대 `462 bytes` 페이로드 복원 |
| **전자서명 생성 (`sign`)** | `25.29 ms` | `.gqsig`: `528 bytes` (`16B 솔트 + 512B 서명 벡터`) |
| **전자서명 검증 (`verify`)** | `5.27 ms` | 상수 시간 다이제스트 대조 |

### 통계적 보안 감사 (500 샘플 기준)
* **암호문 비트 분포 (Monobit Test):** `42.20% – 57.40%` (이상치: `50.00%`)
* **엄격한 눈사태 기준 (SAC):** 평문 1비트 반전 시 출력 반전율 `40.40% – 57.20%` (이상치: `50.00%`)

---

## 🛠️ 빌드 및 CLI 사용법

### 빌드
```bash
cargo build --release
# 또는 rustc 직접 컴파일:
rustc --edition 2021 -C opt-level=3 -C target-cpu=native src/main.rs -o gq4096
```
## 주요 명령어
```bash

# 1. 4096비트 UOV(176:80) 키 쌍 생성 (alice.gqpub, alice.gqpriv)
./gq4096 keygen alice

# 2. 임의 크기 파일 암호화 (멀티블록 스트리밍 + 128비트 MAC 인증)
./gq4096 encrypt alice.gqpub secret.txt secret.enc

# 3. 무결성 검증 및 복호화
./gq4096 decrypt alice.gqpriv secret.enc recovered.txt

# 4. 파일 전자서명 생성 (528바이트 .gqsig 출력)
./gq4096 sign alice.gqpriv document.pdf document.gqsig

# 5. 전자서명 유효성 검증
./gq4096 verify alice.gqpub document.pdf document.gqsig
```

## 🎯 CrackMe 챌린지 (Cryptanalysis Challenge)

이 엔진의 실제 보안 강도를 검증하기 위해 **4096비트 UOV(176:80)** 공개키와 암호화된 플래그 파일을 공개합니다. 개인키 없이 수학적 암호 해독(Kipnis-Shamir, 교차 공격, MinRank, 차분 분석 등)이나 구현상 취약점을 이용해 복호화 또는 서명 위조에 성공하신 분은 Issue나 PR로 풀이를 공유해 주세요!

* **공개키:** `challenge/blshu_challenge.gqpub` (`16.19 MB`, UOV 176:80)
* **암호문:** `challenge/flag.enc` (IND-CCA2 128-bit MAC 적용)
* **원본 서명:** `challenge/flag.gqsig` (`528 bytes`)
* **플래그 형식:** `GQ4096{...}`

> 💡 **검증 방법:** 플래그를 복원했다면 아래 명령어로 원본 서명 검증까지 통과하는지 확인할 수 있습니다.
> ```bash
> ./gq4096 verify challenge/blshu_challenge.gqpub recovered_flag.txt challenge/flag.gqsig
> ```

## ⚠️ 안내 사항 (Disclaimer)

이 프로젝트는 암호학 연구, 암호 해독(Cryptanalysis) 실습 및 교육 목적으로 설계된 실험적 구현체입니다. 공식적인 제3자 암호 감사를 거치지 않았으므로 실제 프로덕션 환경이나 민감한 통신 보안 용도로 사용하지 마세요.