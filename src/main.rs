use dqlib::{Gq4096Engine, PrivateKey, PublicKey, SIGNATURE_BYTES};
use std::convert::TryInto;
use std::env;
use std::fs;
use std::process;
use std::time::Instant;

fn print_usage(bin: &str) {
    eprintln!(
        "GQ-4096 v2.2 (dqlib) — Post-Quantum 4096-bit UOV(176:80) Cryptosystem & Signature CLI"
    );
    eprintln!("Usage:");
    eprintln!(
        "  {bin} keygen  <prefix>                        Generate <prefix>.gqpub & <prefix>.gqpriv"
    );
    eprintln!(
        "  {bin} encrypt <pub_key> <in_file> <out_file>  Encrypt arbitrary file with IND-CCA2 MAC"
    );
    eprintln!("  {bin} decrypt <priv_key> <in_file> <out_file> Decrypt and authenticate file");
    eprintln!("  {bin} sign    <priv_key> <file> <sig_file>    Sign file (528-byte .gqsig)");
    eprintln!("  {bin} verify  <pub_key> <file> <sig_file>     Verify file signature");
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("[!] Error: {msg}");
    process::exit(1);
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
            pk.save_to_file(&pub_path).unwrap_or_else(|e| die(e));
            sk.save_to_file(&priv_path).unwrap_or_else(|e| die(e));

            let pub_mb = fs::metadata(&pub_path)
                .map(|m| m.len() as f64 / 1_048_576.0)
                .unwrap_or(0.0);
            let priv_mb = fs::metadata(&priv_path)
                .map(|m| m.len() as f64 / 1_048_576.0)
                .unwrap_or(0.0);
            println!(
                "[+] Generated 4096-bit UOV(176:80) keypair in {:?}",
                t0.elapsed()
            );
            println!("    Public key : {pub_path} ({pub_mb:.2} MB)");
            println!("    Private key: {priv_path} ({priv_mb:.2} MB)");
        }
        "encrypt" => {
            if args.len() != 5 {
                print_usage(&args[0]);
                process::exit(1);
            }
            let pk = PublicKey::load_from_file(&args[2]).unwrap_or_else(|e| die(e));
            let plaintext = fs::read(&args[3]).unwrap_or_else(|e| die(format!("{}: {e}", args[3])));
            let t0 = Instant::now();
            let ciphertext = engine.encrypt_bytes(&pk, &plaintext);
            fs::write(&args[4], &ciphertext).unwrap_or_else(|e| die(e));
            let blocks = (ciphertext.len() - 16) / 512;
            println!(
                "[+] Encrypted {} bytes into {} block(s) in {:?}",
                plaintext.len(),
                blocks,
                t0.elapsed()
            );
        }
        "decrypt" => {
            if args.len() != 5 {
                print_usage(&args[0]);
                process::exit(1);
            }
            let sk = PrivateKey::load_from_file(&args[2]).unwrap_or_else(|e| die(e));
            let ciphertext =
                fs::read(&args[3]).unwrap_or_else(|e| die(format!("{}: {e}", args[3])));
            let t0 = Instant::now();
            let plaintext = engine
                .decrypt_bytes(&sk, &ciphertext)
                .unwrap_or_else(|e| die(e));
            fs::write(&args[4], &plaintext).unwrap_or_else(|e| die(e));
            let blocks = (ciphertext.len() - 16) / 512;
            println!(
                "[+] Authenticated & decrypted {} bytes ({} blocks) in {:?}",
                plaintext.len(),
                blocks,
                t0.elapsed()
            );
        }
        "sign" => {
            if args.len() != 5 {
                print_usage(&args[0]);
                process::exit(1);
            }
            let sk = PrivateKey::load_from_file(&args[2]).unwrap_or_else(|e| die(e));
            let data = fs::read(&args[3]).unwrap_or_else(|e| die(format!("{}: {e}", args[3])));
            let t0 = Instant::now();
            let sig = engine.sign(&sk, &data);
            fs::write(&args[4], sig).unwrap_or_else(|e| die(e));
            println!(
                "[+] Signed {} bytes -> {} ({SIGNATURE_BYTES} bytes) in {:?}",
                data.len(),
                args[4],
                t0.elapsed()
            );
        }
        "verify" => {
            if args.len() != 5 {
                print_usage(&args[0]);
                process::exit(1);
            }
            let pk = PublicKey::load_from_file(&args[2]).unwrap_or_else(|e| die(e));
            let data = fs::read(&args[3]).unwrap_or_else(|e| die(format!("{}: {e}", args[3])));
            let sig_vec = fs::read(&args[4]).unwrap_or_else(|e| die(format!("{}: {e}", args[4])));
            let sig: [u8; SIGNATURE_BYTES] = sig_vec.try_into().unwrap_or_else(|_| {
                die(format!(
                    "Invalid signature size (expected {SIGNATURE_BYTES} bytes)"
                ))
            });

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
