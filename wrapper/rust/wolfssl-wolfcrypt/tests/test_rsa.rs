#![cfg(rsa)]

mod common;

/* Every test below other than test_rsa_generate() loads a key from a file and
 * runs a private key operation, both of which the RSA "only" build options
 * take away. */
#[cfg(any(all(random, rsa_private, rsa_sign),
          all(sha256, random, rsa_oaep, rsa_private),
          all(rsa_direct, rsa_private)))]
use std::fs;
#[cfg(any(all(random, rsa_private, rsa_sign),
          all(sha256, random, rsa_oaep, rsa_private)))]
use std::rc::Rc;
#[cfg(any(rsa_keygen,
          all(random, rsa_private, rsa_sign),
          all(sha256, random, rsa_oaep, rsa_private),
          all(rsa_direct, rsa_private)))]
use wolfssl_wolfcrypt::random::RNG;
#[cfg(any(rsa_keygen,
          all(random, rsa_private, rsa_sign),
          all(sha256, random, rsa_oaep, rsa_private),
          all(rsa_direct, rsa_private)))]
use wolfssl_wolfcrypt::rsa::*;

#[test]
#[cfg(all(random, rsa_keygen, rsa_sign))]
fn test_rsa_generate() {
    common::setup();

    let rng = RNG::new().expect("Error creating RNG");
    let mut rsa = RSA::generate(2048, 65537, &rng).expect("Error with generate()");
    #[cfg(rsa_key_check)]
    rsa.check().expect("Error with check()");

    let encrypt_size = rsa.get_encrypt_size().expect("Error with get_encrypt_size()");
    assert_eq!(encrypt_size, 256);

    let mut e: [u8; 256] = [0; 256];
    let mut e_size: u32 = 0;
    let mut n: [u8; 256] = [0; 256];
    let mut n_size: u32 = 0;
    let mut d: [u8; 256] = [0; 256];
    let mut d_size: u32 = 0;
    let mut p: [u8; 256] = [0; 256];
    let mut p_size: u32 = 0;
    let mut q: [u8; 256] = [0; 256];
    let mut q_size: u32 = 0;
    rsa.export_key(&mut e, &mut e_size, &mut n, &mut n_size,
        &mut d, &mut d_size, &mut p, &mut p_size, &mut q, &mut q_size).expect("Error with export_key()");
    assert_ne!(e, [0; 256]);
    assert!(e_size > 0);
    assert_ne!(n, [0; 256]);
    assert!(n_size > 0);
    assert_ne!(d, [0; 256]);
    assert!(d_size > 0);
    assert_ne!(p, [0; 256]);
    assert!(p_size > 0);
    assert_ne!(q, [0; 256]);
    assert!(q_size > 0);

    let mut e: [u8; 256] = [0; 256];
    let mut e_size: u32 = 0;
    let mut n: [u8; 256] = [0; 256];
    let mut n_size: u32 = 0;
    rsa.export_public_key(&mut e, &mut e_size, &mut n, &mut n_size).expect("Error with export_public_key()");
    assert_ne!(e, [0; 256]);
    assert!(e_size > 0);
    assert_ne!(n, [0; 256]);
    assert!(n_size > 0);
}

#[test]
#[cfg(all(random, rsa_private, rsa_sign))]
fn test_rsa_encrypt_decrypt() {
    let rng = Rc::new(RNG::new().expect("Error creating RNG"));
    let key_path = "../../../certs/client-keyPub.der";
    let der: Vec<u8> = fs::read(key_path).expect("Error reading key file");
    let mut rsa = RSA::new_public_from_der(&der).expect("Error with new_public_from_der()");
    rsa.set_shared_rng(Rc::clone(&rng)).expect("Error with set_shared_rng()");
    let plain: &[u8] = b"Test message";
    let mut enc: [u8; 512] = [0; 512];
    let enc_len = rsa.public_encrypt(plain, &mut enc, &rng).expect("Error with public_encrypt()");
    assert!(enc_len > 0 && enc_len <= 512);

    let key_path = "../../../certs/client-key.der";
    let der: Vec<u8> = fs::read(key_path).expect("Error reading key file");
    let mut rsa = RSA::new_from_der(&der).expect("Error with new_from_der()");
    rsa.set_shared_rng(Rc::clone(&rng)).expect("Error with set_shared_rng()");
    let mut plain_out: [u8; 512] = [0; 512];
    let dec_len = rsa.private_decrypt(&enc[0..enc_len], &mut plain_out).expect("Error with private_decrypt()");
    assert!(dec_len as usize == plain.len());
    assert_eq!(plain_out[0..dec_len], *plain);
}

#[test]
#[cfg(all(sha256, random, rsa_pss, rsa_const_api, rsa_private, rsa_sign))]
fn test_rsa_pss() {
    let rng = Rc::new(RNG::new().expect("Error creating RNG"));

    let key_path = "../../../certs/client-key.der";
    let der: Vec<u8> = fs::read(key_path).expect("Error reading key file");
    let mut rsa = RSA::new_from_der(&der).expect("Error with new_from_der()");
    let msg: &[u8] = b"This is the string to be signed!";
    let mut signature: [u8; 512] = [0; 512];
    let sig_len = rsa.pss_sign(msg, &mut signature, RSA::HASH_TYPE_SHA256, RSA::MGF1SHA256, &rng).expect("Error with pss_sign()");
    assert!(sig_len > 0 && sig_len <= 512);

    let key_path = "../../../certs/client-keyPub.der";
    let der: Vec<u8> = fs::read(key_path).expect("Error reading key file");
    let mut rsa = RSA::new_public_from_der(&der).expect("Error with new_public_from_der()");
    rsa.set_shared_rng(Rc::clone(&rng)).expect("Error with set_shared_rng()");
    let signature = &signature[0..sig_len];
    let mut verify_out: [u8; 512] = [0; 512];
    let verify_out_size = rsa.pss_verify(signature, &mut verify_out, RSA::HASH_TYPE_SHA256, RSA::MGF1SHA256).expect("Error with pss_verify()");
    let verify_out = &verify_out[0..verify_out_size];
    rsa.pss_check_padding(msg, verify_out, RSA::HASH_TYPE_SHA256).expect("Error with pss_check_padding()");

    let mut verify_out: [u8; 512] = [0; 512];
    rsa.pss_verify_check(signature, &mut verify_out, msg, RSA::HASH_TYPE_SHA256, RSA::MGF1SHA256).expect("Error with pss_verify_check()");
}

#[test]
#[cfg(all(random, rsa_direct, rsa_const_api, rsa_private))]
fn test_rsa_direct() {
    let rng = RNG::new().expect("Error creating RNG");

    let key_path = "../../../certs/client-key.der";
    let der: Vec<u8> = fs::read(key_path).expect("Error reading key file");
    let mut rsa = RSA::new_from_der(&der).expect("Error with new_from_der()");
    let msg = b"A rsa_direct() test input string";
    let mut plain = [0u8; 256];
    plain[..msg.len()].copy_from_slice(msg);
    let mut enc = [0u8; 256];
    let enc_len = rsa.rsa_direct(&plain, &mut enc, RSA::PRIVATE_ENCRYPT, &rng).expect("Error with rsa_direct()");
    assert_eq!(enc_len, 256);
    let mut plain_out = [0u8; 256];
    let dec_len = rsa.rsa_direct(&enc, &mut plain_out, RSA::PUBLIC_DECRYPT, &rng).expect("Error with rsa_direct()");
    assert_eq!(dec_len, 256);
    assert_eq!(plain_out, plain);
}

#[test]
#[cfg(all(sha256, random, rsa_oaep, rsa_private))]
fn test_rsa_oaep() {
    common::setup();

    let rng = Rc::new(RNG::new().expect("Error creating RNG"));

    let key_path = "../../../certs/client-keyPub.der";
    let der: Vec<u8> = fs::read(key_path).expect("Error reading key file");
    let mut rsa = RSA::new_public_from_der(&der).expect("Error with new_public_from_der()");
    rsa.set_shared_rng(Rc::clone(&rng)).expect("Error with set_shared_rng()");
    let plain: &[u8] = b"OAEP plain text test message";
    let mut enc: [u8; 512] = [0; 512];
    let enc_len = rsa.public_encrypt_oaep(plain, &mut enc, RSA::HASH_TYPE_SHA256, RSA::MGF1SHA256, &rng).expect("Error with public_encrypt_oaep()");
    assert!(enc_len > 0 && enc_len <= 512);

    let key_path = "../../../certs/client-key.der";
    let der: Vec<u8> = fs::read(key_path).expect("Error reading key file");
    let mut rsa = RSA::new_from_der(&der).expect("Error with new_from_der()");
    rsa.set_shared_rng(Rc::clone(&rng)).expect("Error with set_shared_rng()");
    let mut plain_out: [u8; 512] = [0; 512];
    let dec_len = rsa.private_decrypt_oaep(&enc[0..enc_len], &mut plain_out, RSA::HASH_TYPE_SHA256, RSA::MGF1SHA256).expect("Error with private_decrypt_oaep()");
    assert_eq!(dec_len, plain.len());
    assert_eq!(plain_out[0..dec_len], *plain);

    // Tampered ciphertext should fail to decrypt.
    let mut bad = enc;
    bad[0] ^= 0xFF;
    assert!(rsa.private_decrypt_oaep(&bad[0..enc_len], &mut plain_out, RSA::HASH_TYPE_SHA256, RSA::MGF1SHA256).is_err());
}

#[test]
#[cfg(all(sha256, random, rsa_oaep, rsa_private))]
fn test_rsa_oaep_with_label() {
    common::setup();

    let rng = Rc::new(RNG::new().expect("Error creating RNG"));
    let label: &[u8] = b"a non-empty OAEP label";

    let key_path = "../../../certs/client-keyPub.der";
    let der: Vec<u8> = fs::read(key_path).expect("Error reading key file");
    let mut rsa = RSA::new_public_from_der(&der).expect("Error with new_public_from_der()");
    rsa.set_shared_rng(Rc::clone(&rng)).expect("Error with set_shared_rng()");
    let plain: &[u8] = b"OAEP with label";
    let mut enc: [u8; 512] = [0; 512];
    let enc_len = rsa.public_encrypt_oaep_ex(plain, &mut enc, RSA::HASH_TYPE_SHA256, RSA::MGF1SHA256, Some(label), &rng).expect("Error with public_encrypt_oaep_ex()");
    assert!(enc_len > 0 && enc_len <= 512);

    let key_path = "../../../certs/client-key.der";
    let der: Vec<u8> = fs::read(key_path).expect("Error reading key file");
    let mut rsa = RSA::new_from_der(&der).expect("Error with new_from_der()");
    rsa.set_shared_rng(Rc::clone(&rng)).expect("Error with set_shared_rng()");

    // Wrong label must fail.
    let mut plain_out: [u8; 512] = [0; 512];
    let wrong_label: &[u8] = b"wrong label";
    assert!(rsa.private_decrypt_oaep_ex(&enc[0..enc_len], &mut plain_out, RSA::HASH_TYPE_SHA256, RSA::MGF1SHA256, Some(wrong_label)).is_err());

    // Correct label succeeds.
    let dec_len = rsa.private_decrypt_oaep_ex(&enc[0..enc_len], &mut plain_out, RSA::HASH_TYPE_SHA256, RSA::MGF1SHA256, Some(label)).expect("Error with private_decrypt_oaep_ex()");
    assert_eq!(dec_len, plain.len());
    assert_eq!(plain_out[0..dec_len], *plain);
}

#[test]
#[cfg(all(random, rsa_private, rsa_sign, rsa_ssl_verify))]
fn test_rsa_ssl() {
    let rng = Rc::new(RNG::new().expect("Error creating RNG"));

    let key_path = "../../../certs/client-key.der";
    let der: Vec<u8> = fs::read(key_path).expect("Error reading key file");
    let mut rsa = RSA::new_from_der(&der).expect("Error with new_from_der()");
    let msg: &[u8] = b"This is the string to be signed!";
    let mut signature: [u8; 512] = [0; 512];
    let sig_len = rsa.ssl_sign(msg, &mut signature, &rng).expect("Error with ssl_sign()");
    assert!(sig_len > 0 && sig_len <= 512);

    let key_path = "../../../certs/client-keyPub.der";
    let der: Vec<u8> = fs::read(key_path).expect("Error reading key file");
    let mut rsa = RSA::new_public_from_der(&der).expect("Error with new_public_from_der()");
    rsa.set_shared_rng(Rc::clone(&rng)).expect("Error with set_shared_rng()");
    let signature = &signature[0..sig_len];
    let mut verify_out: [u8; 512] = [0; 512];
    let verify_out_size = rsa.ssl_verify(signature, &mut verify_out).expect("Error with ssl_verify()");
    assert!(verify_out_size > 0 && verify_out_size <= 512);
}

#[test]
#[cfg(all(sig_wrapper, sha256, random, rsa_private, rsa_sign))]
fn test_rsa_pkcs1v15_sign_verify() {
    common::setup();
    let rng = RNG::new().expect("Error creating RNG");
    let msg: &[u8] = b"This is the string to be signed!";

    // A 2048 and a 4096 bit key, so the size must be taken at run time.
    for (dir, size) in [("../../../certs", 256), ("../../../certs/4096", 512)] {
        let der = fs::read(format!("{dir}/client-key.der")).expect("Error reading key file");
        let mut rsa = RSA::new_from_der(&der).expect("Error with new_from_der()");
        let mut sig = [0u8; 512];
        let sig_len = rsa.pkcs1v15_sign(msg, &mut sig, RSA::HASH_TYPE_SHA256, &rng)
            .expect("Error with pkcs1v15_sign()");
        assert_eq!(sig_len, size);
        assert!(rsa.pkcs1v15_sign(b"", &mut sig, RSA::HASH_TYPE_SHA256, &rng).is_err());
        let sig = &sig[..sig_len];

        let der = fs::read(format!("{dir}/client-keyPub.der")).expect("Error reading key file");
        let mut rsa = RSA::new_public_from_der(&der).expect("Error with new_public_from_der()");
        rsa.pkcs1v15_verify(msg, sig, RSA::HASH_TYPE_SHA256)
            .expect("Error with pkcs1v15_verify()");
        assert!(rsa.pkcs1v15_verify(b"Some other message", sig, RSA::HASH_TYPE_SHA256).is_err());
    }

    // A signature from one key must not pass with another.
    let der = fs::read("../../../certs/client-key.der").expect("Error reading key file");
    let mut rsa = RSA::new_from_der(&der).expect("Error with new_from_der()");
    let mut sig = [0u8; 256];
    let sig_len = rsa.pkcs1v15_sign(msg, &mut sig, RSA::HASH_TYPE_SHA256, &rng)
        .expect("Error with pkcs1v15_sign()");
    let der = fs::read("../../../certs/server-keyPub.der").expect("Error reading key file");
    let mut other = RSA::new_public_from_der(&der).expect("Error with new_public_from_der()");
    assert!(other.pkcs1v15_verify(msg, &sig[..sig_len], RSA::HASH_TYPE_SHA256).is_err());
}
