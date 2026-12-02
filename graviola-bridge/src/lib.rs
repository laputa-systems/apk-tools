// SPDX-License-Identifier: GPL-2.0-only

use base64ct::{Base64, Encoding};
use graviola::{
    hashing::{
        HashOutput,
        sha1::Sha1Context,
        sha2::{Sha256Context, Sha512Context},
    },
    signing::{
        ecdsa::{P256, P384, P521, SigningKey as EcSigningKey, VerifyingKey as EcVerifyingKey},
        rsa::{SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey},
    },
};
use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
};
use zeroize::Zeroizing;

const APK_DIGEST_SHA1: u8 = 2;
const APK_DIGEST_SHA256: u8 = 3;
const APK_DIGEST_SHA512: u8 = 4;
const APK_DIGEST_SHA256_160: u8 = 5;

#[derive(Clone)]
enum Digest {
    Sha1(Sha1Context),
    Sha256(Sha256Context),
    Sha512(Sha512Context),
}

impl Digest {
    fn new(algorithm: u8) -> Option<Self> {
        match algorithm {
            APK_DIGEST_SHA1 => Some(Self::Sha1(Sha1Context::new())),
            APK_DIGEST_SHA256 | APK_DIGEST_SHA256_160 => Some(Self::Sha256(Sha256Context::new())),
            APK_DIGEST_SHA512 => Some(Self::Sha512(Sha512Context::new())),
            _ => None,
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha1(ctx) => ctx.update(bytes),
            Self::Sha256(ctx) => ctx.update(bytes),
            Self::Sha512(ctx) => ctx.update(bytes),
        }
    }

    fn finish(self, output: &mut [u8]) {
        match self {
            Self::Sha1(ctx) => output[..20].copy_from_slice(&ctx.finish()),
            Self::Sha256(ctx) => output[..32].copy_from_slice(&ctx.finish()),
            Self::Sha512(ctx) => output[..64].copy_from_slice(&ctx.finish()),
        }
    }

    fn signing_digest(&self) -> Option<HashOutput> {
        match self {
            Self::Sha1(_) => None,
            Self::Sha256(ctx) => Some(HashOutput::Sha256(ctx.clone().finish())),
            Self::Sha512(ctx) => Some(HashOutput::Sha512(ctx.clone().finish())),
        }
    }
}

enum Key {
    RsaPrivate(RsaSigningKey),
    RsaPublic(RsaVerifyingKey),
    P256Private(EcSigningKey<P256>),
    P256Public(EcVerifyingKey<P256>),
    P384Private(EcSigningKey<P384>),
    P384Public(EcVerifyingKey<P384>),
    P521Private(EcSigningKey<P521>),
    P521Public(EcVerifyingKey<P521>),
}

impl Key {
    fn from_der(bytes: &[u8], private: bool) -> Option<Self> {
        if private {
            if let Ok(key) = RsaSigningKey::from_pkcs8_der(bytes)
                .or_else(|_| RsaSigningKey::from_pkcs1_der(bytes))
            {
                return Some(Self::RsaPrivate(key));
            }
            if let Ok(key) = EcSigningKey::<P256>::from_pkcs8_der(bytes)
                .or_else(|_| EcSigningKey::<P256>::from_sec1_der(bytes))
            {
                return Some(Self::P256Private(key));
            }
            if let Ok(key) = EcSigningKey::<P384>::from_pkcs8_der(bytes)
                .or_else(|_| EcSigningKey::<P384>::from_sec1_der(bytes))
            {
                return Some(Self::P384Private(key));
            }
            EcSigningKey::<P521>::from_pkcs8_der(bytes)
                .or_else(|_| EcSigningKey::<P521>::from_sec1_der(bytes))
                .ok()
                .map(Self::P521Private)
        } else {
            if let Ok(key) = RsaVerifyingKey::from_spki_der(bytes)
                .or_else(|_| RsaVerifyingKey::from_pkcs1_der(bytes))
            {
                return Some(Self::RsaPublic(key));
            }
            if let Ok(key) = EcVerifyingKey::<P256>::from_spki_der(bytes) {
                return Some(Self::P256Public(key));
            }
            if let Ok(key) = EcVerifyingKey::<P384>::from_spki_der(bytes) {
                return Some(Self::P384Public(key));
            }
            EcVerifyingKey::<P521>::from_spki_der(bytes)
                .ok()
                .map(Self::P521Public)
        }
    }

    fn parse(bytes: &[u8], private: bool) -> Option<Self> {
        if bytes.first() == Some(&0x30) {
            return Self::from_der(bytes, private);
        }
        let text = std::str::from_utf8(bytes).ok()?;
        let labels: &[&str] = if private {
            &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"]
        } else {
            &["PUBLIC KEY", "RSA PUBLIC KEY"]
        };
        for label in labels {
            let begin = format!("-----BEGIN {label}-----");
            let end = format!("-----END {label}-----");
            if let Some((_, rest)) = text.split_once(&begin) {
                let (body, _) = rest.split_once(&end)?;
                let encoded = Zeroizing::new(
                    body.chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect::<String>(),
                );
                let decoded = Zeroizing::new(Base64::decode_vec(&encoded).ok()?);
                return Self::from_der(&decoded, private);
            }
        }
        None
    }

    fn id(&self) -> Option<[u8; 16]> {
        let mut encoded = [0; 2048];
        let public: &[u8] = match self {
            Self::RsaPrivate(key) => key.public_key().to_pkcs1_der(&mut encoded).ok()?,
            Self::RsaPublic(key) => key.to_pkcs1_der(&mut encoded).ok()?,
            Self::P256Private(key) => {
                let point = key.private_key.public_key_uncompressed();
                encoded[..point.len()].copy_from_slice(&point);
                &encoded[..point.len()]
            }
            Self::P256Public(key) => {
                let point = key.public_key.as_bytes_uncompressed();
                encoded[..point.len()].copy_from_slice(&point);
                &encoded[..point.len()]
            }
            Self::P384Private(key) => {
                let point = key.private_key.public_key_uncompressed();
                encoded[..point.len()].copy_from_slice(&point);
                &encoded[..point.len()]
            }
            Self::P384Public(key) => {
                let point = key.public_key.as_bytes_uncompressed();
                encoded[..point.len()].copy_from_slice(&point);
                &encoded[..point.len()]
            }
            Self::P521Private(key) => key.private_key.public_key_x962(&mut encoded).ok()?,
            Self::P521Public(key) => key.public_key.as_bytes_x962(&mut encoded).ok()?,
        };
        let mut hash = Sha512Context::new();
        hash.update(public);
        Some(hash.finish()[..16].try_into().ok()?)
    }

    // Fleet mbedTLS hashes the normalized point even when its trust PEM is
    // compressed. Only a compressed public key gets this additional lookup ID.
    fn normalized_p521_id(&self) -> Option<[u8; 16]> {
        let Self::P521Public(key) = self else { return None };
        let mut encoded = [0; 133];
        let input = key.public_key.as_bytes_x962(&mut encoded).ok()?;
        if input.len() != 67 { return None; }
        let point = key.public_key.as_bytes_uncompressed();
        let mut hash = Sha512Context::new();
        hash.update(&point);
        Some(hash.finish()[..16].try_into().ok()?)
    }

    fn has_private(&self) -> bool {
        matches!(
            self,
            Self::RsaPrivate(_) | Self::P256Private(_) | Self::P384Private(_) | Self::P521Private(_)
        )
    }

    fn sign(&self, digest: &HashOutput, output: &mut [u8]) -> Option<usize> {
        match self {
            Self::RsaPrivate(key) => key
                .sign_pkcs1_digest(output, digest)
                .ok()
                .map(|sig| sig.len()),
            Self::P256Private(key) => key
                .sign_asn1_digest(digest, output)
                .ok()
                .map(|sig| sig.len()),
            Self::P384Private(key) => key
                .sign_asn1_digest(digest, output)
                .ok()
                .map(|sig| sig.len()),
            Self::P521Private(key) => key
                .sign_asn1_digest(digest, output)
                .ok()
                .map(|sig| sig.len()),
            _ => None,
        }
    }

    fn verify(&self, digest: &Digest, signature: &[u8]) -> bool {
        match (self, digest) {
            (Self::RsaPrivate(key), Digest::Sha1(hash)) => key
                .public_key()
                .verify_legacy_pkcs1_sha1_digest(signature, &hash.clone().finish())
                .is_ok(),
            (Self::RsaPublic(key), Digest::Sha1(hash)) => key
                .verify_legacy_pkcs1_sha1_digest(signature, &hash.clone().finish())
                .is_ok(),
            (_, Digest::Sha1(_)) => false,
            _ => {
                let Some(digest) = digest.signing_digest() else {
                    return false;
                };
                match self {
                    Self::RsaPrivate(key) => key
                        .public_key()
                        .verify_pkcs1_digest(signature, &digest)
                        .is_ok(),
                    Self::RsaPublic(key) => key.verify_pkcs1_digest(signature, &digest).is_ok(),
                    Self::P256Private(key) => EcVerifyingKey::<P256>::from_x962_uncompressed(
                        &key.private_key.public_key_uncompressed(),
                    )
                    .and_then(|pubkey| pubkey.verify_asn1_digest(&digest, signature))
                    .is_ok(),
                    Self::P256Public(key) => key.verify_asn1_digest(&digest, signature).is_ok(),
                    Self::P384Private(key) => EcVerifyingKey::<P384>::from_x962_uncompressed(
                        &key.private_key.public_key_uncompressed(),
                    )
                    .and_then(|pubkey| pubkey.verify_asn1_digest(&digest, signature))
                    .is_ok(),
                    Self::P384Public(key) => key.verify_asn1_digest(&digest, signature).is_ok(),
                    Self::P521Private(key) => EcVerifyingKey::<P521>::from_x962_uncompressed(
                        &key.private_key.public_key_uncompressed(),
                    )
                    .and_then(|pubkey| pubkey.verify_asn1_digest(&digest, signature))
                    .is_ok(),
                    Self::P521Public(key) => key.verify_asn1_digest(&digest, signature).is_ok(),
                }
            }
        }
    }
}

fn catch<T>(failure: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(failure)
}

#[unsafe(no_mangle)]
pub extern "C" fn apk_graviola_digest_new(algorithm: u8) -> *mut c_void {
    catch(ptr::null_mut(), || {
        Digest::new(algorithm).map_or(ptr::null_mut(), |ctx| Box::into_raw(Box::new(ctx)).cast())
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be null or a live digest returned by `apk_graviola_digest_new`, freed once.
pub unsafe extern "C" fn apk_graviola_digest_free(ctx: *mut c_void) {
    catch((), || {
        if !ctx.is_null() {
            // SAFETY: ctx was allocated by apk_graviola_digest_new and is freed once.
            drop(unsafe { Box::from_raw(ctx.cast::<Digest>()) });
        }
    });
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be a live digest and `bytes` must point to `len` readable bytes when nonzero, disjoint from `ctx`.
pub unsafe extern "C" fn apk_graviola_digest_update(
    ctx: *mut c_void,
    bytes: *const u8,
    len: usize,
) -> i32 {
    catch(-1, || {
        if ctx.is_null() || len > isize::MAX as usize || (bytes.is_null() && len != 0) {
            return -1;
        }
        if len == 0 {
            return 0;
        }
        // SAFETY: the caller provides an exclusively accessible live digest.
        let ctx = unsafe { &mut *ctx.cast::<Digest>() };
        // SAFETY: the caller provides a disjoint readable buffer of len bytes.
        let bytes = unsafe { slice::from_raw_parts(bytes, len) };
        ctx.update(bytes);
        0
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be a live digest and `output` must point to 64 writable bytes disjoint from it.
pub unsafe extern "C" fn apk_graviola_digest_final(ctx: *const c_void, output: *mut u8) -> i32 {
    catch(-1, || {
        if ctx.is_null() || output.is_null() {
            return -1;
        }
        // SAFETY: the caller supplies a live digest.
        let ctx = unsafe { &*ctx.cast::<Digest>() };
        // SAFETY: output names 64 writable bytes disjoint from ctx.
        let output = unsafe { slice::from_raw_parts_mut(output, 64) };
        ctx.clone().finish(output);
        0
    })
}

/// # Safety
/// `bytes` must name `len` readable bytes and `id` must name 16 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apk_graviola_key_new(
    bytes: *const u8,
    len: usize,
    private: i32,
    id: *mut u8,
) -> *mut c_void {
    catch(ptr::null_mut(), || {
        if bytes.is_null() || id.is_null() || len == 0 || len > isize::MAX as usize {
            return ptr::null_mut();
        }
        // SAFETY: the caller provides a readable key buffer and a 16-byte output.
        let bytes = unsafe { slice::from_raw_parts(bytes, len) };
        let Some(key) = Key::parse(bytes, private != 0) else {
            return ptr::null_mut();
        };
        let Some(key_id) = key.id() else {
            return ptr::null_mut();
        };
        // SAFETY: id points to at least 16 writable bytes and does not overlap key_id.
        unsafe { ptr::copy_nonoverlapping(key_id.as_ptr(), id, key_id.len()) };
        Box::into_raw(Box::new(key)).cast()
    })
}

/// # Safety
/// `key` must be a live key and `id` must name 16 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apk_graviola_key_matches_normalized_id(
    key: *const c_void,
    id: *const u8,
) -> i32 {
    catch(0, || {
        if key.is_null() || id.is_null() { return 0; }
        // SAFETY: both pointers are supplied by the C backend.
        let key = unsafe { &*key.cast::<Key>() };
        let id = unsafe { slice::from_raw_parts(id, 16) };
        i32::from(key.normalized_p521_id().is_some_and(|expected| expected == id))
    })
}

/// # Safety
/// `key` must be null or a live key returned by `apk_graviola_key_new`, freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apk_graviola_key_free(key: *mut c_void) {
    catch((), || {
        if !key.is_null() {
            // SAFETY: key was allocated by apk_graviola_key_new and is freed once.
            drop(unsafe { Box::from_raw(key.cast::<Key>()) });
        }
    });
}

/// # Safety
/// `key` must be a live key returned by `apk_graviola_key_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apk_graviola_key_has_private(key: *const c_void) -> i32 {
    catch(0, || {
        if key.is_null() {
            return 0;
        }
        // SAFETY: the caller provides a live key.
        let key = unsafe { &*key.cast::<Key>() };
        i32::from(key.has_private())
    })
}

/// # Safety
/// `ctx` and `key` must be live objects; `len` and its output buffer must be writable and disjoint from each other and both objects.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apk_graviola_sign(
    ctx: *const c_void,
    key: *const c_void,
    output: *mut u8,
    len: *mut usize,
) -> i32 {
    catch(-1, || {
        if ctx.is_null() || key.is_null() || output.is_null() || len.is_null() {
            return -1;
        }
        // SAFETY: the caller provides a live digest.
        let ctx = unsafe { &*ctx.cast::<Digest>() };
        // SAFETY: the caller provides a live key.
        let key = unsafe { &*key.cast::<Key>() };
        // SAFETY: the caller provides a writable length disjoint from both objects.
        let len = unsafe { &mut *len };
        let Some(digest) = ctx.signing_digest() else {
            return -1;
        };
        if *len > isize::MAX as usize {
            return -1;
        }
        // SAFETY: output names a writable buffer whose capacity is given by len.
        let buffer = unsafe { slice::from_raw_parts_mut(output, *len) };
        let Some(signature_len) = key.sign(&digest, buffer) else {
            return -1;
        };
        *len = signature_len;
        0
    })
}

/// # Safety
/// `ctx` and `key` must be live objects and `signature` must name `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apk_graviola_verify(
    ctx: *const c_void,
    key: *const c_void,
    signature: *const u8,
    len: usize,
) -> i32 {
    catch(-1, || {
        if ctx.is_null() || key.is_null() || signature.is_null() || len > isize::MAX as usize {
            return -1;
        }
        // SAFETY: the caller provides a live digest.
        let ctx = unsafe { &*ctx.cast::<Digest>() };
        // SAFETY: the caller provides a live key.
        let key = unsafe { &*key.cast::<Key>() };
        // SAFETY: the caller provides a readable signature buffer.
        let signature = unsafe { slice::from_raw_parts(signature, len) };
        if key.verify(ctx, signature) { 0 } else { -1 }
    })
}
