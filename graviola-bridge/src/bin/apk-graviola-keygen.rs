// SPDX-License-Identifier: GPL-2.0-only

use std::env;
use std::error::Error;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

use base64ct::{Base64, Encoding};
use graviola::signing::rsa::{KeySize, SigningKey};
use zeroize::Zeroizing;

fn write_pem(mut output: File, label: &str, der: &[u8]) -> io::Result<()> {
    let encoded = Zeroizing::new(Base64::encode_string(der));
    writeln!(output, "-----BEGIN {label}-----")?;
    for line in encoded.as_bytes().chunks(64) {
        output.write_all(line)?;
        output.write_all(b"\n")?;
    }
    writeln!(output, "-----END {label}-----")
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let directory = match (args.next(), args.next()) {
        (Some(directory), None) => PathBuf::from(directory),
        _ => return Err("usage: apk-graviola-keygen NEW_DIRECTORY".into()),
    };
    DirBuilder::new().mode(0o700).create(&directory)?;
    let key = SigningKey::generate(KeySize::Rsa3072)?;
    let mut private_der = Zeroizing::new([0u8; 4096]);
    let mut public_der = [0u8; 512];
    let private_der = key.to_pkcs8_der(&mut *private_der)?;
    let public_der = key.public_key().to_spki_der(&mut public_der)?;
    let private_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join("key"))?;
    write_pem(private_file, "PRIVATE KEY", private_der)?;
    write_pem(File::create_new(directory.join("key.pub"))?, "PUBLIC KEY", public_der)?;
    Ok(())
}
