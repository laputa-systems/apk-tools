// SPDX-License-Identifier: GPL-2.0-only

use std::env;
use std::error::Error;
use std::io::{self, IsTerminal, Write};

use base64ct::{Base64, Encoding};
use graviola::signing::rsa::{KeySize, SigningKey};
use zeroize::Zeroizing;

const USAGE: &str = "Usage: apk-graviola-keygen generate | public

  generate  Write a new RSA-3072 private key (PKCS#8 DER) to standard output.
  public    Read that private key from standard input and write its public key (PEM).

Set umask 077 before redirecting a private key to a file.";

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let command = args.next();
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let mut output = io::stdout().lock();
    match command.as_deref() {
        Some("--help" | "-h") => writeln!(output, "{USAGE}")?,
        Some("generate") => {
            if output.is_terminal() {
                return Err("redirect private key output to a protected file or pipe".into());
            }
            let key = SigningKey::generate(KeySize::Rsa3072)?;
            let mut der = Zeroizing::new([0; 4096]);
            output.write_all(key.to_pkcs8_der(&mut *der)?)?;
        }
        Some("public") => {
            let mut der = Zeroizing::new([0; 4096]);
            let mut bytes = &mut der[..];
            let used = io::copy(&mut io::stdin().lock(), &mut bytes)?;
            let key = SigningKey::from_pkcs8_der(&der[..used as usize])?;
            let mut spki = [0; 512];
            let encoded = Base64::encode_string(key.public_key().to_spki_der(&mut spki)?);
            writeln!(output, "-----BEGIN PUBLIC KEY-----")?;
            for line in encoded.as_bytes().chunks(64) {
                output.write_all(line)?;
                output.write_all(b"\n")?;
            }
            writeln!(output, "-----END PUBLIC KEY-----")?;
        }
        _ => return Err(USAGE.into()),
    }
    output.flush()?;
    Ok(())
}
