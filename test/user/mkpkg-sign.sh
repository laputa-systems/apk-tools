#!/bin/sh

TESTDIR=$(realpath "${TESTDIR:-"$(dirname "$0")"/..}")
. "$TESTDIR/testlib.sh"

setup_tmp
mkdir trusted
cp "$TESTDIR/unit/fixtures/crypto/rsa-test-private.pem" signing.pem
cp "$TESTDIR/unit/fixtures/crypto/rsa-test-public.pem" trusted/signing.pem.pub

$APK mkpkg --sign-key signing.pem -I name:signed -I version:1.0 -o signed.apk
$APK --keys-dir "$PWD/trusted" verify signed.apk

mkdir untrusted
cp "$TESTDIR/unit/fixtures/crypto/p256-test-public.pem" untrusted/other.pem.pub
if $APK --keys-dir "$PWD/untrusted" verify signed.apk; then
	assert "signature accepted with the wrong key"
fi
