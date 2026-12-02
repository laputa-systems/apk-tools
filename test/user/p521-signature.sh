#!/bin/sh

TESTDIR=$(realpath "${TESTDIR:-"$(dirname "$0")"/..}")
. "$TESTDIR"/testlib.sh

setup_apkroot
mkdir trusted wrong-key
cp "$TESTDIR/unit/fixtures/crypto/p521-test-public.pem" trusted/p521.pub
cp "$TESTDIR/unit/fixtures/crypto/p384-test-public.pem" wrong-key/p384.pub

$APK mkpkg --sign-key "$TESTDIR/unit/fixtures/crypto/p521-test-private.pem" \
	-I name:p521-fixture -I version:1.0 -I arch:noarch -o signed.apk
$APK --keys-dir "$PWD/trusted" verify signed.apk
if $APK --keys-dir "$PWD/wrong-key" verify signed.apk; then
	assert "package signed by P-521 key accepted with a different trusted key"
fi

$APK mkpkg -I name:unsigned-fixture -I version:1.0 -I arch:noarch -o unsigned.apk
if $APK --keys-dir "$PWD/trusted" verify unsigned.apk; then
	assert "unsigned package accepted with a trusted P-521 key"
fi
