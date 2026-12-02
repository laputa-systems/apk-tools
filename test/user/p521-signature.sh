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

# Exercise the other supported EC public SPKI curves through the APK path.
for curve in p256 p384; do
	mkdir "$curve-trust"
	cp "$TESTDIR/unit/fixtures/crypto/$curve-test-public.pem" "$curve-trust/$curve.pub"
	$APK mkpkg --sign-key "$TESTDIR/unit/fixtures/crypto/$curve-test-private.pem" \
		-I "name:$curve-fixture" -I version:1.0 -I arch:noarch -o "$curve.apk"
	$APK --keys-dir "$PWD/$curve-trust" verify "$curve.apk"
	if $APK --keys-dir "$PWD/trusted" verify "$curve.apk"; then
		assert "$curve package accepted with a different trusted key"
	fi
done

# Graviola accepts the normalized fleet ID for a compressed trusted point,
# while preserving the compressed ID when signing with that representation.
if [ "${APK_TEST_CRYPTO_BACKEND:-}" = graviola ]; then
	mkdir compressed
	cp "$TESTDIR/unit/fixtures/crypto/p521-test-public-compressed.pem" compressed/p521.pub
	$APK --keys-dir "$PWD/compressed" verify signed.apk
	$APK mkpkg --compression none --sign-key "$TESTDIR/unit/fixtures/crypto/p521-test-private-compressed.pem" \
		-I name:compressed-fixture -I version:1.0 -I arch:noarch -o compressed.apk
	$APK --keys-dir "$PWD/compressed" verify compressed.apk
	if $APK --keys-dir "$PWD/trusted" verify compressed.apk; then
		assert "compressed ID accepted with an uncompressed trusted key"
	fi
	if $APK --keys-dir "$PWD/wrong-key" verify compressed.apk; then
		assert "compressed package accepted with a different trusted key"
	fi
	$APK --keys-dir "$PWD/compressed" mkndx \
		--sign-key "$TESTDIR/unit/fixtures/crypto/p521-test-private-compressed.pem" \
		-o compressed-index.adb signed.apk compressed.apk
	$APK --keys-dir "$PWD/compressed" verify compressed-index.adb
	if $APK --keys-dir "$PWD/wrong-key" verify compressed-index.adb; then
		assert "compressed index accepted with a different trusted key"
	fi

	# Change only the signed ID to the other ID that the compressed trust key
	# recognizes. A lookup match alone must not authenticate this package.
	hex=$(od -An -v -tx1 compressed.apk | tr -d ' \n')
	id=b5a444ed5733a1fc58dbdcefad531c15
	case "$hex" in
		*"$id"*) prefix=${hex%%"$id"*} ;;
		*) assert "compressed signature ID not found" ;;
	esac
	rest=${hex#*"$id"}
	case "$rest" in *"$id"*) assert "compressed signature ID is ambiguous" ;; esac
	cp compressed.apk id-tampered.apk
	printf '\323\317\067\257\360\374\306\217\376\136\033\256\221\232\000\363' | \
		dd of=id-tampered.apk bs=1 seek=$((${#prefix} / 2)) conv=notrunc 2>/dev/null
	if $APK --keys-dir "$PWD/compressed" verify id-tampered.apk; then
		assert "tampered signature ID accepted"
	fi
fi
