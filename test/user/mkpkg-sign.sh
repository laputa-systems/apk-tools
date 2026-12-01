#!/bin/sh

TESTDIR=$(realpath "${TESTDIR:-"$(dirname "$0")"/..}")
. "$TESTDIR/testlib.sh"

require_programs gen_key key_app_writer
setup_tmp
mkdir trusted
gen_key type=rsa rsa_keysize=2048 filename=signing.pem > /dev/null
key_app_writer mode=private filename=signing.pem output_mode=public output_file=trusted/signing.pem.pub > /dev/null

$APK mkpkg --sign-key signing.pem -I name:signed -I version:1.0 -o signed.apk
$APK --keys-dir "$PWD/trusted" verify signed.apk
