#include <fcntl.h>
#include "apk_test.h"
#include "apk_crypto.h"

APK_TEST(crypto_streaming_digests)
{
	static const struct {
		uint8_t alg;
		const char *hex;
	} vectors[] = {
		{ APK_DIGEST_SHA1, "a9993e364706816aba3e25717850c26c9cd0d89d" },
		{ APK_DIGEST_SHA256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
		{ APK_DIGEST_SHA256_160, "ba7816bf8f01cfea414140de5dae2223b00361a3" },
		{ APK_DIGEST_SHA512, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f" },
	};
	struct apk_digest_ctx ctx;
	struct apk_digest actual, one_shot;
	unsigned char expected[APK_DIGEST_LENGTH_MAX];

	assert_int_equal(apk_digest_ctx_init(&ctx, APK_DIGEST_NONE), 0);
	for (size_t i = 0; i < ARRAY_SIZE(vectors); i++) {
		apk_blob_t hex = APK_BLOB_STR(vectors[i].hex);
		int len = apk_digest_alg_len(vectors[i].alg);

		apk_blob_pull_hexdump(&hex, APK_BLOB_PTR_LEN(expected, len));
		assert_non_null(hex.ptr);
		assert_int_equal(apk_digest_ctx_reset_alg(&ctx, vectors[i].alg), 0);
		assert_int_equal(apk_digest_ctx_update(&ctx, "a", 1), 0);
		assert_int_equal(apk_digest_ctx_update(&ctx, "bc", 2), 0);
		assert_int_equal(apk_digest_ctx_final(&ctx, &actual), 0);
		assert_int_equal(actual.alg, vectors[i].alg);
		assert_int_equal(actual.len, len);
		assert_memory_equal(actual.data, expected, len);
		assert_int_equal(apk_digest_calc(&one_shot, vectors[i].alg, "abc", 3), 0);
		assert_memory_equal(actual.data, one_shot.data, len);
		assert_int_equal(apk_digest_ctx_reset(&ctx), 0);
		assert_int_equal(apk_digest_ctx_update(&ctx, "abc", 3), 0);
		assert_int_equal(apk_digest_ctx_final(&ctx, &actual), 0);
		assert_memory_equal(actual.data, expected, len);
	}
	apk_digest_ctx_free(&ctx);
}

APK_TEST(crypto_key_ids_and_signatures)
{
	static const struct {
		const char *private_key, *public_key, *id;
	} vectors[] = {
		{ "fixtures/crypto/rsa-test-private.pem", "fixtures/crypto/rsa-test-public.pem", "eb3128d5de2e9428ace5d2da74f6917c" },
		{ "fixtures/crypto/p256-test-private.pem", "fixtures/crypto/p256-test-public.pem", "9094a3a608a03a00d3d55d067ca2ac85" },
		{ "fixtures/crypto/p384-test-private.pem", "fixtures/crypto/p384-test-public.pem", "269f520db425ed54e4e70c4696ab140d" },
		{ "fixtures/crypto/p521-test-private.pem", "fixtures/crypto/p521-test-public.pem", "d3cf37aff0fcc68ffe5e1bae919a00f3" },
		{ "fixtures/crypto/p521-test-private-sec1.pem", "fixtures/crypto/p521-test-public.pem", "d3cf37aff0fcc68ffe5e1bae919a00f3" },
#ifdef APK_TEST_MBEDTLS
		{ "fixtures/crypto/p521-test-private-compressed.pem", "fixtures/crypto/p521-test-public-compressed.pem", "d3cf37aff0fcc68ffe5e1bae919a00f3" },
#else
		{ "fixtures/crypto/p521-test-private-compressed.pem", "fixtures/crypto/p521-test-public-compressed.pem", "b5a444ed5733a1fc58dbdcefad531c15" },
#endif
	};
	static const uint8_t algorithms[] = { APK_DIGEST_SHA256, APK_DIGEST_SHA512 };
	struct apk_digest_ctx ctx;
	struct apk_pkey private_key, public_key;
	unsigned char expected[16], signature[1024];
	size_t signature_len;

	assert_int_equal(apk_digest_ctx_init(&ctx, APK_DIGEST_NONE), 0);
	for (size_t i = 0; i < ARRAY_SIZE(vectors); i++) {
		apk_blob_t hex = APK_BLOB_STR(vectors[i].id);

		apk_blob_pull_hexdump(&hex, APK_BLOB_BUF(expected));
		assert_non_null(hex.ptr);
		assert_int_equal(apk_pkey_load(&private_key, AT_FDCWD, vectors[i].private_key, 1), 0);
		assert_int_equal(apk_pkey_load(&public_key, AT_FDCWD, vectors[i].public_key, 0), 0);
		assert_memory_equal(private_key.id, expected, sizeof expected);
		assert_memory_equal(public_key.id, expected, sizeof expected);
		for (size_t j = 0; j < ARRAY_SIZE(algorithms); j++) {
			signature_len = sizeof signature;
			assert_int_equal(apk_sign_start(&ctx, algorithms[j], &private_key), 0);
			assert_int_equal(apk_digest_ctx_update(&ctx, "a", 1), 0);
			assert_int_equal(apk_digest_ctx_update(&ctx, "bc", 2), 0);
			assert_int_equal(apk_sign(&ctx, signature, &signature_len), 0);
			assert_int_equal(apk_verify_start(&ctx, algorithms[j], &public_key), 0);
			assert_int_equal(apk_digest_ctx_update(&ctx, "abc", 3), 0);
			assert_int_equal(apk_verify(&ctx, signature, signature_len), 0);
			signature[signature_len - 1] ^= 1;
			assert_int_equal(apk_verify_start(&ctx, algorithms[j], &public_key), 0);
			assert_int_equal(apk_digest_ctx_update(&ctx, "abc", 3), 0);
			assert_int_equal(apk_verify(&ctx, signature, signature_len), -APKE_SIGNATURE_INVALID);
		}
		apk_pkey_free(&private_key);
		apk_pkey_free(&public_key);
	}
	apk_digest_ctx_free(&ctx);
}
