/* SPDX-License-Identifier: GPL-2.0-only */

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "apk_crypto.h"

void *apk_graviola_digest_new(uint8_t alg);
void apk_graviola_digest_free(void *ctx);
int apk_graviola_digest_update(void *ctx, const void *data, size_t len);
int apk_graviola_digest_final(const void *ctx, void *out);
void *apk_graviola_key_new(const void *bytes, size_t len, int private_key, void *id);
int apk_graviola_key_matches_normalized_id(const void *key, const void *id);
void apk_graviola_key_free(void *key);
int apk_graviola_key_has_private(const void *key);
int apk_graviola_sign(const void *ctx, const void *key, void *sig, size_t *len);
int apk_graviola_verify(const void *ctx, const void *key, const void *sig, size_t len);

struct apk_graviola_digest {
	void *hash;
	struct apk_pkey *sigver_key;
};

int apk_digest_calc(struct apk_digest *d, uint8_t alg, const void *ptr, size_t sz)
{
	void *hash = apk_graviola_digest_new(alg);
	int result;

	if (!hash) return -APKE_CRYPTO_ERROR;
	result = apk_graviola_digest_update(hash, ptr, sz) ||
		 apk_graviola_digest_final(hash, d->data);
	apk_graviola_digest_free(hash);
	if (result) return -APKE_CRYPTO_ERROR;
	apk_digest_set(d, alg);
	return 0;
}

int apk_digest_ctx_init(struct apk_digest_ctx *dctx, uint8_t alg)
{
	struct apk_graviola_digest *digest = calloc(1, sizeof *digest);

	dctx->alg = alg;
	dctx->priv = digest;
	if (!digest) return -ENOMEM;
	if (alg == APK_DIGEST_NONE) return 0;
	digest->hash = apk_graviola_digest_new(alg);
	if (!digest->hash) {
		free(digest);
		dctx->priv = NULL;
		return -APKE_CRYPTO_ERROR;
	}
	return 0;
}

int apk_digest_ctx_reset(struct apk_digest_ctx *dctx)
{
	struct apk_graviola_digest *digest = dctx->priv;
	void *hash;

	if (dctx->alg == APK_DIGEST_NONE) return 0;
	hash = apk_graviola_digest_new(dctx->alg);
	if (!hash) return -APKE_CRYPTO_ERROR;
	apk_graviola_digest_free(digest->hash);
	digest->hash = hash;
	return 0;
}

int apk_digest_ctx_reset_alg(struct apk_digest_ctx *dctx, uint8_t alg)
{
	struct apk_graviola_digest *digest = dctx->priv;
	void *hash;

	assert(alg != APK_DIGEST_NONE);
	hash = apk_graviola_digest_new(alg);
	if (!hash) return -APKE_CRYPTO_ERROR;
	apk_graviola_digest_free(digest->hash);
	digest->hash = hash;
	digest->sigver_key = NULL;
	dctx->alg = alg;
	return 0;
}

void apk_digest_ctx_free(struct apk_digest_ctx *dctx)
{
	struct apk_graviola_digest *digest = dctx->priv;

	if (!digest) return;
	apk_graviola_digest_free(digest->hash);
	free(digest);
	dctx->priv = NULL;
}

int apk_digest_ctx_update(struct apk_digest_ctx *dctx, const void *ptr, size_t sz)
{
	struct apk_graviola_digest *digest = dctx->priv;

	assert(dctx->alg != APK_DIGEST_NONE);
	return apk_graviola_digest_update(digest->hash, ptr, sz) ? -APKE_CRYPTO_ERROR : 0;
}

int apk_digest_ctx_final(struct apk_digest_ctx *dctx, struct apk_digest *d)
{
	struct apk_graviola_digest *digest = dctx->priv;

	assert(dctx->alg != APK_DIGEST_NONE);
	if (apk_graviola_digest_final(digest->hash, d->data)) {
		apk_digest_reset(d);
		return -APKE_CRYPTO_ERROR;
	}
	apk_digest_set(d, dctx->alg);
	return 0;
}

int apk_pkey_matches_id(const struct apk_pkey *pkey, const uint8_t id[16])
{
	return memcmp(pkey->id, id, sizeof pkey->id) == 0 ||
		apk_graviola_key_matches_normalized_id(pkey->priv, id);
}

void apk_pkey_free(struct apk_pkey *pkey)
{
	apk_graviola_key_free(pkey->priv);
	pkey->priv = NULL;
}

int apk_pkey_load(struct apk_pkey *pkey, int dirfd, const char *fn, int private_key)
{
	struct stat st;
	unsigned char *bytes;
	size_t size, done = 0;
	ssize_t n;
	int fd, result = -APKE_CRYPTO_KEY_FORMAT;

	pkey->priv = NULL;
	fd = openat(dirfd, fn, O_RDONLY | O_CLOEXEC);
	if (fd < 0) return -errno;
	if (fstat(fd, &st) < 0) {
		result = -errno;
		goto close_file;
	}
	if (st.st_size <= 0 || st.st_size > 64000) goto close_file;
	size = (size_t)st.st_size;
	bytes = malloc(size);
	if (!bytes) {
		result = -ENOMEM;
		goto close_file;
	}
	while (done < size) {
		n = read(fd, bytes + done, size - done);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) {
			if (n < 0) result = -errno;
			goto free_key;
		}
		done += (size_t)n;
	}
	pkey->priv = apk_graviola_key_new(bytes, size, private_key, pkey->id);
	if (pkey->priv) result = 0;
free_key:
	explicit_bzero(bytes, size);
	free(bytes);
close_file:
	close(fd);
	return result;
}

static int apk_signature_start(struct apk_digest_ctx *dctx, uint8_t alg,
			       struct apk_pkey *pkey, int signing)
{
	struct apk_graviola_digest *digest = dctx->priv;

	if (!pkey || !pkey->priv || (signing && !apk_graviola_key_has_private(pkey->priv)))
		return -APKE_CRYPTO_ERROR;
	if (alg != APK_DIGEST_SHA256 && alg != APK_DIGEST_SHA256_160 &&
	    alg != APK_DIGEST_SHA512 && (signing || alg != APK_DIGEST_SHA1))
		return -APKE_CRYPTO_ERROR;
	if (apk_digest_ctx_reset_alg(dctx, alg)) return -APKE_CRYPTO_ERROR;
	digest->sigver_key = pkey;
	return 0;
}

int apk_sign_start(struct apk_digest_ctx *dctx, uint8_t alg, struct apk_pkey *pkey)
{
	return apk_signature_start(dctx, alg, pkey, 1);
}

int apk_sign(struct apk_digest_ctx *dctx, void *sig, size_t *len)
{
	struct apk_graviola_digest *digest = dctx->priv;
	int result;

	if (!digest->sigver_key) return -APKE_CRYPTO_ERROR;
	result = apk_graviola_sign(digest->hash, digest->sigver_key->priv, sig, len);
	digest->sigver_key = NULL;
	return result ? -APKE_SIGNATURE_GEN_FAILURE : 0;
}

int apk_verify_start(struct apk_digest_ctx *dctx, uint8_t alg, struct apk_pkey *pkey)
{
	return apk_signature_start(dctx, alg, pkey, 0);
}

int apk_verify(struct apk_digest_ctx *dctx, void *sig, size_t len)
{
	struct apk_graviola_digest *digest = dctx->priv;
	int result;

	if (!digest->sigver_key) return -APKE_CRYPTO_ERROR;
	result = apk_graviola_verify(digest->hash, digest->sigver_key->priv, sig, len);
	digest->sigver_key = NULL;
	return result ? -APKE_SIGNATURE_INVALID : 0;
}

void apk_crypto_init(void)
{
}
