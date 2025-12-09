/* The include file for both the MD4 and MD5 routines. */

#ifdef USE_OPENSSL
#include <openssl/sha.h>
#include <openssl/evp.h>
#endif
#include "md-defines.h"

typedef struct {
	uint32 A, B, C, D;
	uint32 totalN;          /* bit count, lower 32 bits */
	uint32 totalN2;         /* bit count, upper 32 bits */
    uint64_t state[8];      /* BLAKE2b state */
    uint32 s2_state[8];     /* SHA-256 state */
    uint32 s2_total[2];     /* SHA-256 total */
	uchar buffer[CSUM_CHUNK];
} md_context;

void mdfour_begin(md_context *md);
void mdfour_update(md_context *md, const uchar *in, uint32 length);
void mdfour_result(md_context *md, uchar digest[MD4_DIGEST_LEN]);

void md5_begin(md_context *ctx);
void md5_update(md_context *ctx, const uchar *input, uint32 length);
void md5_result(md_context *ctx, uchar digest[MD5_DIGEST_LEN]);

void blake2b_begin(md_context *ctx);
void blake2b_update(md_context *ctx, const uchar *input, uint32 length);
void blake2b_result(md_context *ctx, uchar digest[MAX_DIGEST_LEN]);

void sha256_begin(md_context *ctx);
void sha256_update(md_context *ctx, const uchar *input, uint32 length);
void sha256_result(md_context *ctx, uchar digest[32]);
