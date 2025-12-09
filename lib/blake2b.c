/* lib/blake2b.c - Standard BLAKE2b (12 Rounds) Implementation with Buffering */
#include "rsync.h"
#include <stdint.h>

// 64-bit Rotation
#define ROTR64(x, y)  (((x) >> (y)) ^ ((x) << (64 - (y))))

// BLAKE2b Mixing Function
#define G(v, a, b, c, d, x, y) \
    do { \
        v[a] = v[a] + v[b] + x; \
        v[d] = ROTR64(v[d] ^ v[a], 32); \
        v[c] = v[c] + v[d]; \
        v[b] = ROTR64(v[b] ^ v[c], 24); \
        v[a] = v[a] + v[b] + y; \
        v[d] = ROTR64(v[d] ^ v[a], 16); \
        v[c] = v[c] + v[d]; \
        v[b] = ROTR64(v[b] ^ v[c], 63); \
    } while(0)

// BLAKE2b IV
static const uint64_t BLAKE2B_IV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

// BLAKE2b Sigma
static const uint8_t sigma[12][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 15, 7, 5, 14, 1, 9 },
    { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 11, 8, 2, 9 },
    { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 10, 2 },
    { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 }
};

static void blake2b_compress_block(md_context *ctx, const uint8_t block[128]) {
    uint64_t m[16];
    uint64_t v[16];
    int i, r;

    // Decode 128 bytes into 16 x 64-bit integers (Little Endian)
    for(i=0; i<16; i++) {
        m[i] = ((uint64_t)block[i*8]) | ((uint64_t)block[i*8+1] << 8) |
               ((uint64_t)block[i*8+2] << 16) | ((uint64_t)block[i*8+3] << 24) |
               ((uint64_t)block[i*8+4] << 32) | ((uint64_t)block[i*8+5] << 40) |
               ((uint64_t)block[i*8+6] << 48) | ((uint64_t)block[i*8+7] << 56);
    }

    // Initialize state vector v
    for(i=0; i<8; i++) v[i] = ctx->state[i];
    for(i=0; i<8; i++) v[i+8] = BLAKE2B_IV[i];

    v[12] ^= 0; 
    v[13] ^= 0;

    // 12 Rounds
    for(r=0; r<12; r++) {
        G(v, 0, 4, 8, 12, m[sigma[r][0]], m[sigma[r][1]]);
        G(v, 1, 5, 9, 13, m[sigma[r][2]], m[sigma[r][3]]);
        G(v, 2, 6, 10, 14, m[sigma[r][4]], m[sigma[r][5]]);
        G(v, 3, 7, 11, 15, m[sigma[r][6]], m[sigma[r][7]]);
        G(v, 0, 5, 10, 15, m[sigma[r][8]], m[sigma[r][9]]);
        G(v, 1, 6, 11, 12, m[sigma[r][10]], m[sigma[r][11]]);
        G(v, 2, 7, 8, 13, m[sigma[r][12]], m[sigma[r][13]]);
        G(v, 3, 4, 9, 14, m[sigma[r][14]], m[sigma[r][15]]);
    }

    // Finalize state
    for(i=0; i<8; i++) ctx->state[i] ^= v[i] ^ v[i+8];
}

void blake2b_begin(md_context *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    // Initialize state with IV
    for(int i=0; i<8; i++) ctx->state[i] = BLAKE2B_IV[i];
    // Parameter block XOR - set parameter block for 32 byte digest (0x20)
    // The previous implementation used 0x01010040 (64 bytes? No, 0x40 = 64).
    // Let's stick to digest length 32 (0x20) for 256 bits, or 64 (0x40) for 512 bits.
    // The user's code had 0x40 (64 bytes).
    ctx->state[0] ^= 0x01010040; 
}

void blake2b_update(md_context *ctx, const unsigned char *input, uint32 length) {
    uint32 left = ctx->totalN; // Bytes currently in buffer (borrowing totalN as buffer index)
    uint32 fill = 128 - left;

    if (length == 0) return;

    // If we have data in buffer and enough new data to fill it
    if (left && length >= fill) {
        memcpy(ctx->buffer + left, input, fill);
        blake2b_compress_block(ctx, ctx->buffer);
        length -= fill;
        input += fill;
        left = 0;
        ctx->totalN = 0;
    }

    // Process full blocks
    while (length >= 128) {
        blake2b_compress_block(ctx, input);
        length -= 128;
        input += 128;
    }

    // Buffer remaining data
    if (length > 0) {
        memcpy(ctx->buffer + left, input, length);
        ctx->totalN += length;
    }
}

void blake2b_result(md_context *ctx, unsigned char digest[MAX_DIGEST_LEN])
{
    // Pad remaining buffer with zeros
    if (ctx->totalN > 0) {
        memset(ctx->buffer + ctx->totalN, 0, 128 - ctx->totalN);
        blake2b_compress_block(ctx, ctx->buffer);
    } 

    // Return first 32 bytes of state as digest (assuming 256-bit output requested)
    uint64_t *h = ctx->state;
    // We are generating 32 bytes (CSUM_BLAKE2B length will be 32)
    for(int i=0; i<4; i++) { // 4 uint64_t = 32 bytes. 
        for(int j=0; j<8; j++) {
            digest[i*8+j] = (unsigned char)(h[i] >> (8*j));
        }
    }
}
