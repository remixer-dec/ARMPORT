#ifndef ARMPORT_SR_TRACE_DIGEST_H
#define ARMPORT_SR_TRACE_DIGEST_H
#include <stdint.h>
#include <string.h>
/* Shared, byte-identical E1 buffer digest. No new identity or wire format. */
struct sr_e1_sha256 {
    uint32_t state[8];
    uint64_t bits;
    uint8_t block[64];
    uint32_t used;
};

static inline uint32_t sr_e1_rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

static inline void sr_e1_sha_block(struct sr_e1_sha256 *ctx, const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    };
    uint32_t w[64];
    for (uint32_t i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i*4] << 24) | ((uint32_t)block[i*4+1] << 16) |
               ((uint32_t)block[i*4+2] << 8) | block[i*4+3];
    }
    for (uint32_t i = 16; i < 64; ++i) {
        uint32_t s0 = sr_e1_rotr(w[i-15],7) ^ sr_e1_rotr(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = sr_e1_rotr(w[i-2],17) ^ sr_e1_rotr(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=ctx->state[0],b=ctx->state[1],c=ctx->state[2],d=ctx->state[3];
    uint32_t e=ctx->state[4],f=ctx->state[5],g=ctx->state[6],h=ctx->state[7];
    for (uint32_t i = 0; i < 64; ++i) {
        uint32_t s1=sr_e1_rotr(e,6)^sr_e1_rotr(e,11)^sr_e1_rotr(e,25);
        uint32_t ch=(e&f)^((~e)&g), t1=h+s1+ch+k[i]+w[i];
        uint32_t s0=sr_e1_rotr(a,2)^sr_e1_rotr(a,13)^sr_e1_rotr(a,22);
        uint32_t maj=(a&b)^(a&c)^(b&c), t2=s0+maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}

static inline void sr_e1_sha_init(struct sr_e1_sha256 *ctx) {
    static const uint32_t initial[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(ctx->state, initial, sizeof(initial)); ctx->bits=0; ctx->used=0;
}

static inline void sr_e1_sha_update(struct sr_e1_sha256 *ctx, const void *data_value, uint32_t size) {
    const uint8_t *data = (const uint8_t *)data_value; ctx->bits += (uint64_t)size * 8u;
    while (size) {
        uint32_t take = 64u - ctx->used; if (take > size) take = size;
        memcpy(ctx->block + ctx->used, data, take); ctx->used += take; data += take; size -= take;
        if (ctx->used == 64u) { sr_e1_sha_block(ctx, ctx->block); ctx->used = 0; }
    }
}

static inline void sr_e1_sha_final(struct sr_e1_sha256 *ctx, uint8_t output[32]) {
    ctx->block[ctx->used++] = 0x80;
    if (ctx->used > 56) { memset(ctx->block + ctx->used, 0, 64 - ctx->used); sr_e1_sha_block(ctx, ctx->block); ctx->used=0; }
    memset(ctx->block + ctx->used, 0, 56 - ctx->used);
    for (uint32_t i=0;i<8;++i) ctx->block[63-i]=(uint8_t)(ctx->bits>>(i*8));
    sr_e1_sha_block(ctx, ctx->block);
    for (uint32_t i=0;i<8;++i) { output[i*4]=(uint8_t)(ctx->state[i]>>24); output[i*4+1]=(uint8_t)(ctx->state[i]>>16); output[i*4+2]=(uint8_t)(ctx->state[i]>>8); output[i*4+3]=(uint8_t)ctx->state[i]; }
}
#endif
