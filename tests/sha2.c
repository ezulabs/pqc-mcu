/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-EzuLabs-Commercial */
/* Copyright (c) 2026 EzuLabs */

/*
 * SHA-2 family per FIPS 180-4.  Test-only — not linked into the shipping
 * library.  See sha2.h for rationale.
 *
 * Two cores (SHA-256 for {SHA-224, SHA-256}, SHA-512 for {SHA-384,
 * SHA-512, SHA-512/224, SHA-512/256}); the truncated outputs and
 * different IVs are wrapped on top.
 */

#include "sha2.h"
#include <string.h>

/* ----------------------------- SHA-256 core ----------------------------- */

static const uint32_t K256[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU,
    0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U,
    0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U,
    0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U,
    0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
    0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
    0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U,
    0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U, 0x1e376c08U,
    0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU,
    0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH32(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ32(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0_32(x)    (ROTR32(x, 2) ^ ROTR32(x, 13) ^ ROTR32(x, 22))
#define BSIG1_32(x)    (ROTR32(x, 6) ^ ROTR32(x, 11) ^ ROTR32(x, 25))
#define SSIG0_32(x)    (ROTR32(x, 7) ^ ROTR32(x, 18) ^ ((x) >> 3))
#define SSIG1_32(x)    (ROTR32(x, 17) ^ ROTR32(x, 19) ^ ((x) >> 10))

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] <<  8) |  (uint32_t)p[3];
}

static void be32_store(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >>  8); p[3] = (uint8_t)v;
}

static void sha256_compress(uint32_t H[8], const uint8_t block[64])
{
    uint32_t W[64], a, b, c, d, e, f, g, h, T1, T2;
    for (int t = 0; t < 16; t++) W[t] = be32(block + 4 * t);
    for (int t = 16; t < 64; t++) {
        W[t] = SSIG1_32(W[t - 2]) + W[t - 7] + SSIG0_32(W[t - 15]) + W[t - 16];
    }
    a = H[0]; b = H[1]; c = H[2]; d = H[3];
    e = H[4]; f = H[5]; g = H[6]; h = H[7];
    for (int t = 0; t < 64; t++) {
        T1 = h + BSIG1_32(e) + CH32(e, f, g) + K256[t] + W[t];
        T2 = BSIG0_32(a) + MAJ32(a, b, c);
        h = g; g = f; f = e; e = d + T1;
        d = c; c = b; b = a; a = T1 + T2;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d;
    H[4] += e; H[5] += f; H[6] += g; H[7] += h;
}

/* Generic SHA-256-core hash with caller-supplied IV and output length
 * (in bytes, must be ≤ 32).  Handles padding for messages up to ~2^60 bits. */
static void sha256_core(uint32_t H[8], uint8_t *out, size_t outlen,
                        const uint8_t *in, size_t inlen)
{
    uint64_t total_bits = (uint64_t)inlen * 8;
    /* Process all full 64-byte blocks. */
    while (inlen >= 64) {
        sha256_compress(H, in);
        in    += 64;
        inlen -= 64;
    }
    /* Final block: copy remainder, append 0x80, zero-pad, then 8-byte
     * big-endian bit count.  May spill into two blocks. */
    uint8_t buf[128] = {0};
    memcpy(buf, in, inlen);
    buf[inlen] = 0x80;
    size_t padlen = (inlen < 56) ? 64 : 128;
    for (int i = 7; i >= 0; i--) {
        buf[padlen - 8 + (size_t)(7 - i)] = (uint8_t)((total_bits >> (i * 8)) & 0xFF);
    }
    sha256_compress(H, buf);
    if (padlen == 128) sha256_compress(H, buf + 64);
    for (size_t i = 0; i < outlen; i += 4) {
        uint8_t tmp[4];
        be32_store(tmp, H[i / 4]);
        size_t n = (outlen - i < 4) ? outlen - i : 4;
        memcpy(out + i, tmp, n);
    }
}

void test_sha224(uint8_t out[28], const uint8_t *in, size_t inlen)
{
    uint32_t H[8] = {
        0xc1059ed8U, 0x367cd507U, 0x3070dd17U, 0xf70e5939U,
        0xffc00b31U, 0x68581511U, 0x64f98fa7U, 0xbefa4fa4U,
    };
    sha256_core(H, out, 28, in, inlen);
}

void test_sha256(uint8_t out[32], const uint8_t *in, size_t inlen)
{
    uint32_t H[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    sha256_core(H, out, 32, in, inlen);
}

/* ----------------------------- SHA-512 core ----------------------------- */

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL,
    0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL,
    0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL, 0x2de92c6f592b0275ULL,
    0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL,
    0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL,
    0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL,
    0x92722c851482353bULL, 0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL,
    0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL,
    0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL,
    0xc67178f2e372532bULL, 0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL,
    0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

#define ROTR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define CH64(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ64(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0_64(x)    (ROTR64(x, 28) ^ ROTR64(x, 34) ^ ROTR64(x, 39))
#define BSIG1_64(x)    (ROTR64(x, 14) ^ ROTR64(x, 18) ^ ROTR64(x, 41))
#define SSIG0_64(x)    (ROTR64(x, 1)  ^ ROTR64(x, 8)  ^ ((x) >> 7))
#define SSIG1_64(x)    (ROTR64(x, 19) ^ ROTR64(x, 61) ^ ((x) >> 6))

static uint64_t be64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static void be64_store(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) { p[7 - i] = (uint8_t)(v >> (i * 8)); }
}

static void sha512_compress(uint64_t H[8], const uint8_t block[128])
{
    uint64_t W[80], a, b, c, d, e, f, g, h, T1, T2;
    for (int t = 0; t < 16; t++) W[t] = be64(block + 8 * t);
    for (int t = 16; t < 80; t++) {
        W[t] = SSIG1_64(W[t - 2]) + W[t - 7] + SSIG0_64(W[t - 15]) + W[t - 16];
    }
    a = H[0]; b = H[1]; c = H[2]; d = H[3];
    e = H[4]; f = H[5]; g = H[6]; h = H[7];
    for (int t = 0; t < 80; t++) {
        T1 = h + BSIG1_64(e) + CH64(e, f, g) + K512[t] + W[t];
        T2 = BSIG0_64(a) + MAJ64(a, b, c);
        h = g; g = f; f = e; e = d + T1;
        d = c; c = b; b = a; a = T1 + T2;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d;
    H[4] += e; H[5] += f; H[6] += g; H[7] += h;
}

static void sha512_core(uint64_t H[8], uint8_t *out, size_t outlen,
                        const uint8_t *in, size_t inlen)
{
    uint64_t total_bits = (uint64_t)inlen * 8;
    while (inlen >= 128) {
        sha512_compress(H, in);
        in    += 128;
        inlen -= 128;
    }
    uint8_t buf[256] = {0};
    memcpy(buf, in, inlen);
    buf[inlen] = 0x80;
    size_t padlen = (inlen < 112) ? 128 : 256;
    /* SHA-512 uses a 128-bit length field; we only fill the low 64 bits. */
    for (int i = 7; i >= 0; i--) {
        buf[padlen - 8 + (size_t)(7 - i)] = (uint8_t)((total_bits >> (i * 8)) & 0xFF);
    }
    sha512_compress(H, buf);
    if (padlen == 256) sha512_compress(H, buf + 128);
    for (size_t i = 0; i < outlen; i += 8) {
        uint8_t tmp[8];
        be64_store(tmp, H[i / 8]);
        size_t n = (outlen - i < 8) ? outlen - i : 8;
        memcpy(out + i, tmp, n);
    }
}

void test_sha384(uint8_t out[48], const uint8_t *in, size_t inlen)
{
    uint64_t H[8] = {
        0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL,
        0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
        0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
        0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL,
    };
    sha512_core(H, out, 48, in, inlen);
}

void test_sha512(uint8_t out[64], const uint8_t *in, size_t inlen)
{
    uint64_t H[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
    };
    sha512_core(H, out, 64, in, inlen);
}

void test_sha512_224(uint8_t out[28], const uint8_t *in, size_t inlen)
{
    uint64_t H[8] = {
        0x8c3d37c819544da2ULL, 0x73e1996689dcd4d6ULL,
        0x1dfab7ae32ff9c82ULL, 0x679dd514582f9fcfULL,
        0x0f6d2b697bd44da8ULL, 0x77e36f7304c48942ULL,
        0x3f9d85a86a1d36c8ULL, 0x1112e6ad91d692a1ULL,
    };
    sha512_core(H, out, 28, in, inlen);
}

void test_sha512_256(uint8_t out[32], const uint8_t *in, size_t inlen)
{
    uint64_t H[8] = {
        0x22312194fc2bf72cULL, 0x9f555fa3c84c64c2ULL,
        0x2393b86b6f53b151ULL, 0x963877195940eabdULL,
        0x96283ee2a88effe3ULL, 0xbe5e1e2553863992ULL,
        0x2b0199fc2c85b8aaULL, 0x0eb72ddc81c52ca2ULL,
    };
    sha512_core(H, out, 32, in, inlen);
}
