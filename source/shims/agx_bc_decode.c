/*
 * agx_bc_decode.c — Self-contained software BC1..BC7 (S3TC / RGTC / BPTC) 4x4 block
 * decoder for Apple G11/G12 Metal compatibility (AGXMetalA12 lacks hardware BC).
 *
 * Follows the Khronos Data Format Specification (BPTC / S3TC / RGTC) bit-for-bit.
 * Zero external dependencies; compiled into libagxa12_macos_glue.dylib.
 */

#include "agx_bc_decode.h"
#include <string.h>

uint64_t agx_bc_backing_format(uint64_t bc_fmt) {
    switch (bc_fmt) {
        case AGX_PF_BC1_RGBA:
        case AGX_PF_BC2_RGBA:
        case AGX_PF_BC3_RGBA:
        case AGX_PF_BC7_RGBAUnorm:
            return AGX_PF_RGBA8Unorm;
        case AGX_PF_BC1_RGBA_sRGB:
        case AGX_PF_BC2_RGBA_sRGB:
        case AGX_PF_BC3_RGBA_sRGB:
        case AGX_PF_BC7_RGBAUnorm_sRGB:
            return AGX_PF_RGBA8Unorm_sRGB;
        case AGX_PF_BC4_RUnorm:
            return AGX_PF_R8Unorm;
        case AGX_PF_BC4_RSnorm:
            return AGX_PF_R8Snorm;
        case AGX_PF_BC5_RGUnorm:
            return AGX_PF_RG8Unorm;
        case AGX_PF_BC5_RGSnorm:
            return AGX_PF_RG8Snorm;
        case AGX_PF_BC6H_RGBFloat:
        case AGX_PF_BC6H_RGBUfloat:
            return AGX_PF_RGBA16Float;
        default:
            return 0;
    }
}

size_t agx_bc_block_bytes(uint64_t bc_fmt) {
    switch (bc_fmt) {
        case AGX_PF_BC1_RGBA:
        case AGX_PF_BC1_RGBA_sRGB:
        case AGX_PF_BC4_RUnorm:
        case AGX_PF_BC4_RSnorm:
            return 8;
        case AGX_PF_BC2_RGBA:
        case AGX_PF_BC2_RGBA_sRGB:
        case AGX_PF_BC3_RGBA:
        case AGX_PF_BC3_RGBA_sRGB:
        case AGX_PF_BC5_RGUnorm:
        case AGX_PF_BC5_RGSnorm:
        case AGX_PF_BC6H_RGBFloat:
        case AGX_PF_BC6H_RGBUfloat:
        case AGX_PF_BC7_RGBAUnorm:
        case AGX_PF_BC7_RGBAUnorm_sRGB:
            return 16;
        default:
            return 0;
    }
}

size_t agx_bc_dst_pixel_bytes(uint64_t bc_fmt) {
    switch (bc_fmt) {
        case AGX_PF_BC4_RUnorm:
        case AGX_PF_BC4_RSnorm:
            return 1;
        case AGX_PF_BC5_RGUnorm:
        case AGX_PF_BC5_RGSnorm:
            return 2;
        case AGX_PF_BC1_RGBA:
        case AGX_PF_BC1_RGBA_sRGB:
        case AGX_PF_BC2_RGBA:
        case AGX_PF_BC2_RGBA_sRGB:
        case AGX_PF_BC3_RGBA:
        case AGX_PF_BC3_RGBA_sRGB:
        case AGX_PF_BC7_RGBAUnorm:
        case AGX_PF_BC7_RGBAUnorm_sRGB:
            return 4;
        case AGX_PF_BC6H_RGBFloat:
        case AGX_PF_BC6H_RGBUfloat:
            return 8;
        default:
            return 0;
    }
}

static inline uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t rd_u64(const uint8_t *p) {
    return (uint64_t)rd_u32(p) | ((uint64_t)rd_u32(p + 4) << 32);
}

/* ============================================================================
 * BC1 / BC2 / BC3 (S3TC / DXT1 / DXT3 / DXT5)
 * ============================================================================ */

static void rgb565_to_rgb8(uint16_t c, uint8_t out[3]) {
    uint8_t r = (uint8_t)((c >> 11) & 0x1fu);
    uint8_t g = (uint8_t)((c >> 5) & 0x3fu);
    uint8_t b = (uint8_t)(c & 0x1fu);
    out[0] = (uint8_t)((r << 3) | (r >> 2));
    out[1] = (uint8_t)((g << 2) | (g >> 4));
    out[2] = (uint8_t)((b << 3) | (b >> 2));
}

static void decode_bc1_color(const uint8_t *blk, uint8_t rgba[16][4], bool allow_punchthrough) {
    uint16_t c0 = rd_u16(blk);
    uint16_t c1 = rd_u16(blk + 2);
    uint8_t pal[4][4];
    rgb565_to_rgb8(c0, pal[0]); pal[0][3] = 255;
    rgb565_to_rgb8(c1, pal[1]); pal[1][3] = 255;

    if (!allow_punchthrough || c0 > c1) {
        for (int k = 0; k < 3; k++) {
            pal[2][k] = (uint8_t)((2 * pal[0][k] + pal[1][k] + 1) / 3);
            pal[3][k] = (uint8_t)((pal[0][k] + 2 * pal[1][k] + 1) / 3);
        }
        pal[2][3] = 255;
        pal[3][3] = 255;
    } else {
        for (int k = 0; k < 3; k++) {
            pal[2][k] = (uint8_t)((pal[0][k] + pal[1][k]) >> 1);
            pal[3][k] = 0;
        }
        pal[2][3] = 255;
        pal[3][3] = 0;
    }

    uint32_t idx = rd_u32(blk + 4);
    for (int i = 0; i < 16; i++) {
        uint32_t sel = (idx >> (2 * i)) & 3u;
        rgba[i][0] = pal[sel][0];
        rgba[i][1] = pal[sel][1];
        rgba[i][2] = pal[sel][2];
        rgba[i][3] = pal[sel][3];
    }
}

static void decode_bc4_unorm_block(const uint8_t *blk, uint8_t out[16]) {
    uint8_t a[8];
    a[0] = blk[0];
    a[1] = blk[1];
    if (a[0] > a[1]) {
        for (int k = 1; k <= 6; k++) {
            a[1 + k] = (uint8_t)(((7 - k) * a[0] + k * a[1] + 3) / 7);
        }
    } else {
        for (int k = 1; k <= 4; k++) {
            a[1 + k] = (uint8_t)(((5 - k) * a[0] + k * a[1] + 2) / 5);
        }
        a[6] = 0;
        a[7] = 255;
    }
    uint64_t bits = (uint64_t)blk[2] | ((uint64_t)blk[3] << 8) | ((uint64_t)blk[4] << 16) |
                    ((uint64_t)blk[5] << 24) | ((uint64_t)blk[6] << 32) | ((uint64_t)blk[7] << 40);
    for (int i = 0; i < 16; i++) {
        out[i] = a[(bits >> (3 * i)) & 7u];
    }
}

static void decode_bc4_snorm_block(const uint8_t *blk, int8_t out[16]) {
    int8_t a[8];
    a[0] = (int8_t)blk[0];
    a[1] = (int8_t)blk[1];
    int v0 = (a[0] == -128) ? -127 : a[0];
    int v1 = (a[1] == -128) ? -127 : a[1];
    a[0] = (int8_t)v0;
    a[1] = (int8_t)v1;
    if (v0 > v1) {
        for (int k = 1; k <= 6; k++) {
            int num = (7 - k) * v0 + k * v1;
            a[1 + k] = (int8_t)((num >= 0 ? (num + 3) : (num - 3)) / 7);
        }
    } else {
        for (int k = 1; k <= 4; k++) {
            int num = (5 - k) * v0 + k * v1;
            a[1 + k] = (int8_t)((num >= 0 ? (num + 2) : (num - 2)) / 5);
        }
        a[6] = -127;
        a[7] = 127;
    }
    uint64_t bits = (uint64_t)blk[2] | ((uint64_t)blk[3] << 8) | ((uint64_t)blk[4] << 16) |
                    ((uint64_t)blk[5] << 24) | ((uint64_t)blk[6] << 32) | ((uint64_t)blk[7] << 40);
    for (int i = 0; i < 16; i++) {
        out[i] = a[(bits >> (3 * i)) & 7u];
    }
}

static void decode_bc2_block(const uint8_t *blk, uint8_t rgba[16][4]) {
    decode_bc1_color(blk + 8, rgba, false);
    uint64_t abits = rd_u64(blk);
    for (int i = 0; i < 16; i++) {
        uint8_t a4 = (uint8_t)((abits >> (4 * i)) & 0xfu);
        rgba[i][3] = (uint8_t)((a4 << 4) | a4);
    }
}

static void decode_bc3_block(const uint8_t *blk, uint8_t rgba[16][4]) {
    uint8_t alpha[16];
    decode_bc4_unorm_block(blk, alpha);
    decode_bc1_color(blk + 8, rgba, false);
    for (int i = 0; i < 16; i++) {
        rgba[i][3] = alpha[i];
    }
}

/* ============================================================================
 * Bit reader for 128-bit BPTC blocks (BC6H & BC7)
 * ============================================================================ */

typedef struct {
    uint64_t lo;
    uint64_t hi;
    int pos;
} bit_reader_t;

static inline uint32_t br_read(bit_reader_t *br, int n) {
    if (n <= 0) return 0;
    int p = br->pos;
    br->pos = p + n;
    uint64_t val;
    if (p < 64) {
        val = br->lo >> p;
        if (p + n > 64) {
            val |= br->hi << (64 - p);
        }
    } else {
        val = br->hi >> (p - 64);
    }
    return (uint32_t)(val & ((1ULL << n) - 1ULL));
}

static inline uint32_t br_bits(uint64_t lo, uint64_t hi, int pos, int n) {
    bit_reader_t br = { lo, hi, pos };
    return br_read(&br, n);
}

/* ============================================================================
 * Khronos BPTC (BC7 / BC6H) Partition & Anchor Tables
 * ============================================================================ */

/* Packed 2-subset partition table (64 patterns x 16 1-bit entries; bit i = subset of texel i) */
static const uint16_t k_part2[64] = {
    0xCCCC, 0x8888, 0xEEEE, 0xECC8, 0xC880, 0xFEEC, 0xFEC8, 0xEC80,
    0xC800, 0xFFEC, 0xFE80, 0xE800, 0xFFE8, 0xFF00, 0xFFF0, 0xF000,
    0xF710, 0x008E, 0x7100, 0x08CE, 0x008C, 0x7310, 0x3100, 0x8CCE,
    0x088C, 0x3110, 0x6666, 0x366C, 0x17E8, 0x0FF0, 0x718E, 0x399C,
    0xAAAA, 0xF0F0, 0x5A5A, 0x33CC, 0x3C3C, 0x55AA, 0x9696, 0xA55A,
    0x73CE, 0x13C8, 0x324C, 0x3BDC, 0x6996, 0xC33C, 0x9966, 0x0660,
    0x0272, 0x04E4, 0x4E40, 0x2720, 0xC936, 0x936C, 0x39C6, 0x639C,
    0x9336, 0x9CC6, 0x817E, 0xE718, 0xCCF0, 0x0FCC, 0x7744, 0xEE22,
};

/* Packed 3-subset partition table (64 patterns x 16 2-bit entries; bits [2*i+1:2*i] = subset 0..2) */
static const uint32_t k_part3[64] = {
    0xAA685050u, 0x6A5A5040u, 0x5A5A4200u, 0x5450A0A8u,
    0xA5A50000u, 0xA0A05050u, 0x5555A0A0u, 0x5A5A5050u,
    0xAA550000u, 0xAA555500u, 0xAAAA5500u, 0x90909090u,
    0x94949494u, 0xA4A4A4A4u, 0xA9A59450u, 0x2A0A4250u,
    0xA5945040u, 0x0A425054u, 0xA5A5A500u, 0x55A0A0A0u,
    0xA8A85454u, 0x6A6A4040u, 0xA4A45000u, 0x1A1A0500u,
    0x0050A4A4u, 0xAAA59090u, 0x14696914u, 0x69691400u,
    0xA08585A0u, 0xAA821414u, 0x50A4A450u, 0x6A5A0200u,
    0xA9A58000u, 0x5090A0A8u, 0xA8A09050u, 0x24242424u,
    0x00AA5500u, 0x24924924u, 0x24499224u, 0x50A50A50u,
    0x500AA550u, 0xAAAA4444u, 0x66660000u, 0xA5A0A5A0u,
    0x50A050A0u, 0x69286928u, 0x44AAAA44u, 0x66666600u,
    0xAA444444u, 0x54A854A8u, 0x95809580u, 0x96969600u,
    0xA85454A8u, 0x80959580u, 0xAA141414u, 0x96960000u,
    0xAAAA1414u, 0xA05050A0u, 0xA0A5A5A0u, 0x96000000u,
    0x40804080u, 0xA9A8A9A8u, 0xAAAAAA44u, 0x2A4A5254u,
};

/* Second anchor index for 2-subset partitions (subset 1) */
static const uint8_t k_anchor2[64] = {
    15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
    15,  2,  8,  2,  2,  8,  8, 15,  2,  8,  2,  2,  8,  8,  2,  2,
    15, 15,  6,  8,  2,  8, 15, 15,  2,  8,  2,  2,  2, 15, 15,  6,
     6,  2,  6,  8, 15, 15,  2,  2, 15, 15, 15, 15, 15,  2,  2, 15,
};

/* Anchor indices for 3-subset partitions (subset 1 and subset 2) */
static const uint8_t k_anchor3a[64] = {
     3,  3, 15, 15,  8,  3, 15, 15,  8,  8,  6,  6,  6,  5,  3,  3,
     3,  3,  8, 15,  3,  3,  6, 10,  5,  8,  8,  6,  8,  5, 15, 15,
     8, 15,  3,  5,  6, 10,  8, 15, 15,  3, 15,  5, 15, 15, 15, 15,
     3, 15,  5,  5,  5,  8,  5, 10,  5, 10,  8, 13, 15, 12,  3,  3,
};

static const uint8_t k_anchor3b[64] = {
    15,  8,  8,  3, 15, 15,  3,  8, 15, 15, 15, 15, 15, 15, 15,  8,
    15,  8, 15,  3, 15,  8, 15,  8,  3, 15,  6, 10, 15, 15, 10,  8,
    15,  3, 15, 10, 10,  8,  9, 10,  6, 15,  8, 15,  3,  6,  6,  8,
    15,  3, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,  3, 15, 15,  8,
};

static const uint8_t k_weights2[4]  = { 0, 21, 43, 64 };
static const uint8_t k_weights3[8]  = { 0, 9, 18, 27, 37, 46, 55, 64 };
static const uint8_t k_weights4[16] = { 0, 4, 9, 13, 17, 21, 26, 30, 34, 38, 43, 47, 51, 55, 60, 64 };

static inline uint8_t bptc_interp(int e0, int e1, int w) {
    return (uint8_t)(((64 - w) * e0 + w * e1 + 32) >> 6);
}

/* ============================================================================
 * BC7 Decoder (Modes 0..7, full Khronos BPTC specification)
 * ============================================================================ */

typedef struct {
    uint8_t subsets;
    uint8_t part_bits;
    uint8_t rot_bits;
    uint8_t idx_sel_bits;
    uint8_t color_bits;
    uint8_t alpha_bits;
    uint8_t ep_pbits;
    uint8_t shared_pbits;
    uint8_t idx_bits;
    uint8_t idx2_bits;
} bc7_mode_t;

static const bc7_mode_t k_bc7_modes[8] = {
    /* M  NS PB RB IB CB AB EP SP  I1 I2 */
    { 3, 4, 0, 0, 4, 0, 1, 0, 3, 0 }, /* Mode 0 */
    { 2, 6, 0, 0, 6, 0, 0, 1, 3, 0 }, /* Mode 1 */
    { 3, 6, 0, 0, 5, 0, 0, 0, 2, 0 }, /* Mode 2 */
    { 2, 6, 0, 0, 7, 0, 1, 0, 2, 0 }, /* Mode 3 */
    { 1, 0, 2, 1, 5, 6, 0, 0, 2, 3 }, /* Mode 4 */
    { 1, 0, 2, 0, 7, 8, 0, 0, 2, 2 }, /* Mode 5 */
    { 1, 0, 0, 0, 7, 7, 1, 0, 4, 0 }, /* Mode 6 */
    { 2, 6, 0, 0, 5, 5, 1, 0, 2, 0 }, /* Mode 7 */
};

static inline uint8_t unquant_u8(uint32_t v, int bits) {
    v <<= (8 - bits);
    return (uint8_t)(v | (v >> bits));
}

static void decode_bc7_block(const uint8_t *blk, uint8_t rgba[16][4]) {
    uint64_t lo = rd_u64(blk);
    uint64_t hi = rd_u64(blk + 8);

    uint8_t b0 = blk[0];
    if (b0 == 0) {
        /* Reserved mode (bits 0..7 all zero): Khronos spec outputs (0, 0, 0, 0). */
        memset(rgba, 0, 64);
        return;
    }

    int mode = __builtin_ctz((unsigned)b0);
    const bc7_mode_t *m = &k_bc7_modes[mode];
    bit_reader_t br = { lo, hi, mode + 1 };

    uint32_t part    = br_read(&br, m->part_bits);
    uint32_t rot     = br_read(&br, m->rot_bits);
    uint32_t idx_sel = br_read(&br, m->idx_sel_bits);

    int n_ep = m->subsets * 2;
    uint32_t r[6], g[6], b[6], a[6];
    for (int i = 0; i < n_ep; i++) r[i] = br_read(&br, m->color_bits);
    for (int i = 0; i < n_ep; i++) g[i] = br_read(&br, m->color_bits);
    for (int i = 0; i < n_ep; i++) b[i] = br_read(&br, m->color_bits);
    for (int i = 0; i < n_ep; i++) {
        a[i] = m->alpha_bits ? br_read(&br, m->alpha_bits) : 255u;
    }

    int cb = m->color_bits;
    int ab = m->alpha_bits;
    if (m->ep_pbits) {
        for (int i = 0; i < n_ep; i++) {
            uint32_t p = br_read(&br, 1);
            r[i] = (r[i] << 1) | p;
            g[i] = (g[i] << 1) | p;
            b[i] = (b[i] << 1) | p;
            if (ab) a[i] = (a[i] << 1) | p;
        }
        cb += 1;
        if (ab) ab += 1;
    } else if (m->shared_pbits) {
        for (int s = 0; s < m->subsets; s++) {
            uint32_t p = br_read(&br, 1);
            for (int e = 0; e < 2; e++) {
                int i = s * 2 + e;
                r[i] = (r[i] << 1) | p;
                g[i] = (g[i] << 1) | p;
                b[i] = (b[i] << 1) | p;
            }
        }
        cb += 1;
    }

    uint8_t ep[6][4];
    for (int i = 0; i < n_ep; i++) {
        ep[i][0] = unquant_u8(r[i], cb);
        ep[i][1] = unquant_u8(g[i], cb);
        ep[i][2] = unquant_u8(b[i], cb);
        ep[i][3] = ab ? unquant_u8(a[i], ab) : 255;
    }

    uint8_t subset[16];
    int anchor[3] = { 0, -1, -1 };
    if (m->subsets == 1) {
        memset(subset, 0, sizeof(subset));
    } else if (m->subsets == 2) {
        uint16_t mask = k_part2[part & 63u];
        for (int i = 0; i < 16; i++) subset[i] = (uint8_t)((mask >> i) & 1u);
        anchor[1] = k_anchor2[part & 63u];
    } else {
        uint32_t mask = k_part3[part & 63u];
        for (int i = 0; i < 16; i++) subset[i] = (uint8_t)((mask >> (2 * i)) & 3u);
        anchor[1] = k_anchor3a[part & 63u];
        anchor[2] = k_anchor3b[part & 63u];
    }

    uint8_t idx1[16];
    uint8_t idx2[16];
    for (int i = 0; i < 16; i++) {
        bool is_anchor = (i == 0) || (i == anchor[1]) || (i == anchor[2]);
        idx1[i] = (uint8_t)br_read(&br, m->idx_bits - (is_anchor ? 1 : 0));
    }
    if (m->idx2_bits) {
        for (int i = 0; i < 16; i++) {
            idx2[i] = (uint8_t)br_read(&br, m->idx2_bits - (i == 0 ? 1 : 0));
        }
    }

    const uint8_t *w1_tab = (m->idx_bits == 2) ? k_weights2 :
                            (m->idx_bits == 3) ? k_weights3 : k_weights4;
    const uint8_t *w2_tab = (m->idx2_bits == 2) ? k_weights2 : k_weights3;

    for (int i = 0; i < 16; i++) {
        int s = subset[i];
        int e0 = s * 2;
        int e1 = e0 + 1;
        uint8_t wc, wa;
        if (m->idx2_bits == 0) {
            wc = wa = w1_tab[idx1[i]];
        } else if (idx_sel == 0) {
            wc = w1_tab[idx1[i]];
            wa = w2_tab[idx2[i]];
        } else {
            wc = w2_tab[idx2[i]];
            wa = w1_tab[idx1[i]];
        }

        uint8_t c[4];
        c[0] = bptc_interp(ep[e0][0], ep[e1][0], wc);
        c[1] = bptc_interp(ep[e0][1], ep[e1][1], wc);
        c[2] = bptc_interp(ep[e0][2], ep[e1][2], wc);
        c[3] = bptc_interp(ep[e0][3], ep[e1][3], wa);

        if (rot == 1) {
            uint8_t t = c[0]; c[0] = c[3]; c[3] = t;
        } else if (rot == 2) {
            uint8_t t = c[1]; c[1] = c[3]; c[3] = t;
        } else if (rot == 3) {
            uint8_t t = c[2]; c[2] = c[3]; c[3] = t;
        }

        rgba[i][0] = c[0];
        rgba[i][1] = c[1];
        rgba[i][2] = c[2];
        rgba[i][3] = c[3];
    }
}

/* ============================================================================
 * BC6H Decoder (Signed & Unsigned half-float HDR, Khronos BPTC specification)
 * ============================================================================ */

static inline int32_t sign_extend(uint32_t v, int bits) {
    uint32_t m = 1u << (bits - 1);
    return (int32_t)((v ^ m) - m);
}

static int32_t bc6h_unquant(int32_t v, int prec, bool is_signed) {
    if (!is_signed) {
        if (prec >= 15) return v;
        if (v == 0) return 0;
        if (v == ((1 << prec) - 1)) return 0xFFFF;
        return ((v << 16) + 0x8000) >> prec;
    } else {
        if (prec >= 16) return v;
        bool neg = (v < 0);
        if (neg) v = -v;
        int32_t uq;
        if (v == 0) uq = 0;
        else if (v >= ((1 << (prec - 1)) - 1)) uq = 0x7FFF;
        else uq = ((v << 15) + 0x4000) >> (prec - 1);
        return neg ? -uq : uq;
    }
}

static uint16_t bc6h_finish_unquant(int32_t v, bool is_signed) {
    if (!is_signed) {
        int32_t h = (v * 31) >> 6;
        if (h < 0) h = 0;
        if (h > 0x7BFF) h = 0x7BFF;
        return (uint16_t)h;
    } else {
        bool neg = (v < 0);
        if (neg) v = -v;
        int32_t h = (v * 31) >> 5;
        if (h > 0x7BFF) h = 0x7BFF;
        return (uint16_t)((neg ? 0x8000 : 0) | h);
    }
}

static void decode_bc6h_block(const uint8_t *blk, uint16_t out[16][4], bool is_signed) {
    uint64_t lo = rd_u64(blk);
    uint64_t hi = rd_u64(blk + 8);

    uint32_t m2 = (uint32_t)(lo & 3u);
    uint32_t m5 = (uint32_t)(lo & 0x1fu);

    int ep[4][3];
    memset(ep, 0, sizeof(ep));
    int prec = 0;
    int subsets = 2;
    bool transformed = true;
    int db[3] = { 0, 0, 0 };

    if (m2 == 0) {
        /* Mode 0 (2-bit 00): 10-bit, delta (5,5,5) */
        prec = 10; db[0] = db[1] = db[2] = 5;
        ep[0][0] = (int)br_bits(lo, hi, 5, 10);
        ep[0][1] = (int)br_bits(lo, hi, 15, 10);
        ep[0][2] = (int)br_bits(lo, hi, 25, 10);
        ep[1][0] = (int)br_bits(lo, hi, 35, 5);
        ep[1][1] = (int)br_bits(lo, hi, 45, 5);
        ep[1][2] = (int)br_bits(lo, hi, 55, 5);
        ep[2][0] = (int)br_bits(lo, hi, 65, 5);
        ep[2][1] = (int)(br_bits(lo, hi, 41, 4) | (br_bits(lo, hi, 2, 1) << 4));
        ep[2][2] = (int)(br_bits(lo, hi, 61, 4) | (br_bits(lo, hi, 3, 1) << 4));
        ep[3][0] = (int)br_bits(lo, hi, 71, 5);
        ep[3][1] = (int)(br_bits(lo, hi, 51, 4) | (br_bits(lo, hi, 40, 1) << 4));
        ep[3][2] = (int)(br_bits(lo, hi, 50, 1) | (br_bits(lo, hi, 60, 1) << 1) |
                         (br_bits(lo, hi, 70, 1) << 2) | (br_bits(lo, hi, 76, 1) << 3) |
                         (br_bits(lo, hi, 4, 1) << 4));
    } else if (m2 == 1) {
        /* Mode 1 (2-bit 01): 7-bit, delta (6,6,6) */
        prec = 7; db[0] = db[1] = db[2] = 6;
        ep[0][0] = (int)br_bits(lo, hi, 5, 7);
        ep[0][1] = (int)br_bits(lo, hi, 15, 7);
        ep[0][2] = (int)br_bits(lo, hi, 25, 7);
        ep[1][0] = (int)br_bits(lo, hi, 35, 6);
        ep[1][1] = (int)br_bits(lo, hi, 45, 6);
        ep[1][2] = (int)br_bits(lo, hi, 55, 6);
        ep[2][0] = (int)br_bits(lo, hi, 65, 6);
        ep[2][1] = (int)(br_bits(lo, hi, 41, 4) | (br_bits(lo, hi, 24, 1) << 4) | (br_bits(lo, hi, 2, 1) << 5));
        ep[2][2] = (int)(br_bits(lo, hi, 61, 4) | (br_bits(lo, hi, 14, 1) << 4) | (br_bits(lo, hi, 22, 1) << 5));
        ep[3][0] = (int)br_bits(lo, hi, 71, 6);
        ep[3][1] = (int)(br_bits(lo, hi, 51, 4) | (br_bits(lo, hi, 3, 2) << 4));
        ep[3][2] = (int)(br_bits(lo, hi, 12, 2) | (br_bits(lo, hi, 23, 1) << 2) |
                         (br_bits(lo, hi, 32, 1) << 3) | (br_bits(lo, hi, 34, 1) << 4) |
                         (br_bits(lo, hi, 33, 1) << 5));
    } else if (m5 == 0x02) {
        /* Mode 2: 11-bit, delta (5,4,4) */
        prec = 11; db[0] = 5; db[1] = 4; db[2] = 4;
        ep[0][0] = (int)(br_bits(lo, hi, 5, 10) | (br_bits(lo, hi, 40, 1) << 10));
        ep[0][1] = (int)(br_bits(lo, hi, 15, 10) | (br_bits(lo, hi, 49, 1) << 10));
        ep[0][2] = (int)(br_bits(lo, hi, 25, 10) | (br_bits(lo, hi, 59, 1) << 10));
        ep[1][0] = (int)br_bits(lo, hi, 35, 5);
        ep[1][1] = (int)br_bits(lo, hi, 45, 4);
        ep[1][2] = (int)br_bits(lo, hi, 55, 4);
        ep[2][0] = (int)br_bits(lo, hi, 65, 5);
        ep[2][1] = (int)br_bits(lo, hi, 41, 4);
        ep[2][2] = (int)br_bits(lo, hi, 61, 4);
        ep[3][0] = (int)br_bits(lo, hi, 71, 5);
        ep[3][1] = (int)br_bits(lo, hi, 51, 4);
        ep[3][2] = (int)(br_bits(lo, hi, 50, 1) | (br_bits(lo, hi, 60, 1) << 1) |
                         (br_bits(lo, hi, 70, 1) << 2) | (br_bits(lo, hi, 76, 1) << 3));
    } else if (m5 == 0x06) {
        /* Mode 3: 11-bit, delta (4,5,4) */
        prec = 11; db[0] = 4; db[1] = 5; db[2] = 4;
        ep[0][0] = (int)(br_bits(lo, hi, 5, 10) | (br_bits(lo, hi, 39, 1) << 10));
        ep[0][1] = (int)(br_bits(lo, hi, 15, 10) | (br_bits(lo, hi, 50, 1) << 10));
        ep[0][2] = (int)(br_bits(lo, hi, 25, 10) | (br_bits(lo, hi, 59, 1) << 10));
        ep[1][0] = (int)br_bits(lo, hi, 35, 4);
        ep[1][1] = (int)br_bits(lo, hi, 45, 5);
        ep[1][2] = (int)br_bits(lo, hi, 55, 4);
        ep[2][0] = (int)br_bits(lo, hi, 65, 4);
        ep[2][1] = (int)(br_bits(lo, hi, 41, 4) | (br_bits(lo, hi, 75, 1) << 4));
        ep[2][2] = (int)br_bits(lo, hi, 61, 4);
        ep[3][0] = (int)br_bits(lo, hi, 71, 4);
        ep[3][1] = (int)(br_bits(lo, hi, 51, 4) | (br_bits(lo, hi, 40, 1) << 4));
        ep[3][2] = (int)(br_bits(lo, hi, 69, 1) | (br_bits(lo, hi, 60, 1) << 1) |
                         (br_bits(lo, hi, 70, 1) << 2) | (br_bits(lo, hi, 76, 1) << 3));
    } else if (m5 == 0x0A) {
        /* Mode 4: 11-bit, delta (4,4,5) */
        prec = 11; db[0] = 4; db[1] = 4; db[2] = 5;
        ep[0][0] = (int)(br_bits(lo, hi, 5, 10) | (br_bits(lo, hi, 39, 1) << 10));
        ep[0][1] = (int)(br_bits(lo, hi, 15, 10) | (br_bits(lo, hi, 49, 1) << 10));
        ep[0][2] = (int)(br_bits(lo, hi, 25, 10) | (br_bits(lo, hi, 60, 1) << 10));
        ep[1][0] = (int)br_bits(lo, hi, 35, 4);
        ep[1][1] = (int)br_bits(lo, hi, 45, 4);
        ep[1][2] = (int)br_bits(lo, hi, 55, 5);
        ep[2][0] = (int)br_bits(lo, hi, 65, 4);
        ep[2][1] = (int)br_bits(lo, hi, 41, 4);
        ep[2][2] = (int)(br_bits(lo, hi, 61, 4) | (br_bits(lo, hi, 40, 1) << 4));
        ep[3][0] = (int)br_bits(lo, hi, 71, 4);
        ep[3][1] = (int)br_bits(lo, hi, 51, 4);
        ep[3][2] = (int)(br_bits(lo, hi, 50, 1) | (br_bits(lo, hi, 69, 1) << 1) |
                         (br_bits(lo, hi, 70, 1) << 2) | (br_bits(lo, hi, 76, 1) << 3) |
                         (br_bits(lo, hi, 75, 1) << 4));
    } else if (m5 == 0x0E) {
        /* Mode 5: 9-bit, delta (5,5,5) */
        prec = 9; db[0] = db[1] = db[2] = 5;
        ep[0][0] = (int)br_bits(lo, hi, 5, 9);
        ep[0][1] = (int)br_bits(lo, hi, 15, 9);
        ep[0][2] = (int)br_bits(lo, hi, 25, 9);
        ep[1][0] = (int)br_bits(lo, hi, 35, 5);
        ep[1][1] = (int)br_bits(lo, hi, 45, 5);
        ep[1][2] = (int)br_bits(lo, hi, 55, 5);
        ep[2][0] = (int)br_bits(lo, hi, 65, 5);
        ep[2][1] = (int)(br_bits(lo, hi, 41, 4) | (br_bits(lo, hi, 24, 1) << 4));
        ep[2][2] = (int)(br_bits(lo, hi, 61, 4) | (br_bits(lo, hi, 14, 1) << 4));
        ep[3][0] = (int)br_bits(lo, hi, 71, 5);
        ep[3][1] = (int)(br_bits(lo, hi, 51, 4) | (br_bits(lo, hi, 40, 1) << 4));
        ep[3][2] = (int)(br_bits(lo, hi, 50, 1) | (br_bits(lo, hi, 60, 1) << 1) |
                         (br_bits(lo, hi, 70, 1) << 2) | (br_bits(lo, hi, 76, 1) << 3) |
                         (br_bits(lo, hi, 34, 1) << 4));
    } else if (m5 == 0x12) {
        /* Mode 6: 8-bit, delta (6,5,5) */
        prec = 8; db[0] = 6; db[1] = 5; db[2] = 5;
        ep[0][0] = (int)br_bits(lo, hi, 5, 8);
        ep[0][1] = (int)br_bits(lo, hi, 15, 8);
        ep[0][2] = (int)br_bits(lo, hi, 25, 8);
        ep[1][0] = (int)br_bits(lo, hi, 35, 6);
        ep[1][1] = (int)br_bits(lo, hi, 45, 5);
        ep[1][2] = (int)br_bits(lo, hi, 55, 5);
        ep[2][0] = (int)br_bits(lo, hi, 65, 6);
        ep[2][1] = (int)(br_bits(lo, hi, 41, 4) | (br_bits(lo, hi, 24, 1) << 4));
        ep[2][2] = (int)(br_bits(lo, hi, 61, 4) | (br_bits(lo, hi, 14, 1) << 4));
        ep[3][0] = (int)br_bits(lo, hi, 71, 6);
        ep[3][1] = (int)(br_bits(lo, hi, 51, 4) | (br_bits(lo, hi, 13, 1) << 4));
        ep[3][2] = (int)(br_bits(lo, hi, 50, 1) | (br_bits(lo, hi, 60, 1) << 1) |
                         (br_bits(lo, hi, 23, 1) << 2) | (br_bits(lo, hi, 33, 1) << 3) |
                         (br_bits(lo, hi, 34, 1) << 4));
    } else if (m5 == 0x16) {
        /* Mode 7: 8-bit, delta (5,6,5) */
        prec = 8; db[0] = 5; db[1] = 6; db[2] = 5;
        ep[0][0] = (int)br_bits(lo, hi, 5, 8);
        ep[0][1] = (int)br_bits(lo, hi, 15, 8);
        ep[0][2] = (int)br_bits(lo, hi, 25, 8);
        ep[1][0] = (int)br_bits(lo, hi, 35, 5);
        ep[1][1] = (int)br_bits(lo, hi, 45, 6);
        ep[1][2] = (int)br_bits(lo, hi, 55, 5);
        ep[2][0] = (int)br_bits(lo, hi, 65, 5);
        ep[2][1] = (int)(br_bits(lo, hi, 41, 4) | (br_bits(lo, hi, 24, 1) << 4) | (br_bits(lo, hi, 23, 1) << 5));
        ep[2][2] = (int)(br_bits(lo, hi, 61, 4) | (br_bits(lo, hi, 14, 1) << 4));
        ep[3][0] = (int)br_bits(lo, hi, 71, 5);
        ep[3][1] = (int)(br_bits(lo, hi, 51, 4) | (br_bits(lo, hi, 40, 1) << 4) | (br_bits(lo, hi, 33, 1) << 5));
        ep[3][2] = (int)(br_bits(lo, hi, 13, 1) | (br_bits(lo, hi, 60, 1) << 1) |
                         (br_bits(lo, hi, 70, 1) << 2) | (br_bits(lo, hi, 76, 1) << 3) |
                         (br_bits(lo, hi, 34, 1) << 4));
    } else if (m5 == 0x1A) {
        /* Mode 8: 8-bit, delta (5,5,6) */
        prec = 8; db[0] = 5; db[1] = 5; db[2] = 6;
        ep[0][0] = (int)br_bits(lo, hi, 5, 8);
        ep[0][1] = (int)br_bits(lo, hi, 15, 8);
        ep[0][2] = (int)br_bits(lo, hi, 25, 8);
        ep[1][0] = (int)br_bits(lo, hi, 35, 5);
        ep[1][1] = (int)br_bits(lo, hi, 45, 5);
        ep[1][2] = (int)br_bits(lo, hi, 55, 6);
        ep[2][0] = (int)br_bits(lo, hi, 65, 5);
        ep[2][1] = (int)(br_bits(lo, hi, 41, 4) | (br_bits(lo, hi, 24, 1) << 4));
        ep[2][2] = (int)(br_bits(lo, hi, 61, 4) | (br_bits(lo, hi, 14, 1) << 4) | (br_bits(lo, hi, 23, 1) << 5));
        ep[3][0] = (int)br_bits(lo, hi, 71, 5);
        ep[3][1] = (int)(br_bits(lo, hi, 51, 4) | (br_bits(lo, hi, 40, 1) << 4));
        ep[3][2] = (int)(br_bits(lo, hi, 50, 1) | (br_bits(lo, hi, 13, 1) << 1) |
                         (br_bits(lo, hi, 70, 1) << 2) | (br_bits(lo, hi, 76, 1) << 3) |
                         (br_bits(lo, hi, 34, 1) << 4) | (br_bits(lo, hi, 33, 1) << 5));
    } else if (m5 == 0x1E) {
        /* Mode 9: 6-bit untransformed, 2 subsets */
        prec = 6; transformed = false;
        ep[0][0] = (int)br_bits(lo, hi, 5, 6);
        ep[0][1] = (int)br_bits(lo, hi, 15, 6);
        ep[0][2] = (int)br_bits(lo, hi, 25, 6);
        ep[1][0] = (int)br_bits(lo, hi, 35, 6);
        ep[1][1] = (int)br_bits(lo, hi, 45, 6);
        ep[1][2] = (int)br_bits(lo, hi, 55, 6);
        ep[2][0] = (int)br_bits(lo, hi, 65, 6);
        ep[2][1] = (int)(br_bits(lo, hi, 41, 4) | (br_bits(lo, hi, 24, 1) << 4) | (br_bits(lo, hi, 21, 1) << 5));
        ep[2][2] = (int)(br_bits(lo, hi, 61, 4) | (br_bits(lo, hi, 14, 1) << 4) | (br_bits(lo, hi, 22, 1) << 5));
        ep[3][0] = (int)br_bits(lo, hi, 71, 6);
        ep[3][1] = (int)(br_bits(lo, hi, 51, 4) | (br_bits(lo, hi, 11, 1) << 4) | (br_bits(lo, hi, 31, 1) << 5));
        ep[3][2] = (int)(br_bits(lo, hi, 12, 2) | (br_bits(lo, hi, 23, 1) << 2) |
                         (br_bits(lo, hi, 32, 1) << 3) | (br_bits(lo, hi, 34, 1) << 4) |
                         (br_bits(lo, hi, 33, 1) << 5));
    } else if (m5 == 0x03) {
        /* Mode 10: 10-bit untransformed, 1 subset */
        prec = 10; subsets = 1; transformed = false;
        ep[0][0] = (int)br_bits(lo, hi, 5, 10);
        ep[0][1] = (int)br_bits(lo, hi, 15, 10);
        ep[0][2] = (int)br_bits(lo, hi, 25, 10);
        ep[1][0] = (int)br_bits(lo, hi, 35, 10);
        ep[1][1] = (int)br_bits(lo, hi, 45, 10);
        ep[1][2] = (int)br_bits(lo, hi, 55, 10);
    } else if (m5 == 0x07) {
        /* Mode 11: 11-bit, delta (9,9,9), 1 subset */
        prec = 11; subsets = 1; db[0] = db[1] = db[2] = 9;
        ep[0][0] = (int)(br_bits(lo, hi, 5, 10) | (br_bits(lo, hi, 44, 1) << 10));
        ep[0][1] = (int)(br_bits(lo, hi, 15, 10) | (br_bits(lo, hi, 54, 1) << 10));
        ep[0][2] = (int)(br_bits(lo, hi, 25, 10) | (br_bits(lo, hi, 64, 1) << 10));
        ep[1][0] = (int)br_bits(lo, hi, 35, 9);
        ep[1][1] = (int)br_bits(lo, hi, 45, 9);
        ep[1][2] = (int)br_bits(lo, hi, 55, 9);
    } else if (m5 == 0x0B) {
        /* Mode 12: 12-bit, delta (8,8,8), 1 subset */
        prec = 12; subsets = 1; db[0] = db[1] = db[2] = 8;
        ep[0][0] = (int)(br_bits(lo, hi, 5, 10) | (br_bits(lo, hi, 44, 1) << 10) | (br_bits(lo, hi, 43, 1) << 11));
        ep[0][1] = (int)(br_bits(lo, hi, 15, 10) | (br_bits(lo, hi, 54, 1) << 10) | (br_bits(lo, hi, 53, 1) << 11));
        ep[0][2] = (int)(br_bits(lo, hi, 25, 10) | (br_bits(lo, hi, 64, 1) << 10) | (br_bits(lo, hi, 63, 1) << 11));
        ep[1][0] = (int)br_bits(lo, hi, 35, 8);
        ep[1][1] = (int)br_bits(lo, hi, 45, 8);
        ep[1][2] = (int)br_bits(lo, hi, 55, 8);
    } else if (m5 == 0x0F) {
        /* Mode 13: 16-bit, delta (4,4,4), 1 subset */
        prec = 16; subsets = 1; db[0] = db[1] = db[2] = 4;
        ep[0][0] = (int)(br_bits(lo, hi, 5, 10) | (br_bits(lo, hi, 44, 1) << 10) | (br_bits(lo, hi, 43, 1) << 11) |
                         (br_bits(lo, hi, 42, 1) << 12) | (br_bits(lo, hi, 41, 1) << 13) |
                         (br_bits(lo, hi, 40, 1) << 14) | (br_bits(lo, hi, 39, 1) << 15));
        ep[0][1] = (int)(br_bits(lo, hi, 15, 10) | (br_bits(lo, hi, 54, 1) << 10) | (br_bits(lo, hi, 53, 1) << 11) |
                         (br_bits(lo, hi, 52, 1) << 12) | (br_bits(lo, hi, 51, 1) << 13) |
                         (br_bits(lo, hi, 50, 1) << 14) | (br_bits(lo, hi, 49, 1) << 15));
        ep[0][2] = (int)(br_bits(lo, hi, 25, 10) | (br_bits(lo, hi, 64, 1) << 10) | (br_bits(lo, hi, 63, 1) << 11) |
                         (br_bits(lo, hi, 62, 1) << 12) | (br_bits(lo, hi, 61, 1) << 13) |
                         (br_bits(lo, hi, 60, 1) << 14) | (br_bits(lo, hi, 59, 1) << 15));
        ep[1][0] = (int)br_bits(lo, hi, 35, 4);
        ep[1][1] = (int)br_bits(lo, hi, 45, 4);
        ep[1][2] = (int)br_bits(lo, hi, 55, 4);
    } else {
        /* Reserved BC6H mode: output (0, 0, 0, 1.0h) */
        for (int i = 0; i < 16; i++) {
            out[i][0] = 0; out[i][1] = 0; out[i][2] = 0; out[i][3] = 0x3C00;
        }
        return;
    }

    int n_ep = subsets * 2;
    if (is_signed) {
        for (int c = 0; c < 3; c++) ep[0][c] = sign_extend((uint32_t)ep[0][c], prec);
    }
    if (transformed) {
        int mask = (1 << prec) - 1;
        for (int i = 1; i < n_ep; i++) {
            for (int c = 0; c < 3; c++) {
                int d = sign_extend((uint32_t)ep[i][c], db[c]);
                int v = (ep[0][c] + d) & mask;
                ep[i][c] = is_signed ? sign_extend((uint32_t)v, prec) : v;
            }
        }
    } else if (is_signed) {
        for (int i = 1; i < n_ep; i++) {
            for (int c = 0; c < 3; c++) ep[i][c] = sign_extend((uint32_t)ep[i][c], prec);
        }
    }

    for (int i = 0; i < n_ep; i++) {
        for (int c = 0; c < 3; c++) ep[i][c] = bc6h_unquant(ep[i][c], prec, is_signed);
    }

    bit_reader_t br = { lo, hi, (subsets == 2) ? 82 : 65 };
    uint32_t part = (subsets == 2) ? br_bits(lo, hi, 77, 5) : 0;
    uint16_t pmask = (subsets == 2) ? k_part2[part & 31u] : 0;
    int anchor1 = (subsets == 2) ? k_anchor2[part & 31u] : -1;
    int idx_bits = (subsets == 2) ? 3 : 4;
    const uint8_t *wtab = (subsets == 2) ? k_weights3 : k_weights4;

    for (int i = 0; i < 16; i++) {
        int s = (subsets == 2) ? ((pmask >> i) & 1) : 0;
        bool is_anchor = (i == 0) || (i == anchor1);
        uint32_t idx = br_read(&br, idx_bits - (is_anchor ? 1 : 0));
        int w = wtab[idx];
        int e0 = s * 2;
        int e1 = e0 + 1;
        for (int c = 0; c < 3; c++) {
            int32_t interp = ((64 - w) * ep[e0][c] + w * ep[e1][c] + 32) >> 6;
            out[i][c] = bc6h_finish_unquant(interp, is_signed);
        }
        out[i][3] = 0x3C00; /* 1.0 in IEEE 754 binary16 */
    }
}

/* ============================================================================
 * Region-level BC1..BC7 dispatcher
 * ============================================================================ */

/* Keep full block rows constant-sized so the compiler can inline the copies.
 * Only the right edge of a partial block needs a variable byte count. */
static inline void store_bc_block(uint8_t *dst, size_t stride, const void *pixels,
                                  size_t rows, size_t cols, size_t bpp) {
    const uint8_t *src = pixels;
    if (cols == 4) {
        for (size_t r = 0; r < rows; ++r)
            memcpy(dst + r * stride, src + r * 4 * bpp, 4 * bpp);
    } else {
        for (size_t r = 0; r < rows; ++r)
            memcpy(dst + r * stride, src + r * 4 * bpp, cols * bpp);
    }
}

bool agx_bc_decode_region(uint64_t bc_fmt,
                          const uint8_t *src,
                          size_t src_bpr,
                          size_t src_bpi,
                          uint8_t *dst,
                          size_t dst_bpr,
                          size_t dst_bpi,
                          size_t width,
                          size_t height,
                          size_t depth) {
    size_t blk_bytes = agx_bc_block_bytes(bc_fmt);
    size_t dst_bpp = agx_bc_dst_pixel_bytes(bc_fmt);
    if (!blk_bytes || !dst_bpp || !src || !dst || !width || !height || !depth) {
        return false;
    }

    size_t bx_count = (width + 3u) >> 2;
    size_t by_count = (height + 3u) >> 2;
    if (src_bpr == 0) src_bpr = bx_count * blk_bytes;
    if (src_bpi == 0) src_bpi = by_count * src_bpr;
    if (dst_bpr == 0) dst_bpr = width * dst_bpp;
    if (dst_bpi == 0) dst_bpi = height * dst_bpr;

    for (size_t z = 0; z < depth; z++) {
        const uint8_t *src_slice = src + z * src_bpi;
        uint8_t *dst_slice = dst + z * dst_bpi;

        for (size_t by = 0; by < by_count; by++) {
            const uint8_t *src_row = src_slice + by * src_bpr;
            size_t py0 = by * 4u;
            size_t rows = (height - py0 < 4u) ? (height - py0) : 4u;

            for (size_t bx = 0; bx < bx_count; bx++) {
                const uint8_t *blk = src_row + bx * blk_bytes;
                size_t px0 = bx * 4u;
                size_t cols = (width - px0 < 4u) ? (width - px0) : 4u;

                switch (bc_fmt) {
                    case AGX_PF_BC1_RGBA:
                    case AGX_PF_BC1_RGBA_sRGB: {
                        uint8_t px[16][4];
                        decode_bc1_color(blk, px, true);
                        store_bc_block(dst_slice + py0 * dst_bpr + px0 * sizeof(px[0]),
                                       dst_bpr, px, rows, cols, sizeof(px[0]));
                        break;
                    }
                    case AGX_PF_BC2_RGBA:
                    case AGX_PF_BC2_RGBA_sRGB: {
                        uint8_t px[16][4];
                        decode_bc2_block(blk, px);
                        store_bc_block(dst_slice + py0 * dst_bpr + px0 * sizeof(px[0]),
                                       dst_bpr, px, rows, cols, sizeof(px[0]));
                        break;
                    }
                    case AGX_PF_BC3_RGBA:
                    case AGX_PF_BC3_RGBA_sRGB: {
                        uint8_t px[16][4];
                        decode_bc3_block(blk, px);
                        store_bc_block(dst_slice + py0 * dst_bpr + px0 * sizeof(px[0]),
                                       dst_bpr, px, rows, cols, sizeof(px[0]));
                        break;
                    }
                    case AGX_PF_BC4_RUnorm: {
                        uint8_t px[16];
                        decode_bc4_unorm_block(blk, px);
                        store_bc_block(dst_slice + py0 * dst_bpr + px0 * sizeof(px[0]),
                                       dst_bpr, px, rows, cols, sizeof(px[0]));
                        break;
                    }
                    case AGX_PF_BC4_RSnorm: {
                        int8_t px[16];
                        decode_bc4_snorm_block(blk, px);
                        store_bc_block(dst_slice + py0 * dst_bpr + px0 * sizeof(px[0]),
                                       dst_bpr, px, rows, cols, sizeof(px[0]));
                        break;
                    }
                    case AGX_PF_BC5_RGUnorm: {
                        uint8_t r_ch[16], g_ch[16], px[16][2];
                        decode_bc4_unorm_block(blk, r_ch);
                        decode_bc4_unorm_block(blk + 8, g_ch);
                        for (int i = 0; i < 16; i++) { px[i][0] = r_ch[i]; px[i][1] = g_ch[i]; }
                        store_bc_block(dst_slice + py0 * dst_bpr + px0 * sizeof(px[0]),
                                       dst_bpr, px, rows, cols, sizeof(px[0]));
                        break;
                    }
                    case AGX_PF_BC5_RGSnorm: {
                        int8_t r_ch[16], g_ch[16], px[16][2];
                        decode_bc4_snorm_block(blk, r_ch);
                        decode_bc4_snorm_block(blk + 8, g_ch);
                        for (int i = 0; i < 16; i++) { px[i][0] = r_ch[i]; px[i][1] = g_ch[i]; }
                        store_bc_block(dst_slice + py0 * dst_bpr + px0 * sizeof(px[0]),
                                       dst_bpr, px, rows, cols, sizeof(px[0]));
                        break;
                    }
                    case AGX_PF_BC6H_RGBFloat:
                    case AGX_PF_BC6H_RGBUfloat: {
                        uint16_t px[16][4];
                        decode_bc6h_block(blk, px, bc_fmt == AGX_PF_BC6H_RGBFloat);
                        store_bc_block(dst_slice + py0 * dst_bpr + px0 * sizeof(px[0]),
                                       dst_bpr, px, rows, cols, sizeof(px[0]));
                        break;
                    }
                    case AGX_PF_BC7_RGBAUnorm:
                    case AGX_PF_BC7_RGBAUnorm_sRGB: {
                        uint8_t px[16][4];
                        decode_bc7_block(blk, px);
                        store_bc_block(dst_slice + py0 * dst_bpr + px0 * sizeof(px[0]),
                                       dst_bpr, px, rows, cols, sizeof(px[0]));
                        break;
                    }
                    default:
                        return false;
                }
            }
        }
    }
    return true;
}
