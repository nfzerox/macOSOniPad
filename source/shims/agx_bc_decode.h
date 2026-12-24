#ifndef AGX_BC_DECODE_H
#define AGX_BC_DECODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Metal MTLPixelFormat constants (macOS/iOS ABI) */
enum {
    AGX_PF_R8Unorm           = 10,
    AGX_PF_R8Snorm           = 12,
    AGX_PF_RG8Unorm          = 30,
    AGX_PF_RG8Snorm          = 32,
    AGX_PF_RGBA8Unorm        = 70,
    AGX_PF_RGBA8Unorm_sRGB   = 71,
    AGX_PF_RGBA16Float       = 115,

    AGX_PF_BC1_RGBA          = 130,
    AGX_PF_BC1_RGBA_sRGB     = 131,
    AGX_PF_BC2_RGBA          = 132,
    AGX_PF_BC2_RGBA_sRGB     = 133,
    AGX_PF_BC3_RGBA          = 134,
    AGX_PF_BC3_RGBA_sRGB     = 135,
    AGX_PF_BC4_RUnorm        = 140,
    AGX_PF_BC4_RSnorm        = 141,
    AGX_PF_BC5_RGUnorm       = 142,
    AGX_PF_BC5_RGSnorm       = 143,
    AGX_PF_BC6H_RGBFloat     = 150,
    AGX_PF_BC6H_RGBUfloat    = 151,
    AGX_PF_BC7_RGBAUnorm     = 152,
    AGX_PF_BC7_RGBAUnorm_sRGB = 153,
};

#ifdef __cplusplus
extern "C" {
#endif

/* Returns the uncompressed backing MTLPixelFormat for a BC format, or 0 if not BC. */
uint64_t agx_bc_backing_format(uint64_t bc_fmt);

/* Bytes per compressed 4x4 block (8 for BC1/BC4, 16 for BC2/BC3/BC5/BC6H/BC7, 0 if not BC). */
size_t agx_bc_block_bytes(uint64_t bc_fmt);

/* Bytes per uncompressed output pixel (1 for BC4, 2 for BC5, 4 for BC1/2/3/7, 8 for BC6H). */
size_t agx_bc_dst_pixel_bytes(uint64_t bc_fmt);

/*
 * Decode a 2D/3D BC-compressed region (width x height x depth texels) into a tightly
 * packed uncompressed buffer (dst_bpr = width * dst_bpp, dst_bpi = dst_bpr * height).
 * Handles non-multiple-of-4 mip tail dimensions (1x1, 2x2, 3x3, etc.) cleanly.
 * Returns true on success.
 */
bool agx_bc_decode_region(uint64_t bc_fmt,
                          const uint8_t *src,
                          size_t src_bpr,
                          size_t src_bpi,
                          uint8_t *dst,
                          size_t dst_bpr,
                          size_t dst_bpi,
                          size_t width,
                          size_t height,
                          size_t depth);

#ifdef __cplusplus
}
#endif

#endif /* AGX_BC_DECODE_H */
