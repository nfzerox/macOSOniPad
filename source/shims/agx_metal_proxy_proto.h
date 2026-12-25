/*
 * agx_metal_proxy_proto.h — Wire protocol between the thin x86_64
 * AGXMetal plugin slice and the native arm64e agx_metal_proxy daemon.
 *
 * Transport: XPC Mach service (com.macosonipad.agx_metal_proxy).
 *   - MTLBuffer (shared/managed): zero-copy via xpc_shmem + newBufferWithBytesNoCopy
 *   - MTLTexture (IOSurface):     zero-copy via IOSurfaceID + IOSurfaceLookup
 *   - MTLCommandBuffer:           batched binary opcode stream sent on commit
 */

#ifndef AGX_METAL_PROXY_PROTO_H
#define AGX_METAL_PROXY_PROTO_H

#include <stdint.h>

#define AGX_PROXY_DEFAULT_SERVICE "com.macosonipad.agx_metal_proxy"

/* Top-level XPC request opcodes ("op" uint64) */
enum {
    AGX_OP_GET_DEVICE_INFO        = 1,
    AGX_OP_RELEASE_OBJ            = 2,
    AGX_OP_NEW_COMMAND_QUEUE      = 3,
    AGX_OP_NEW_BUFFER             = 4,
    AGX_OP_NEW_TEXTURE            = 5,
    AGX_OP_NEW_TEXTURE_IOSURFACE  = 6,
    AGX_OP_NEW_TEXTURE_VIEW       = 7,
    AGX_OP_NEW_BUFFER_TEXTURE     = 8,
    AGX_OP_TEX_REPLACE_REGION     = 9,
    AGX_OP_TEX_GET_BYTES          = 10,
    AGX_OP_NEW_SAMPLER            = 11,
    AGX_OP_NEW_DEPTH_STENCIL      = 12,
    AGX_OP_NEW_LIBRARY_SOURCE     = 13,
    AGX_OP_NEW_LIBRARY_DATA       = 14,
    AGX_OP_NEW_FUNCTION           = 15,
    AGX_OP_NEW_COMPUTE_PSO        = 16,
    AGX_OP_NEW_RENDER_PSO         = 17,
    AGX_OP_NEW_FENCE              = 18,
    AGX_OP_NEW_EVENT              = 19,
    AGX_OP_NEW_SHARED_EVENT       = 20,
    AGX_OP_SHARED_EVENT_SIGNAL    = 21,
    AGX_OP_SHARED_EVENT_VALUE     = 22,
    AGX_OP_NEW_HEAP               = 23,
    AGX_OP_HEAP_NEW_BUFFER        = 24,
    AGX_OP_HEAP_NEW_TEXTURE       = 25,
    AGX_OP_COMMIT_CMD_BUF         = 26,
    AGX_OP_BUFFER_DID_MODIFY      = 27,
    AGX_OP_NEW_STITCHED_LIBRARY   = 28,
    AGX_OP_NEW_DYNAMIC_LIBRARY    = 29,
    AGX_OP_NEW_BINARY_ARCHIVE     = 30,
    AGX_OP_BINARY_ARCHIVE_ADD     = 31,
    AGX_OP_BINARY_ARCHIVE_SERIAL  = 32,
    AGX_OP_NEW_ARG_ENCODER        = 33,
    AGX_OP_ARG_ENCODER_ENCODE     = 34,
    AGX_OP_QUEUE_CONTROL          = 35,
    AGX_OP_HEAP_QUERY             = 36,
    AGX_OP_SHARED_EVENT_WAIT      = 37,
    AGX_OP_RESOURCE_WAIT_COMPLETE = 38,
    AGX_OP_NEW_FUNCTION_GLIR      = 39,
    AGX_OP_NEW_FUNCTION_PLUGIN_DATA = 40,
};

/* Binary command stream opcodes packed inside "cmds" xpc_data on commit */
enum {
    /* Command buffer level */
    AGX_CMD_END                        = 0x00,
    AGX_CMD_ENCODE_SIGNAL_EVENT        = 0x01, /* u64 event_id, u64 value */
    AGX_CMD_ENCODE_WAIT_EVENT          = 0x02, /* u64 event_id, u64 value */

    /* Render command encoder */
    AGX_CMD_BEGIN_RENDER               = 0x10, /* AgxRenderPassWire */
    AGX_CMD_END_ENCODING               = 0x11,
    AGX_CMD_R_SET_PSO                  = 0x12, /* u64 pso_id */
    AGX_CMD_R_SET_DS                   = 0x13, /* u64 ds_id */
    AGX_CMD_R_SET_VIEWPORT             = 0x14, /* u32 count, AgxViewportWire[count] */
    AGX_CMD_R_SET_SCISSOR              = 0x15, /* u32 count, AgxScissorWire[count] */
    AGX_CMD_R_SET_CULL_MODE            = 0x16, /* u32 cull */
    AGX_CMD_R_SET_FRONT_FACING         = 0x17, /* u32 winding */
    AGX_CMD_R_SET_DEPTH_CLIP           = 0x18, /* u32 mode */
    AGX_CMD_R_SET_DEPTH_BIAS           = 0x19, /* f32 bias, f32 slope, f32 clamp */
    AGX_CMD_R_SET_FILL_MODE            = 0x1A, /* u32 mode */
    AGX_CMD_R_SET_BLEND_COLOR          = 0x1B, /* f32 r, g, b, a */
    AGX_CMD_R_SET_STENCIL_REF          = 0x1C, /* u32 front, u32 back */
    AGX_CMD_R_SET_VERTEX_BUF           = 0x1D, /* u32 idx, u64 buf_id, u64 off */
    AGX_CMD_R_SET_VERTEX_BUF_OFF       = 0x1E, /* u32 idx, u64 off */
    AGX_CMD_R_SET_VERTEX_BYTES         = 0x1F, /* u32 idx, u32 len, u8 bytes[len] */
    AGX_CMD_R_SET_VERTEX_TEX           = 0x20, /* u32 idx, u64 tex_id */
    AGX_CMD_R_SET_VERTEX_SAMP          = 0x21, /* u32 idx, u64 samp_id */
    AGX_CMD_R_SET_FRAG_BUF             = 0x22, /* u32 idx, u64 buf_id, u64 off */
    AGX_CMD_R_SET_FRAG_BUF_OFF         = 0x23, /* u32 idx, u64 off */
    AGX_CMD_R_SET_FRAG_BYTES           = 0x24, /* u32 idx, u32 len, u8 bytes[len] */
    AGX_CMD_R_SET_FRAG_TEX             = 0x25, /* u32 idx, u64 tex_id */
    AGX_CMD_R_SET_FRAG_SAMP            = 0x26, /* u32 idx, u64 samp_id */
    AGX_CMD_R_DRAW_PRIMITIVES          = 0x27, /* u32 type, u32 vstart, u32 vcnt, u32 icnt, u32 base_inst */
    AGX_CMD_R_DRAW_INDEXED             = 0x28, /* u32 type, u32 icnt, u32 idxtype, u64 ibuf, u64 ioff, u32 instcnt, i32 basev, u32 basei */
    AGX_CMD_R_DRAW_INDIRECT            = 0x29, /* u32 type, u64 buf, u64 off */
    AGX_CMD_R_DRAW_INDEXED_INDIRECT    = 0x2A, /* u32 type, u32 idxtype, u64 ibuf, u64 ioff, u64 indbuf, u64 indoff */
    AGX_CMD_R_UPDATE_FENCE             = 0x2B, /* u64 fence_id, u32 stages */
    AGX_CMD_R_WAIT_FENCE               = 0x2C, /* u64 fence_id, u32 stages */
    AGX_CMD_R_MEMORY_BARRIER           = 0x2D, /* u32 scope, u32 after, u32 before */
    AGX_CMD_R_USE_RESOURCE             = 0x2E, /* u64 res_id, u32 usage, u32 stages */
    AGX_CMD_R_SET_VISIBILITY_MODE      = 0x2F, /* u32 mode, u64 offset */
    AGX_CMD_R_SET_VERTEX_SAMP_LOD      = 0x30, /* u32 idx, u64 samp_id, f32 lodMin, f32 lodMax */
    AGX_CMD_R_SET_FRAG_SAMP_LOD        = 0x31, /* u32 idx, u64 samp_id, f32 lodMin, f32 lodMax */
    AGX_CMD_R_SET_COLOR_STORE          = 0x32, /* u32 idx, u32 action, u32 opts */
    AGX_CMD_R_SET_DEPTH_STORE          = 0x33, /* u32 action, u32 opts */
    AGX_CMD_R_SET_STENCIL_STORE        = 0x34, /* u32 action, u32 opts */
    AGX_CMD_R_USE_HEAP                 = 0x35, /* u64 heap_id, u32 stages */
    AGX_CMD_R_SET_TG_MEM               = 0x36, /* u32 idx, u32 len, u32 offset */
    AGX_CMD_R_DISPATCH_TILE            = 0x37, /* 3x u64 threadsPerTile */
    AGX_CMD_R_SET_TILE_BUF             = 0x38, /* u32 idx, u64 buf_id, u64 off */
    AGX_CMD_R_SET_TILE_BYTES           = 0x39, /* u32 idx, u32 len, u8 bytes[len] */
    AGX_CMD_R_SET_TILE_TEX             = 0x3A, /* u32 idx, u64 tex_id */
    AGX_CMD_R_SET_TILE_SAMP            = 0x3B, /* u32 idx, u64 samp_id */
    AGX_CMD_R_SET_TESS_BUF             = 0x3C, /* u64 buf_id, u64 off, u32 stride */
    AGX_CMD_R_SET_TESS_SCALE           = 0x3D, /* f32 scale */
    AGX_CMD_R_DRAW_PATCHES             = 0x3E, /* u32 ncp, u32 pstart, u32 pcnt, u64 pbuf, u64 poff, u32 icnt, u32 bi */
    AGX_CMD_R_DRAW_INDEXED_PATCHES     = 0x3F, /* u32 ncp, u32 pstart, u32 pcnt, u64 pbuf, u64 poff, u64 cpbuf, u64 cpoff, u32 icnt, u32 bi */

    /* Compute command encoder */
    AGX_CMD_BEGIN_COMPUTE              = 0x40, /* u32 dispatch_type */
    AGX_CMD_C_SET_PSO                  = 0x41, /* u64 pso_id */
    AGX_CMD_C_SET_BUF                  = 0x42, /* u32 idx, u64 buf_id, u64 off */
    AGX_CMD_C_SET_BUF_OFF              = 0x43, /* u32 idx, u64 off */
    AGX_CMD_C_SET_BYTES                = 0x44, /* u32 idx, u32 len, u8 bytes[len] */
    AGX_CMD_C_SET_TEX                  = 0x45, /* u32 idx, u64 tex_id */
    AGX_CMD_C_SET_SAMP                 = 0x46, /* u32 idx, u64 samp_id */
    AGX_CMD_C_SET_TG_MEM               = 0x47, /* u32 idx, u32 len */
    AGX_CMD_C_DISPATCH_TG              = 0x48, /* 6x u64 (tg w,h,d, threadsPerTG w,h,d) */
    AGX_CMD_C_DISPATCH_THREADS         = 0x49, /* 6x u64 (threads w,h,d, threadsPerTG w,h,d) */
    AGX_CMD_C_DISPATCH_INDIRECT        = 0x4A, /* u64 buf, u64 off, 3x u64 tptg */
    AGX_CMD_C_MEMORY_BARRIER           = 0x4B, /* u32 scope */
    AGX_CMD_C_UPDATE_FENCE             = 0x4C, /* u64 fence_id */
    AGX_CMD_C_WAIT_FENCE               = 0x4D, /* u64 fence_id */
    AGX_CMD_C_USE_RESOURCE             = 0x4E, /* u64 res_id, u32 usage */
    AGX_CMD_C_SET_STAGE_IN_REGION      = 0x4F, /* 6x u64 */
    AGX_CMD_C_SET_SAMP_LOD             = 0x50, /* u32 idx, u64 samp_id, f32 lodMin, f32 lodMax */
    AGX_CMD_C_USE_HEAP                 = 0x51, /* u64 heap_id */
    AGX_CMD_R_SET_VERTEX_AMP           = 0x52, /* u32 count, AgxVertexAmpWire[count] */
    AGX_CMD_R_SET_LINE_WIDTH           = 0x53, /* f32 width */
    AGX_CMD_R_SET_POINT_SIZE           = 0x54, /* f32 size */
    AGX_CMD_R_SET_PROVOKING_VERTEX     = 0x55, /* u32 mode */
    AGX_CMD_R_SET_PRIM_RESTART         = 0x56, /* u32 enabled, u32 index */
    AGX_CMD_R_SET_GL_BOOL_STATE        = 0x57, /* u32 which, u32 val */
    AGX_CMD_R_SET_RESOLVE_TEX          = 0x58, /* u32 kind(0=color,1=depth,2=stencil), u32 idx, u64 tex, u64 slice, u64 dp, u64 lvl, u32 yinv */

    /* Blit command encoder */
    AGX_CMD_BEGIN_BLIT                 = 0x60,
    AGX_CMD_B_COPY_BUF_TO_BUF          = 0x61, /* u64 sbuf, u64 soff, u64 dbuf, u64 doff, u64 sz */
    AGX_CMD_B_FILL_BUF                 = 0x62, /* u64 buf, u64 loc, u64 len, u8 val */
    AGX_CMD_B_COPY_TEX_TO_TEX          = 0x63, /* AgxCopyTexToTexWire */
    AGX_CMD_B_COPY_BUF_TO_TEX          = 0x64, /* AgxCopyBufTexWire */
    AGX_CMD_B_COPY_TEX_TO_BUF          = 0x65, /* AgxCopyBufTexWire */
    AGX_CMD_B_GEN_MIPMAPS              = 0x66, /* u64 tex_id */
    AGX_CMD_B_SYNC_RESOURCE            = 0x67, /* u64 res_id */
    AGX_CMD_B_UPDATE_FENCE             = 0x68, /* u64 fence_id */
    AGX_CMD_B_WAIT_FENCE               = 0x69, /* u64 fence_id */
    AGX_CMD_B_OPTIMIZE_TEX             = 0x6A, /* u64 tex_id, u32 mode */
    AGX_CMD_B_COPY_TEX_RANGE           = 0x6B, /* u64 st, ss, sl, dt, ds, dl, scnt, lcnt */
};

typedef struct __attribute__((packed)) {
    uint32_t viewport_idx_offset;
    uint32_t render_target_idx_offset;
} AgxVertexAmpWire;

typedef struct __attribute__((packed)) {
    uint64_t texture_type;
    uint64_t pixel_format;
    uint64_t width;
    uint64_t height;
    uint64_t depth;
    uint64_t mipmap_level_count;
    uint64_t sample_count;
    uint64_t array_length;
    uint64_t resource_options;
    uint64_t cpu_cache_mode;
    uint64_t storage_mode;
    uint64_t hazard_tracking_mode;
    uint64_t usage;
    uint8_t  allow_gpu_optimized;
    uint8_t  swizzle_r, swizzle_g, swizzle_b, swizzle_a;
    uint8_t  pad[3];
} AgxTexDescWire;

typedef struct __attribute__((packed)) {
    uint64_t tex_id;
    uint64_t level;
    uint64_t slice;
    uint64_t depth_plane;
    uint64_t resolve_tex_id;
    uint64_t resolve_level;
    uint64_t resolve_slice;
    uint64_t resolve_depth_plane;
    uint32_t load_action;
    uint32_t store_action;
    uint32_t store_action_opts;
    uint32_t pad;
    double   clear_r, clear_g, clear_b, clear_a;
} AgxColorAttachWire;

typedef struct __attribute__((packed)) {
    uint64_t tex_id;
    uint64_t level;
    uint64_t slice;
    uint64_t depth_plane;
    uint64_t resolve_tex_id;
    uint64_t resolve_level;
    uint64_t resolve_slice;
    uint64_t resolve_depth_plane;
    uint32_t load_action;
    uint32_t store_action;
    uint32_t store_action_opts;
    uint32_t resolve_filter;
    double   clear_depth;
    uint32_t clear_stencil;
    uint32_t pad;
} AgxDepthStencilAttachWire;

typedef struct __attribute__((packed)) {
    AgxColorAttachWire        color[8];
    AgxDepthStencilAttachWire depth;
    AgxDepthStencilAttachWire stencil;
    uint64_t visibility_buf_id;
    uint64_t render_target_array_length;
    uint64_t render_target_width;
    uint64_t render_target_height;
    uint64_t default_raster_sample_count;
} AgxRenderPassWire;

typedef struct __attribute__((packed)) {
    double originX, originY, width, height, znear, zfar;
} AgxViewportWire;

typedef struct __attribute__((packed)) {
    uint64_t x, y, width, height;
} AgxScissorWire;

typedef struct __attribute__((packed)) {
    uint64_t src_tex, src_slice, src_level;
    uint64_t sx, sy, sz;
    uint64_t sw, sh, sd;
    uint64_t dst_tex, dst_slice, dst_level;
    uint64_t dx, dy, dz;
} AgxCopyTexToTexWire;

typedef struct __attribute__((packed)) {
    uint64_t buf_id, buf_off, buf_bpr, buf_bpi;
    uint64_t sw, sh, sd;
    uint64_t tex_id, tex_slice, tex_level;
    uint64_t ox, oy, oz;
    uint64_t options;
} AgxCopyBufTexWire;

typedef struct __attribute__((packed)) {
    uint32_t min_filter, mag_filter, mip_filter;
    uint32_t max_anisotropy;
    uint32_t s_addr, t_addr, r_addr;
    uint32_t border_color;
    uint8_t  normalized_coords;
    uint8_t  support_arg_buffers;
    uint16_t pad;
    float    lod_min, lod_max;
    uint32_t compare_func;
    uint32_t pad2;
} AgxSamplerDescWire;

typedef struct __attribute__((packed)) {
    uint32_t stencil_compare;
    uint32_t stencil_fail;
    uint32_t depth_fail;
    uint32_t depth_stencil_pass;
    uint32_t read_mask;
    uint32_t write_mask;
} AgxStencilDescWire;

typedef struct __attribute__((packed)) {
    uint32_t depth_compare;
    uint8_t  depth_write;
    uint8_t  has_front_stencil;
    uint8_t  has_back_stencil;
    uint8_t  pad;
    AgxStencilDescWire front_stencil;
    AgxStencilDescWire back_stencil;
} AgxDepthStencilDescWire;

typedef struct __attribute__((packed)) {
    uint64_t pixel_format;
    uint8_t  blending_enabled;
    uint8_t  write_mask;
    uint16_t pad;
    uint32_t src_rgb, dst_rgb, op_rgb;
    uint32_t src_alpha, dst_alpha, op_alpha;
} AgxRenderPSOColorWire;

typedef struct __attribute__((packed)) {
    uint32_t format;
    uint32_t offset;
    uint32_t buffer_index;
    uint32_t attr_index;
} AgxVertexAttrWire;

typedef struct __attribute__((packed)) {
    uint32_t stride;
    uint32_t step_function;
    uint32_t step_rate;
    uint32_t layout_index;
} AgxVertexLayoutWire;

typedef struct __attribute__((packed)) {
    uint64_t vertex_fn_id;
    uint64_t fragment_fn_id;
    uint64_t depth_format;
    uint64_t stencil_format;
    uint64_t raster_sample_count;
    uint32_t input_primitive_topology;
    uint8_t  alpha_to_coverage;
    uint8_t  alpha_to_one;
    uint8_t  rasterization_enabled;
    uint8_t  support_icb;
    uint32_t num_attrs;
    uint32_t num_layouts;
    AgxRenderPSOColorWire color[8];
    AgxVertexAttrWire     attrs[31];
    AgxVertexLayoutWire   layouts[31];
} AgxRenderPSODescWire;

/* Device capability snapshot returned by AGX_OP_GET_DEVICE_INFO */
typedef struct __attribute__((packed)) {
    uint64_t registry_id;
    uint64_t recommended_max_working_set_size;
    uint64_t max_buffer_length;
    uint64_t max_threadgroup_memory_length;
    uint64_t max_threads_per_tg_w;
    uint64_t max_threads_per_tg_h;
    uint64_t max_threads_per_tg_d;
    uint64_t max_arg_buf_sampler_count;
    uint64_t arg_buffers_support;
    uint64_t rw_texture_support;
    uint64_t sparse_tile_size;
    uint64_t max_transfer_rate;
    uint32_t flags; /* bit0=unified, bit1=lowPower, bit2=headless, bit3=removable,
                     * bit4=bc, bit5=32bFloatFilter, bit6=32bMSAA, bit7=queryLOD,
                     * bit8=fnPtrs, bit9=dynLib, bit10=pullModel, bit11=bary, bit12=raytracing,
                     * bit13=depth24Stencil8 */
    uint32_t sample_count_mask; /* bit N = supportsTextureSampleCount:(1<<N) */
    uint64_t apple_family_mask; /* bit (f - 1001) for MTLGPUFamilyApple1..10 */
    uint64_t common_family_mask;/* bit (f - 3001) for MTLGPUFamilyCommon1..3 */
    uint64_t mac_family_mask;   /* bit (f - 2001) for MTLGPUFamilyMac1..2 */
    uint64_t metal_family_mask; /* bit (f - 5001) for MTLGPUFamilyMetal3..4 */
    uint64_t feature_set_mask;  /* bit f for featureSet 0..63 */
    uint64_t feature_profile;   /* real GPU's -[MTLDeviceSPI featureProfile] */
    uint32_t arch_cpu_type;
    uint32_t arch_cpu_subtype;
    uint64_t arch_driver_ver;
    char     arch_rev[32];
    char     name[128];
} AgxDeviceInfoWire;

#endif /* AGX_METAL_PROXY_PROTO_H */
