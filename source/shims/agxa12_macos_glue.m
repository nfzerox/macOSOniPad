/*
 * agxa12_macos_glue.m - Scoped Objective-C compatibility category loaded ONLY by
 * transplanted iPadOS AGXMetalA12.bundle / AGXMetalA13.bundle via
 * LC_LOAD_DYLIB (@loader_path/../Frameworks/libagxa12_macos_glue.dylib).
 *
 * Bridges missing macOS MTLDeviceSPI selectors, Metal 4 encoder barriers,
 * framebuffer fetch capability, and a transparent zero-overhead-for-non-BC
 * software BC1..BC7 texture fallback for apps that hardcode BC pixel formats
 * without checking device.supportsBCTextureCompression.
 * Zero global DYLD_INSERT_LIBRARIES.
 */

#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <os/log.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "agx_bc_decode.h"

/* Exact Metal ABI geometry structs (no Metal.framework link dependency) */
typedef struct {
    uint64_t x;
    uint64_t y;
    uint64_t z;
} AgxMTLOrigin;

typedef struct {
    uint64_t width;
    uint64_t height;
    uint64_t depth;
} AgxMTLSize;

typedef struct {
    AgxMTLOrigin origin;
    AgxMTLSize size;
} AgxMTLRegion;

typedef struct {
    uint64_t size;
    uint64_t align;
} AgxMTLSizeAndAlign;

/* ============================================================================
 * Compact lock-protected pointer -> logical BC MTLPixelFormat map
 * Fast path for non-BC processes is a single relaxed atomic load (~1 ns).
 * ============================================================================ */

typedef struct {
    uintptr_t key;   /* 0 = empty, 1 = tombstone */
    uint64_t  fmt;
} agx_bc_slot_t;

static os_unfair_lock g_bc_lock = OS_UNFAIR_LOCK_INIT;
static agx_bc_slot_t *g_bc_slots = NULL;
static size_t g_bc_cap = 0;
static size_t g_bc_used = 0;
static _Atomic uint32_t g_bc_active_count = 0;

static inline size_t agx_ptr_hash(uintptr_t p) {
    uint64_t x = (uint64_t)p;
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return (size_t)x;
}

static void agx_bc_map_rehash_locked(size_t new_cap) {
    agx_bc_slot_t *ns = (agx_bc_slot_t *)calloc(new_cap, sizeof(agx_bc_slot_t));
    if (!ns) return;
    size_t mask = new_cap - 1;
    size_t live = 0;
    for (size_t i = 0; i < g_bc_cap; i++) {
        uintptr_t k = g_bc_slots[i].key;
        if (k > 1) {
            size_t idx = agx_ptr_hash(k) & mask;
            while (ns[idx].key != 0) idx = (idx + 1) & mask;
            ns[idx] = g_bc_slots[i];
            live++;
        }
    }
    free(g_bc_slots);
    g_bc_slots = ns;
    g_bc_cap = new_cap;
    g_bc_used = live;
}

static void agx_bc_map_set(const void *tex, uint64_t bc_fmt) {
    if (!tex || !bc_fmt) return;
    uintptr_t key = (uintptr_t)tex;
    os_unfair_lock_lock(&g_bc_lock);
    if (g_bc_cap == 0) {
        agx_bc_map_rehash_locked(64);
    } else if ((g_bc_used + 1) * 4 >= g_bc_cap * 3) {
        agx_bc_map_rehash_locked(g_bc_cap * 2);
    }
    if (g_bc_slots && g_bc_cap > 0) {
        size_t mask = g_bc_cap - 1;
        size_t idx = agx_ptr_hash(key) & mask;
        size_t first_tomb = (size_t)-1;
        while (g_bc_slots[idx].key != 0) {
            if (g_bc_slots[idx].key == key) {
                g_bc_slots[idx].fmt = bc_fmt;
                os_unfair_lock_unlock(&g_bc_lock);
                return;
            }
            if (g_bc_slots[idx].key == 1 && first_tomb == (size_t)-1) {
                first_tomb = idx;
            }
            idx = (idx + 1) & mask;
        }
        size_t dst = (first_tomb != (size_t)-1) ? first_tomb : idx;
        if (g_bc_slots[dst].key == 0) g_bc_used++;
        g_bc_slots[dst].key = key;
        g_bc_slots[dst].fmt = bc_fmt;
        atomic_fetch_add_explicit(&g_bc_active_count, 1, memory_order_relaxed);
    }
    os_unfair_lock_unlock(&g_bc_lock);
}

static uint64_t agx_bc_map_get(const void *tex) {
    if (!tex || atomic_load_explicit(&g_bc_active_count, memory_order_relaxed) == 0) {
        return 0;
    }
    uintptr_t key = (uintptr_t)tex;
    uint64_t fmt = 0;
    os_unfair_lock_lock(&g_bc_lock);
    if (g_bc_slots && g_bc_cap > 0) {
        size_t mask = g_bc_cap - 1;
        size_t idx = agx_ptr_hash(key) & mask;
        while (g_bc_slots[idx].key != 0) {
            if (g_bc_slots[idx].key == key) {
                fmt = g_bc_slots[idx].fmt;
                break;
            }
            idx = (idx + 1) & mask;
        }
    }
    os_unfair_lock_unlock(&g_bc_lock);
    return fmt;
}

static void agx_bc_map_remove(const void *tex) {
    if (!tex || atomic_load_explicit(&g_bc_active_count, memory_order_relaxed) == 0) {
        return;
    }
    uintptr_t key = (uintptr_t)tex;
    os_unfair_lock_lock(&g_bc_lock);
    if (g_bc_slots && g_bc_cap > 0) {
        size_t mask = g_bc_cap - 1;
        size_t idx = agx_ptr_hash(key) & mask;
        while (g_bc_slots[idx].key != 0) {
            if (g_bc_slots[idx].key == key) {
                g_bc_slots[idx].key = 1; /* tombstone */
                g_bc_slots[idx].fmt = 0;
                atomic_fetch_sub_explicit(&g_bc_active_count, 1, memory_order_relaxed);
                break;
            }
            idx = (idx + 1) & mask;
        }
    }
    os_unfair_lock_unlock(&g_bc_lock);
}

/* ============================================================================
 * Cached selectors & swizzled BC fallback hooks (A12 + A13)
 * ============================================================================ */

static SEL s_sel_pixelFormat;
static SEL s_sel_setPixelFormat;
static SEL s_sel_copy;
static SEL s_sel_contents;
static SEL s_sel_device;
static SEL s_sel_newBuffer;

static void agx_init_sels(void) {
    static bool inited = false;
    if (inited) return;
    s_sel_pixelFormat    = sel_registerName("pixelFormat");
    s_sel_setPixelFormat = sel_registerName("setPixelFormat:");
    s_sel_copy           = sel_registerName("copy");
    s_sel_contents       = sel_registerName("contents");
    s_sel_device         = sel_registerName("device");
    s_sel_newBuffer      = sel_registerName("newBufferWithLength:options:");
    inited = true;
}

static inline uint64_t agx_desc_bc_format(__unsafe_unretained id desc, uint64_t *out_backing) {
    if (!desc) return 0;
    uint64_t fmt = ((uint64_t (*)(id, SEL))objc_msgSend)(desc, s_sel_pixelFormat);
    if (__builtin_expect(fmt < AGX_PF_BC1_RGBA || fmt > AGX_PF_BC7_RGBAUnorm_sRGB, 1)) {
        return 0;
    }
    uint64_t backing = agx_bc_backing_format(fmt);
    if (!backing) return 0;
    if (out_backing) *out_backing = backing;
    return fmt;
}

static inline id agx_clone_desc_with_format(__unsafe_unretained id desc, uint64_t backing_fmt) {
    /* [desc copy] returns +1 retained object; transfer to ARC via __bridge_transfer. */
    void *raw = ((void *(*)(id, SEL))objc_msgSend)(desc, s_sel_copy);
    id cloned = (__bridge_transfer id)raw;
    if (cloned) {
        ((void (*)(id, SEL, uint64_t))objc_msgSend)(cloned, s_sel_setPixelFormat, backing_fmt);
    }
    return cloned;
}

/* Per-family original IMP tables (index 0 = A12, index 1 = A13) */
typedef void *(*new_tex_imp_t)(__unsafe_unretained id, SEL, __unsafe_unretained id);
typedef void *(*new_tex_iosurf_imp_t)(__unsafe_unretained id, SEL, __unsafe_unretained id, void *, uint64_t);
typedef void *(*new_tex_iosurf_slice_imp_t)(__unsafe_unretained id, SEL, __unsafe_unretained id, void *, uint64_t, uint64_t);
typedef void *(*new_heap_tex_off_imp_t)(__unsafe_unretained id, SEL, __unsafe_unretained id, uint64_t);
typedef AgxMTLSizeAndAlign (*heap_size_imp_t)(__unsafe_unretained id, SEL, __unsafe_unretained id);
typedef void (*replace_region_imp_t)(__unsafe_unretained id, SEL, AgxMTLRegion, uint64_t, uint64_t,
                                     const void *, uint64_t, uint64_t);
typedef void (*dealloc_imp_t)(__unsafe_unretained id, SEL);
typedef void (*blit_buf_tex_imp_t)(__unsafe_unretained id, SEL, __unsafe_unretained id, uint64_t,
                                   uint64_t, uint64_t, AgxMTLSize, __unsafe_unretained id,
                                   uint64_t, uint64_t, AgxMTLOrigin);
typedef void (*blit_buf_tex_opt_imp_t)(__unsafe_unretained id, SEL, __unsafe_unretained id, uint64_t,
                                       uint64_t, uint64_t, AgxMTLSize, __unsafe_unretained id,
                                       uint64_t, uint64_t, AgxMTLOrigin, uint64_t);

static new_tex_imp_t              g_orig_dev_new_tex[2];
static new_tex_iosurf_imp_t       g_orig_dev_new_tex_iosurf[2];
static new_tex_iosurf_slice_imp_t g_orig_dev_new_tex_iosurf_slice[2];
static heap_size_imp_t        g_orig_dev_heap_size[2];
static new_tex_imp_t          g_orig_heap_new_tex[2];
static new_heap_tex_off_imp_t g_orig_heap_new_tex_off[2];
static replace_region_imp_t   g_orig_tex_replace[2];
static dealloc_imp_t          g_orig_tex_dealloc[2];
static blit_buf_tex_imp_t     g_orig_blit_buf_tex[2];
static blit_buf_tex_opt_imp_t g_orig_blit_buf_tex_opt[2];

static void *agx_dev_new_tex_common(int fam, __unsafe_unretained id self, SEL _cmd, __unsafe_unretained id desc) {
    uint64_t backing = 0;
    uint64_t bc_fmt = agx_desc_bc_format(desc, &backing);
    if (__builtin_expect(bc_fmt == 0, 1)) {
        return g_orig_dev_new_tex[fam](self, _cmd, desc);
    }
    id cloned = agx_clone_desc_with_format(desc, backing);
    void *tex = g_orig_dev_new_tex[fam](self, _cmd, cloned ? cloned : desc);
    if (tex) agx_bc_map_set(tex, bc_fmt);
    return tex;
}

static void *agx_a12_dev_new_tex(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id desc) {
    return agx_dev_new_tex_common(0, self, _cmd, desc);
}
static void *agx_a13_dev_new_tex(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id desc) {
    return agx_dev_new_tex_common(1, self, _cmd, desc);
}

/*
 * IOSurface Metal texture compatibility fallback for WindowServer / QuartzCore /
 * AirPlay virtual displays (`&w4a` BGRA10_XR, `&BGA`, `420v`, linear/uncompressed
 * virtual display surfaces, or macOS MTLStorageModeManaged descriptors).
 * On G11/G12 GPUs, AGX rejects:
 *   - compressed IOSurfaces with PixelFormatView (0x10), ShaderWrite (0x02), or
 *     allowGPUOptimizedContents=NO;
 *   - linear / virtual-display IOSurfaces with allowGPUOptimizedContents=YES,
 *     MTLStorageModeManaged (1), or unsupported RenderTarget usage.
 */
static id agx_clone_desc_for_iosurface(__unsafe_unretained id desc, int mode) {
    static SEL s_usage = NULL, s_setUsage = NULL, s_setOpt = NULL, s_setFbo = NULL;
    static SEL s_storage = NULL, s_setStorage = NULL;
    if (!s_usage) {
        s_usage      = sel_registerName("usage");
        s_setUsage   = sel_registerName("setUsage:");
        s_setOpt     = sel_registerName("setAllowGPUOptimizedContents:");
        s_setFbo     = sel_registerName("setFramebufferOnly:");
        s_storage    = sel_registerName("storageMode");
        s_setStorage = sel_registerName("setStorageMode:");
    }
    void *raw = ((void *(*)(id, SEL))objc_msgSend)(desc, s_sel_copy);
    id cloned = (__bridge_transfer id)raw;
    if (!cloned) return nil;
    uint64_t usage = ((uint64_t (*)(id, SEL))objc_msgSend)(cloned, s_usage);
    if (class_respondsToSelector(object_getClass(cloned), s_storage) &&
        class_respondsToSelector(object_getClass(cloned), s_setStorage)) {
        uint64_t sm = ((uint64_t (*)(id, SEL))objc_msgSend)(cloned, s_storage);
        if (sm == 1ULL /* MTLStorageModeManaged */) {
            ((void (*)(id, SEL, uint64_t))objc_msgSend)(cloned, s_setStorage, 0ULL /* Shared */);
        }
    }
    uint64_t safe_usage;
    bool allow_opt;
    bool fbo;
    if (mode == 0) {
        safe_usage = (usage & ~0x12ULL /* ~PixelFormatView & ~ShaderWrite */) | 1ULL;
        allow_opt = true;
        fbo = false;
    } else if (mode == 1) {
        safe_usage = 5ULL; /* ShaderRead | RenderTarget */
        allow_opt = true;
        fbo = true;
    } else if (mode == 2) {
        safe_usage = 5ULL; /* ShaderRead | RenderTarget, linear/non-optimized */
        allow_opt = false;
        fbo = false;
    } else {
        safe_usage = 1ULL; /* ShaderRead only, linear */
        allow_opt = false;
        fbo = false;
    }
    ((void (*)(id, SEL, uint64_t))objc_msgSend)(cloned, s_setUsage, safe_usage);
    if (class_respondsToSelector(object_getClass(cloned), s_setOpt)) {
        ((void (*)(id, SEL, bool))objc_msgSend)(cloned, s_setOpt, allow_opt);
    }
    if (class_respondsToSelector(object_getClass(cloned), s_setFbo)) {
        ((void (*)(id, SEL, bool))objc_msgSend)(cloned, s_setFbo, fbo);
    }
    return cloned;
}

static void agx_log_iosurf_tex_failure(__unsafe_unretained id desc, uint64_t plane) {
    static _Atomic uint32_t s_log_cnt = 0;
    if (atomic_fetch_add_explicit(&s_log_cnt, 1, memory_order_relaxed) >= 16) return;
    static SEL s_w = NULL, s_h = NULL, s_u = NULL, s_sm = NULL;
    if (!s_w) {
        s_w  = sel_registerName("width");
        s_h  = sel_registerName("height");
        s_u  = sel_registerName("usage");
        s_sm = sel_registerName("storageMode");
    }
    uint64_t fmt = ((uint64_t (*)(id, SEL))objc_msgSend)(desc, s_sel_pixelFormat);
    uint64_t w   = ((uint64_t (*)(id, SEL))objc_msgSend)(desc, s_w);
    uint64_t h   = ((uint64_t (*)(id, SEL))objc_msgSend)(desc, s_h);
    uint64_t u   = ((uint64_t (*)(id, SEL))objc_msgSend)(desc, s_u);
    uint64_t sm  = ((uint64_t (*)(id, SEL))objc_msgSend)(desc, s_sm);
    os_log_error(OS_LOG_DEFAULT,
                 "[agxa12-glue] newTextureWithDescriptor:iosurface:plane: failed fmt=%llu %llux%llu usage=0x%llx sm=%llu plane=%llu",
                 fmt, w, h, u, sm, plane);
}

static void *agx_dev_new_tex_iosurf_common(int fam, __unsafe_unretained id self, SEL _cmd,
                                           __unsafe_unretained id desc, void *surf, uint64_t plane) {
    void *tex = g_orig_dev_new_tex_iosurf[fam](self, _cmd, desc, surf, plane);
    if (__builtin_expect(tex != NULL || !desc || !surf, 1)) {
        return tex;
    }
    for (int mode = 0; mode < 4 && !tex; mode++) {
        id c = agx_clone_desc_for_iosurface(desc, mode);
        if (c) tex = g_orig_dev_new_tex_iosurf[fam](self, _cmd, c, surf, plane);
    }
    if (!tex) agx_log_iosurf_tex_failure(desc, plane);
    return tex;
}

static void *agx_a12_dev_new_tex_iosurf(__unsafe_unretained id self, SEL _cmd,
                                        __unsafe_unretained id desc, void *surf, uint64_t plane) {
    return agx_dev_new_tex_iosurf_common(0, self, _cmd, desc, surf, plane);
}
static void *agx_a13_dev_new_tex_iosurf(__unsafe_unretained id self, SEL _cmd,
                                        __unsafe_unretained id desc, void *surf, uint64_t plane) {
    return agx_dev_new_tex_iosurf_common(1, self, _cmd, desc, surf, plane);
}

static void *agx_dev_new_tex_iosurf_slice_common(int fam, __unsafe_unretained id self, SEL _cmd,
                                                 __unsafe_unretained id desc, void *surf,
                                                 uint64_t plane, uint64_t slice) {
    void *tex = g_orig_dev_new_tex_iosurf_slice[fam](self, _cmd, desc, surf, plane, slice);
    if (__builtin_expect(tex != NULL || !desc || !surf, 1)) {
        return tex;
    }
    for (int mode = 0; mode < 4 && !tex; mode++) {
        id c = agx_clone_desc_for_iosurface(desc, mode);
        if (c) tex = g_orig_dev_new_tex_iosurf_slice[fam](self, _cmd, c, surf, plane, slice);
    }
    if (!tex) agx_log_iosurf_tex_failure(desc, plane);
    return tex;
}

static void *agx_a12_dev_new_tex_iosurf_slice(__unsafe_unretained id self, SEL _cmd,
                                              __unsafe_unretained id desc, void *surf,
                                              uint64_t plane, uint64_t slice) {
    return agx_dev_new_tex_iosurf_slice_common(0, self, _cmd, desc, surf, plane, slice);
}
static void *agx_a13_dev_new_tex_iosurf_slice(__unsafe_unretained id self, SEL _cmd,
                                              __unsafe_unretained id desc, void *surf,
                                              uint64_t plane, uint64_t slice) {
    return agx_dev_new_tex_iosurf_slice_common(1, self, _cmd, desc, surf, plane, slice);
}

static AgxMTLSizeAndAlign agx_dev_heap_size_common(int fam, __unsafe_unretained id self, SEL _cmd, __unsafe_unretained id desc) {
    uint64_t backing = 0;
    uint64_t bc_fmt = agx_desc_bc_format(desc, &backing);
    if (__builtin_expect(bc_fmt == 0, 1)) {
        return g_orig_dev_heap_size[fam](self, _cmd, desc);
    }
    id cloned = agx_clone_desc_with_format(desc, backing);
    return g_orig_dev_heap_size[fam](self, _cmd, cloned ? cloned : desc);
}

static AgxMTLSizeAndAlign agx_a12_dev_heap_size(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id desc) {
    return agx_dev_heap_size_common(0, self, _cmd, desc);
}
static AgxMTLSizeAndAlign agx_a13_dev_heap_size(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id desc) {
    return agx_dev_heap_size_common(1, self, _cmd, desc);
}

static void *agx_heap_new_tex_common(int fam, __unsafe_unretained id self, SEL _cmd, __unsafe_unretained id desc) {
    uint64_t backing = 0;
    uint64_t bc_fmt = agx_desc_bc_format(desc, &backing);
    if (__builtin_expect(bc_fmt == 0, 1)) {
        return g_orig_heap_new_tex[fam](self, _cmd, desc);
    }
    id cloned = agx_clone_desc_with_format(desc, backing);
    void *tex = g_orig_heap_new_tex[fam](self, _cmd, cloned ? cloned : desc);
    if (tex) agx_bc_map_set(tex, bc_fmt);
    return tex;
}

static void *agx_a12_heap_new_tex(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id desc) {
    return agx_heap_new_tex_common(0, self, _cmd, desc);
}
static void *agx_a13_heap_new_tex(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id desc) {
    return agx_heap_new_tex_common(1, self, _cmd, desc);
}

static void *agx_heap_new_tex_off_common(int fam, __unsafe_unretained id self, SEL _cmd,
                                         __unsafe_unretained id desc, uint64_t offset) {
    uint64_t backing = 0;
    uint64_t bc_fmt = agx_desc_bc_format(desc, &backing);
    if (__builtin_expect(bc_fmt == 0, 1)) {
        return g_orig_heap_new_tex_off[fam](self, _cmd, desc, offset);
    }
    id cloned = agx_clone_desc_with_format(desc, backing);
    void *tex = g_orig_heap_new_tex_off[fam](self, _cmd, cloned ? cloned : desc, offset);
    if (tex) agx_bc_map_set(tex, bc_fmt);
    return tex;
}

static void *agx_a12_heap_new_tex_off(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id desc, uint64_t offset) {
    return agx_heap_new_tex_off_common(0, self, _cmd, desc, offset);
}
static void *agx_a13_heap_new_tex_off(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id desc, uint64_t offset) {
    return agx_heap_new_tex_off_common(1, self, _cmd, desc, offset);
}

static void agx_tex_replace_common(int fam, __unsafe_unretained id self, SEL _cmd,
                                   AgxMTLRegion region, uint64_t level, uint64_t slice,
                                   const void *pixelBytes, uint64_t bytesPerRow, uint64_t bytesPerImage) {
    uint64_t bc_fmt = agx_bc_map_get((__bridge const void *)self);
    if (__builtin_expect(bc_fmt == 0, 1)) {
        g_orig_tex_replace[fam](self, _cmd, region, level, slice, pixelBytes, bytesPerRow, bytesPerImage);
        return;
    }
    size_t w = (size_t)region.size.width;
    size_t h = (size_t)region.size.height;
    size_t d = (size_t)(region.size.depth ? region.size.depth : 1);
    size_t bpp = agx_bc_dst_pixel_bytes(bc_fmt);
    if (!w || !h || !bpp || !pixelBytes || w > 16384 || h > 16384 || d > 2048) {
        g_orig_tex_replace[fam](self, _cmd, region, level, slice, pixelBytes, bytesPerRow, bytesPerImage);
        return;
    }
    size_t dst_bpr = w * bpp;
    size_t dst_bpi = dst_bpr * h;
    size_t total = dst_bpi * d;
    uint8_t stack_buf[4096];
    uint8_t *dst = (total <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(total);
    if (!dst) {
        g_orig_tex_replace[fam](self, _cmd, region, level, slice, pixelBytes, bytesPerRow, bytesPerImage);
        return;
    }
    if (agx_bc_decode_region(bc_fmt, (const uint8_t *)pixelBytes,
                             (size_t)bytesPerRow, (size_t)bytesPerImage,
                             dst, dst_bpr, dst_bpi, w, h, d)) {
        g_orig_tex_replace[fam](self, _cmd, region, level, slice, dst,
                                (uint64_t)dst_bpr, (uint64_t)(d > 1 ? dst_bpi : 0));
    } else {
        g_orig_tex_replace[fam](self, _cmd, region, level, slice, pixelBytes, bytesPerRow, bytesPerImage);
    }
    if (dst != stack_buf) free(dst);
}

static void agx_a12_tex_replace(__unsafe_unretained id self, SEL _cmd, AgxMTLRegion region,
                                uint64_t level, uint64_t slice, const void *bytes,
                                uint64_t bpr, uint64_t bpi) {
    agx_tex_replace_common(0, self, _cmd, region, level, slice, bytes, bpr, bpi);
}
static void agx_a13_tex_replace(__unsafe_unretained id self, SEL _cmd, AgxMTLRegion region,
                                uint64_t level, uint64_t slice, const void *bytes,
                                uint64_t bpr, uint64_t bpi) {
    agx_tex_replace_common(1, self, _cmd, region, level, slice, bytes, bpr, bpi);
}

static void agx_a12_tex_dealloc(__unsafe_unretained id self, SEL _cmd) {
    agx_bc_map_remove((__bridge const void *)self);
    g_orig_tex_dealloc[0](self, _cmd);
}
static void agx_a13_tex_dealloc(__unsafe_unretained id self, SEL _cmd) {
    agx_bc_map_remove((__bridge const void *)self);
    g_orig_tex_dealloc[1](self, _cmd);
}

static id agx_decode_bc_staging_buffer(uint64_t bc_fmt,
                                       __unsafe_unretained id srcBuf,
                                       uint64_t srcOffset,
                                       uint64_t srcBpr,
                                       uint64_t srcBpi,
                                       AgxMTLSize srcSize,
                                       __unsafe_unretained id dstTex,
                                       uint64_t *outBpr,
                                       uint64_t *outBpi) {
    if (!srcBuf || !dstTex) return nil;
    const uint8_t *srcBase = ((const uint8_t *(*)(id, SEL))objc_msgSend)(srcBuf, s_sel_contents);
    if (!srcBase) return nil;
    size_t w = (size_t)srcSize.width;
    size_t h = (size_t)srcSize.height;
    size_t d = (size_t)(srcSize.depth ? srcSize.depth : 1);
    size_t bpp = agx_bc_dst_pixel_bytes(bc_fmt);
    if (!w || !h || !bpp || w > 16384 || h > 16384 || d > 2048) return nil;

    /* Align staging row pitch to 256 bytes for optimal GPU blit DMA. */
    size_t dst_bpr = ((w * bpp) + 255u) & ~(size_t)255u;
    size_t dst_bpi = dst_bpr * h;
    size_t total = dst_bpi * d;

    __unsafe_unretained id dev = ((id (*)(id, SEL))objc_msgSend)(dstTex, s_sel_device);
    if (!dev) return nil;
    /* newBufferWithLength:options: returns +1 retained MTLBuffer (MTLResourceStorageModeShared = 0). */
    void *rawBuf = ((void *(*)(id, SEL, uint64_t, uint64_t))objc_msgSend)(dev, s_sel_newBuffer, (uint64_t)total, 0ULL);
    id tmpBuf = (__bridge_transfer id)rawBuf;
    if (!tmpBuf) return nil;
    uint8_t *dstBase = ((uint8_t *(*)(id, SEL))objc_msgSend)(tmpBuf, s_sel_contents);
    if (!dstBase) return nil;

    if (!agx_bc_decode_region(bc_fmt, srcBase + srcOffset, (size_t)srcBpr, (size_t)srcBpi,
                              dstBase, dst_bpr, dst_bpi, w, h, d)) {
        return nil;
    }
    *outBpr = (uint64_t)dst_bpr;
    *outBpi = (uint64_t)(d > 1 ? dst_bpi : 0);
    return tmpBuf;
}

static void agx_blit_buf_tex_common(int fam, __unsafe_unretained id self, SEL _cmd,
                                    __unsafe_unretained id srcBuf, uint64_t srcOff,
                                    uint64_t srcBpr, uint64_t srcBpi, AgxMTLSize srcSize,
                                    __unsafe_unretained id dstTex, uint64_t dstSlice,
                                    uint64_t dstLevel, AgxMTLOrigin dstOrigin) {
    uint64_t bc_fmt = agx_bc_map_get((__bridge const void *)dstTex);
    if (__builtin_expect(bc_fmt == 0, 1)) {
        g_orig_blit_buf_tex[fam](self, _cmd, srcBuf, srcOff, srcBpr, srcBpi, srcSize,
                                 dstTex, dstSlice, dstLevel, dstOrigin);
        return;
    }
    uint64_t decBpr = 0, decBpi = 0;
    id tmpBuf = agx_decode_bc_staging_buffer(bc_fmt, srcBuf, srcOff, srcBpr, srcBpi, srcSize,
                                             dstTex, &decBpr, &decBpi);
    if (tmpBuf) {
        g_orig_blit_buf_tex[fam](self, _cmd, tmpBuf, 0, decBpr, decBpi, srcSize,
                                 dstTex, dstSlice, dstLevel, dstOrigin);
    } else {
        g_orig_blit_buf_tex[fam](self, _cmd, srcBuf, srcOff, srcBpr, srcBpi, srcSize,
                                 dstTex, dstSlice, dstLevel, dstOrigin);
    }
}

static void agx_a12_blit_buf_tex(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id srcBuf,
                                 uint64_t srcOff, uint64_t srcBpr, uint64_t srcBpi, AgxMTLSize srcSize,
                                 __unsafe_unretained id dstTex, uint64_t dstSlice, uint64_t dstLevel,
                                 AgxMTLOrigin dstOrigin) {
    agx_blit_buf_tex_common(0, self, _cmd, srcBuf, srcOff, srcBpr, srcBpi, srcSize,
                            dstTex, dstSlice, dstLevel, dstOrigin);
}
static void agx_a13_blit_buf_tex(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id srcBuf,
                                 uint64_t srcOff, uint64_t srcBpr, uint64_t srcBpi, AgxMTLSize srcSize,
                                 __unsafe_unretained id dstTex, uint64_t dstSlice, uint64_t dstLevel,
                                 AgxMTLOrigin dstOrigin) {
    agx_blit_buf_tex_common(1, self, _cmd, srcBuf, srcOff, srcBpr, srcBpi, srcSize,
                            dstTex, dstSlice, dstLevel, dstOrigin);
}

static void agx_blit_buf_tex_opt_common(int fam, __unsafe_unretained id self, SEL _cmd,
                                        __unsafe_unretained id srcBuf, uint64_t srcOff,
                                        uint64_t srcBpr, uint64_t srcBpi, AgxMTLSize srcSize,
                                        __unsafe_unretained id dstTex, uint64_t dstSlice,
                                        uint64_t dstLevel, AgxMTLOrigin dstOrigin, uint64_t options) {
    uint64_t bc_fmt = agx_bc_map_get((__bridge const void *)dstTex);
    if (__builtin_expect(bc_fmt == 0, 1)) {
        g_orig_blit_buf_tex_opt[fam](self, _cmd, srcBuf, srcOff, srcBpr, srcBpi, srcSize,
                                     dstTex, dstSlice, dstLevel, dstOrigin, options);
        return;
    }
    uint64_t decBpr = 0, decBpi = 0;
    id tmpBuf = agx_decode_bc_staging_buffer(bc_fmt, srcBuf, srcOff, srcBpr, srcBpi, srcSize,
                                             dstTex, &decBpr, &decBpi);
    if (tmpBuf) {
        g_orig_blit_buf_tex_opt[fam](self, _cmd, tmpBuf, 0, decBpr, decBpi, srcSize,
                                     dstTex, dstSlice, dstLevel, dstOrigin, options);
    } else {
        g_orig_blit_buf_tex_opt[fam](self, _cmd, srcBuf, srcOff, srcBpr, srcBpi, srcSize,
                                     dstTex, dstSlice, dstLevel, dstOrigin, options);
    }
}

static void agx_a12_blit_buf_tex_opt(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id srcBuf,
                                     uint64_t srcOff, uint64_t srcBpr, uint64_t srcBpi, AgxMTLSize srcSize,
                                     __unsafe_unretained id dstTex, uint64_t dstSlice, uint64_t dstLevel,
                                     AgxMTLOrigin dstOrigin, uint64_t options) {
    agx_blit_buf_tex_opt_common(0, self, _cmd, srcBuf, srcOff, srcBpr, srcBpi, srcSize,
                                dstTex, dstSlice, dstLevel, dstOrigin, options);
}
static void agx_a13_blit_buf_tex_opt(__unsafe_unretained id self, SEL _cmd, __unsafe_unretained id srcBuf,
                                     uint64_t srcOff, uint64_t srcBpr, uint64_t srcBpi, AgxMTLSize srcSize,
                                     __unsafe_unretained id dstTex, uint64_t dstSlice, uint64_t dstLevel,
                                     AgxMTLOrigin dstOrigin, uint64_t options) {
    agx_blit_buf_tex_opt_common(1, self, _cmd, srcBuf, srcOff, srcBpr, srcBpi, srcSize,
                                dstTex, dstSlice, dstLevel, dstOrigin, options);
}

static IMP agx_swizzle_direct(Class cls, const char *selName, IMP replacement) {
    if (!cls) return NULL;
    SEL s = sel_registerName(selName);
    Method m = class_getInstanceMethod(cls, s);
    if (!m) return NULL;
    return method_setImplementation(m, replacement);
}

/* ============================================================================
 * Standard macOS MTLDeviceSPI & Metal 4 encoder compatibility bridges
 * ============================================================================ */

static bool agx_a12_ret_no(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return false;
}

static bool agx_a12_ret_yes(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return true;
}

static id agx_a12_ret_nil(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return nil;
}

static uint64_t agx_a12_ret_u64_zero(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 0;
}

static uint64_t agx_a12_ret_u64_one(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 1;
}

/*
 * Apple A12/A12X/A12Z (Apple5) hardware only supports MTLArgumentBuffersTier1 (0),
 * whereas arm64 macOS apps that assume M1+ (Apple7) as a baseline can hard-fail at
 * startup when argumentBuffersSupport != MTLArgumentBuffersTier2 (1), even if their
 * core UI / Workbench paths do not need Tier 2. Never spoof globally (apps with Tier 1
 * fallbacks would hit A12's 16-sampler indirect argument buffer limit); only enable
 * for verified apps without a fallback or via AGX_FORCE_ARGBUF_TIER2=1 (=0 to disable).
 */
static bool agx_should_force_argbuf_tier2(void) {
    const char *env = getenv("AGX_FORCE_ARGBUF_TIER2");
    if (env && env[0] != '\0') {
        return strcmp(env, "0") != 0;
    }
    const char *prog = getprogname();
    if (prog && strcmp(prog, "Blender") == 0) {
        return true;
    }
    return false;
}

static uint64_t agx_a12_timestamp_freq(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    /* Apple Silicon (A12/A13/M1+) GPU timestamp counter runs at 24 MHz (CNTFREQ_EL0).
     * _MTLDevice returns 0 when the iOS AGX bundle omits queryTimestampFrequency,
     * matching AGXG13GFamilyDevice (0x016e3600). */
    return 24000000ULL;
}

static uint32_t agx_a12_ret_u32_zero(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 0;
}

static void agx_a12_void_nop(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
}

static void agx_a12_sync_nop(id self, SEL _cmd, id res) {
    (void)self;
    (void)_cmd;
    (void)res;
}

static void agx_a12_sync_tex_nop(id self, SEL _cmd, id tex, uint64_t slice, uint64_t level) {
    (void)self;
    (void)_cmd;
    (void)tex;
    (void)slice;
    (void)level;
}

static void agx_a12_barrier_nop(id self, SEL _cmd, uint64_t afterStages, uint64_t beforeStages) {
    (void)self;
    (void)_cmd;
    (void)afterStages;
    (void)beforeStages;
}

static void agx_a12_barrier_render(id self, SEL _cmd, uint64_t afterStages, uint64_t beforeStages) {
    (void)_cmd;
    /* Bridge Metal 4 -[MTLCommandEncoder barrierAfterQueueStages:beforeStages:]
     * (which throws doesNotRecognizeSelector: in _MTLCommandEncoder when unimplemented)
     * onto A12/A13's native render memoryBarrierWithScope:afterStages:beforeStages:. */
    static SEL mbSel = NULL;
    if (!mbSel) mbSel = sel_registerName("memoryBarrierWithScope:afterStages:beforeStages:");
    if (class_respondsToSelector(object_getClass(self), mbSel)) {
        /* MTLRenderStageVertex=1, Fragment=2, Tile=4; fallback Fragment->Vertex for cross-queue stages. */
        uint64_t after = afterStages & 7ULL;
        uint64_t before = beforeStages & 7ULL;
        if (!after) after = 2ULL;
        if (!before) before = 1ULL;
        /* MTLBarrierScopeBuffers(1) | Textures(2) | RenderTargets(4) = 7 */
        ((void (*)(id, SEL, uint64_t, uint64_t, uint64_t))objc_msgSend)(self, mbSel, 7ULL, after, before);
    }
}

static void agx_a12_barrier_compute(id self, SEL _cmd, uint64_t afterStages, uint64_t beforeStages) {
    (void)_cmd;
    (void)afterStages;
    (void)beforeStages;
    static SEL mbSel = NULL;
    if (!mbSel) mbSel = sel_registerName("memoryBarrierWithScope:");
    if (class_respondsToSelector(object_getClass(self), mbSel)) {
        /* MTLBarrierScopeBuffers(1) | Textures(2) = 3 */
        ((void (*)(id, SEL, uint64_t))objc_msgSend)(self, mbSel, 3ULL);
    }
}

static void agx_a12_texture_barrier(id self, SEL _cmd) {
    (void)_cmd;
    /*
     * macOS MTLRenderCommandEncoder -textureBarrier is a silent no-op in
     * IOGPUMetalRenderCommandEncoder when not overridden by the AGX bundle
     * (iOS AGXMetalA12 omits it, whereas macOS AGXG13GFamilyRenderContext
     * issues memoryBarrier(after=Fragment, before=Vertex)). Forward to A12's
     * native memoryBarrierWithScope:afterStages:beforeStages: so GLDRendererMetal,
     * Chrome ANGLE, Blender, MoltenVK, and games get real GPU texture barriers.
     */
    static SEL mbSel = NULL;
    if (!mbSel) mbSel = sel_registerName("memoryBarrierWithScope:afterStages:beforeStages:");
    if (class_respondsToSelector(object_getClass(self), mbSel)) {
        /* MTLBarrierScopeTextures = 2, MTLRenderStageFragment = 2, MTLRenderStageVertex = 1 */
        ((void (*)(id, SEL, uint64_t, uint64_t, uint64_t))objc_msgSend)(self, mbSel, 2, 2, 1);
    }
}

static bool agx_a12_calc_tensor_no(id self, SEL _cmd, id desc, void *strides) {
    (void)self;
    (void)_cmd;
    (void)desc;
    (void)strides;
    return false;
}

/* Note: Do NOT downgrade MTLStorageModePrivate -> Shared in allocBufferSubDataWithLength:
 * on modern IOGPU / macOS: IOGPUMetalSuballocatorAllocate asserts on the storage
 * mode mismatch (causes RenderBox / ControlCenter SIGABRT). That downgrade is A8X/IOAccel only. */

static void agx_patch_blit_class(const char *name, int fam) {
    Class blit = objc_getClass(name);
    if (!blit) return;
    /* CoreImage calls synchronizeResource: on managed textures; unified memory needs no sync. */
    class_addMethod(blit, sel_registerName("synchronizeResource:"),
                    (IMP)agx_a12_sync_nop, "v24@0:8@16");
    class_addMethod(blit, sel_registerName("synchronizeTexture:slice:level:"),
                    (IMP)agx_a12_sync_tex_nop, "v40@0:8@16Q24Q32");
    class_addMethod(blit, sel_registerName("addProtectedContentBarrier"),
                    (IMP)agx_a12_void_nop, "v16@0:8");
    class_addMethod(blit, sel_registerName("barrierAfterQueueStages:beforeStages:"),
                    (IMP)agx_a12_barrier_nop, "v32@0:8Q16Q24");

    g_orig_blit_buf_tex[fam] = (blit_buf_tex_imp_t)agx_swizzle_direct(
        blit,
        "copyFromBuffer:sourceOffset:sourceBytesPerRow:sourceBytesPerImage:sourceSize:"
        "toTexture:destinationSlice:destinationLevel:destinationOrigin:",
        (IMP)(fam == 0 ? agx_a12_blit_buf_tex : agx_a13_blit_buf_tex));
    g_orig_blit_buf_tex_opt[fam] = (blit_buf_tex_opt_imp_t)agx_swizzle_direct(
        blit,
        "copyFromBuffer:sourceOffset:sourceBytesPerRow:sourceBytesPerImage:sourceSize:"
        "toTexture:destinationSlice:destinationLevel:destinationOrigin:options:",
        (IMP)(fam == 0 ? agx_a12_blit_buf_tex_opt : agx_a13_blit_buf_tex_opt));
}

static void agx_patch_texture_class(const char *name, int fam) {
    Class tex = objc_getClass(name);
    if (!tex) return;
    g_orig_tex_replace[fam] = (replace_region_imp_t)agx_swizzle_direct(
        tex,
        "replaceRegion:mipmapLevel:slice:withBytes:bytesPerRow:bytesPerImage:",
        (IMP)(fam == 0 ? agx_a12_tex_replace : agx_a13_tex_replace));
    g_orig_tex_dealloc[fam] = (dealloc_imp_t)agx_swizzle_direct(
        tex,
        "dealloc",
        (IMP)(fam == 0 ? agx_a12_tex_dealloc : agx_a13_tex_dealloc));
}

static void agx_patch_heap_class(const char *name, int fam) {
    Class heap = objc_getClass(name);
    if (!heap) return;
    g_orig_heap_new_tex[fam] = (new_tex_imp_t)agx_swizzle_direct(
        heap,
        "newTextureWithDescriptor:",
        (IMP)(fam == 0 ? agx_a12_heap_new_tex : agx_a13_heap_new_tex));
    g_orig_heap_new_tex_off[fam] = (new_heap_tex_off_imp_t)agx_swizzle_direct(
        heap,
        "newTextureWithDescriptor:atOffset:",
        (IMP)(fam == 0 ? agx_a12_heap_new_tex_off : agx_a13_heap_new_tex_off));
}

static void agx_patch_render_class(const char *name) {
    Class rc = objc_getClass(name);
    if (!rc) return;
    class_addMethod(rc, sel_registerName("textureBarrier"),
                    (IMP)agx_a12_texture_barrier, "v16@0:8");
    class_addMethod(rc, sel_registerName("addProtectedContentBarrier"),
                    (IMP)agx_a12_void_nop, "v16@0:8");
    class_addMethod(rc, sel_registerName("barrierAfterQueueStages:beforeStages:"),
                    (IMP)agx_a12_barrier_render, "v32@0:8Q16Q24");
    class_addMethod(rc, sel_registerName("insertSplit"),
                    (IMP)agx_a12_void_nop, "v16@0:8");
    class_addMethod(rc, sel_registerName("setColorAttachmentMap:"),
                    (IMP)agx_a12_sync_nop, "v24@0:8@16");
}

static void agx_patch_compute_class(const char *name) {
    Class cc = objc_getClass(name);
    if (!cc) return;
    class_addMethod(cc, sel_registerName("addProtectedContentBarrier"),
                    (IMP)agx_a12_void_nop, "v16@0:8");
    /* M1+ (G13G) overrides flushCompressionMetadata; G11/G12 GPUs lack lossless compression metadata. */
    class_addMethod(cc, sel_registerName("flushCompressionMetadata"),
                    (IMP)agx_a12_void_nop, "v16@0:8");
    class_addMethod(cc, sel_registerName("barrierAfterQueueStages:beforeStages:"),
                    (IMP)agx_a12_barrier_compute, "v32@0:8Q16Q24");
    class_addMethod(cc, sel_registerName("insertSplit"),
                    (IMP)agx_a12_void_nop, "v16@0:8");
}

static void agx_patch_aux_encoder_class(const char *name) {
    Class ec = objc_getClass(name);
    if (!ec) return;
    class_addMethod(ec, sel_registerName("barrierAfterQueueStages:beforeStages:"),
                    (IMP)agx_a12_barrier_nop, "v32@0:8Q16Q24");
}

static void agx_patch_family_class(const char *name, int fam) {
    Class cls = objc_getClass(name);
    if (!cls) return;

    class_addMethod(cls, sel_registerName("isDepth24Stencil8PixelFormatSupported"),
                    (IMP)agx_a12_ret_no, "B16@0:8");
    class_addMethod(cls, sel_registerName("accelerationStructureBuilder"),
                    (IMP)agx_a12_ret_nil, "@16@0:8");
    class_addMethod(cls, sel_registerName("calculateTensorDataPlaneFieldsFromDescriptor:strides:"),
                    (IMP)agx_a12_calc_tensor_no, "B32@0:8@16^v24");
    class_addMethod(cls, sel_registerName("fake_name"),
                    (IMP)agx_a12_ret_nil, "@16@0:8");
    class_addMethod(cls, sel_registerName("fake_vendor"),
                    (IMP)agx_a12_ret_nil, "@16@0:8");
    class_replaceMethod(cls, sel_registerName("queryTimestampFrequency"),
                        (IMP)agx_a12_timestamp_freq, "Q16@0:8");

    /* Standard macOS MTLDevice metadata properties if not already answered by superclass */
    static const struct { const char *sel; IMP imp; const char *types; } meta[] = {
        { "isLowPower",  (IMP)agx_a12_ret_no,       "B16@0:8" },
        { "isHeadless",  (IMP)agx_a12_ret_no,       "B16@0:8" },
        { "isRemovable", (IMP)agx_a12_ret_no,       "B16@0:8" },
        { "location",    (IMP)agx_a12_ret_u64_zero, "Q16@0:8" },
        { "locationNumber", (IMP)agx_a12_ret_u64_zero, "Q16@0:8" },
        { "maxTransferRate", (IMP)agx_a12_ret_u64_zero, "Q16@0:8" },
        { "peerGroupID", (IMP)agx_a12_ret_u64_zero, "Q16@0:8" },
        { "peerIndex",   (IMP)agx_a12_ret_u32_zero, "I16@0:8" },
        { "peerCount",   (IMP)agx_a12_ret_u32_zero, "I16@0:8" },
    };
    for (size_t i = 0; i < sizeof(meta) / sizeof(meta[0]); i++) {
        SEL s = sel_registerName(meta[i].sel);
        if (!class_respondsToSelector(cls, s)) {
            class_addMethod(cls, s, meta[i].imp, meta[i].types);
        }
    }

    /*
     * _MTLDevice can return NO for isFramebufferReadSupported on iOS AGX classes,
     * forcing QuartzCore off fc_framebuffer_fetch onto fc_framebuffer_sample (which
     * reads stale/zero memory on the active render target and corrupts rounded corners
     * and backdrop masks). Apple A12/A13 natively supports framebuffer fetch.
     */
    class_replaceMethod(cls, sel_registerName("isFramebufferReadSupported"),
                        (IMP)agx_a12_ret_yes, "B16@0:8");

    if (fam == 0 && agx_should_force_argbuf_tier2()) {
        SEL argbuf_sel = sel_registerName("argumentBuffersSupport");
        class_replaceMethod(cls, argbuf_sel, (IMP)agx_a12_ret_u64_one, "Q16@0:8");
        static const char *const a12_subclasses[] = { "AGXA12Device", "AGXA12XDevice" };
        for (size_t i = 0; i < sizeof(a12_subclasses) / sizeof(a12_subclasses[0]); i++) {
            Class sub = objc_getClass(a12_subclasses[i]);
            if (sub) {
                class_replaceMethod(sub, argbuf_sel, (IMP)agx_a12_ret_u64_one, "Q16@0:8");
            }
        }
    }

    /*
     * Keep supportsBCTextureCompression / isBCTextureCompressionSupported = NO so apps
     * that query capability pick native hardware ASTC/RGBA8, while transparently backing
     * any hardcoded BC1..BC7 texture requests with software-decoded uncompressed textures.
     */
    g_orig_dev_new_tex[fam] = (new_tex_imp_t)agx_swizzle_direct(
        cls,
        "newTextureWithDescriptor:",
        (IMP)(fam == 0 ? agx_a12_dev_new_tex : agx_a13_dev_new_tex));
    g_orig_dev_new_tex_iosurf[fam] = (new_tex_iosurf_imp_t)agx_swizzle_direct(
        cls,
        "newTextureWithDescriptor:iosurface:plane:",
        (IMP)(fam == 0 ? agx_a12_dev_new_tex_iosurf : agx_a13_dev_new_tex_iosurf));
    g_orig_dev_new_tex_iosurf_slice[fam] = (new_tex_iosurf_slice_imp_t)agx_swizzle_direct(
        cls,
        "newTextureWithDescriptor:iosurface:plane:slice:",
        (IMP)(fam == 0 ? agx_a12_dev_new_tex_iosurf_slice : agx_a13_dev_new_tex_iosurf_slice));
    g_orig_dev_heap_size[fam] = (heap_size_imp_t)agx_swizzle_direct(
        cls,
        "heapTextureSizeAndAlignWithDescriptor:",
        (IMP)(fam == 0 ? agx_a12_dev_heap_size : agx_a13_dev_heap_size));
}

static void agx_apply_all(void) {
    static bool s_done = false;
    if (s_done) return;
    if (!objc_getClass("AGXA12FamilyDevice") && !objc_getClass("AGXA13FamilyDevice")) {
        return;
    }
    agx_init_sels();
    agx_patch_blit_class("AGXA12FamilyBlitContext", 0);
    agx_patch_blit_class("AGXA13FamilyBlitContext", 1);
    agx_patch_texture_class("AGXA12FamilyTexture", 0);
    agx_patch_texture_class("AGXA13FamilyTexture", 1);
    agx_patch_heap_class("AGXA12FamilyHeap", 0);
    agx_patch_heap_class("AGXA13FamilyHeap", 1);
    agx_patch_render_class("AGXA12FamilyRenderContext");
    agx_patch_render_class("AGXA13FamilyRenderContext");
    agx_patch_compute_class("AGXA12FamilyComputeContext");
    agx_patch_compute_class("AGXA13FamilyComputeContext");
    agx_patch_aux_encoder_class("AGXA12FamilyResourceStateContext");
    agx_patch_aux_encoder_class("AGXA13FamilyResourceStateContext");
    agx_patch_aux_encoder_class("AGXA12FamilyThreadedRenderPass");
    agx_patch_aux_encoder_class("AGXA13FamilyThreadedRenderPass");
    agx_patch_family_class("AGXA12FamilyDevice", 0);
    agx_patch_family_class("AGXA13FamilyDevice", 1);
    s_done = true;
}

static void agx_on_add_image(const struct mach_header *mh, intptr_t slide) {
    (void)mh;
    (void)slide;
    agx_apply_all();
}

__attribute__((constructor))
static void agxa12_macos_glue_init(void) {
    agx_apply_all();
    _dyld_register_func_for_add_image(agx_on_add_image);
}
