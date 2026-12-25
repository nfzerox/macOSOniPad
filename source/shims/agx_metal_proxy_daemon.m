/*
 * agx_metal_proxy_daemon.m — Native arm64e Metal proxy daemon for Rosetta 2 x86_64 apps.
 *
 * Wraps the real arm64e MTLCreateSystemDefaultDevice() (which uses Apple's native
 * AGXMetalA12 + libagxa12_macos_glue + AGXCompilerCoreG9G12 + armfw_g11g) and
 * exposes it over XPC Mach service "com.macosonipad.agx_metal_proxy":
 *   - Shared/Managed MTLBuffers: zero-copy via xpc_shmem + newBufferWithBytesNoCopy
 *   - IOSurface MTLTextures:     zero-copy via IOSurfaceID + IOSurfaceLookup
 *   - MTLCommandBuffer:          single-IPC batched command stream replay
 *
 * Per-connection object table guarantees automatic cleanup when any x86_64 client exits.
 */

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <IOSurface/IOSurface.h>
#import <objc/message.h>
#import <xpc/xpc.h>
#import <sys/mman.h>
#import <os/log.h>

#include "agx_metal_proxy_proto.h"

static id<MTLDevice> gRealDevice = nil;
static os_log_t gLog = NULL;

@interface AgxClientState : NSObject {
@public
    NSMutableDictionary<NSNumber *, id> *objects;
    uint64_t nextId;
    dispatch_queue_t serialQueue;
}
@end

@implementation AgxClientState
- (instancetype)init {
    self = [super init];
    if (self) {
        objects = [[NSMutableDictionary alloc] initWithCapacity:128];
        nextId = 1;
        serialQueue = dispatch_queue_create("com.macosonipad.agx_metal_proxy.client", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}
- (uint64_t)addObject:(id)obj {
    if (!obj) return 0;
    uint64_t oid = nextId++;
    objects[@(oid)] = obj;
    return oid;
}
- (id)objectForId:(uint64_t)oid {
    if (oid == 0) return nil;
    return objects[@(oid)];
}
- (void)removeObject:(uint64_t)oid {
    if (oid) [objects removeObjectForKey:@(oid)];
}
@end

static MTLStorageMode normalizeStorageMode(MTLStorageMode sm) {
    /* Apple Silicon UMA does not support MTLStorageModeManaged on iOS/iPadOS GPUs;
     * map Managed -> Shared transparently. */
    if (sm == MTLStorageModeManaged) return MTLStorageModeShared;
    return sm;
}

static MTLResourceOptions normalizeResourceOptions(MTLResourceOptions opts) {
    MTLResourceOptions sm = opts & MTLResourceStorageModeMask;
    if (sm == MTLResourceStorageModeManaged) {
        opts = (opts & ~MTLResourceStorageModeMask) | MTLResourceStorageModeShared;
    }
    return opts;
}

static MTLTextureDescriptor *texDescFromWire(const AgxTexDescWire *w) {
    MTLTextureDescriptor *d = [[MTLTextureDescriptor alloc] init];
    d.textureType = (MTLTextureType)w->texture_type;
    d.pixelFormat = (MTLPixelFormat)w->pixel_format;
    d.width = (NSUInteger)(w->width ? w->width : 1);
    d.height = (NSUInteger)(w->height ? w->height : 1);
    d.depth = (NSUInteger)(w->depth ? w->depth : 1);
    d.mipmapLevelCount = (NSUInteger)(w->mipmap_level_count ? w->mipmap_level_count : 1);
    d.sampleCount = (NSUInteger)(w->sample_count ? w->sample_count : 1);
    d.arrayLength = (NSUInteger)(w->array_length ? w->array_length : 1);
    d.cpuCacheMode = (MTLCPUCacheMode)w->cpu_cache_mode;
    d.storageMode = normalizeStorageMode((MTLStorageMode)w->storage_mode);
    d.hazardTrackingMode = (MTLHazardTrackingMode)w->hazard_tracking_mode;
    d.usage = (MTLTextureUsage)w->usage;
    d.allowGPUOptimizedContents = (w->allow_gpu_optimized != 0);
    if (w->swizzle_r || w->swizzle_g || w->swizzle_b || w->swizzle_a) {
        d.swizzle = MTLTextureSwizzleChannelsMake(
            (MTLTextureSwizzle)w->swizzle_r,
            (MTLTextureSwizzle)w->swizzle_g,
            (MTLTextureSwizzle)w->swizzle_b,
            (MTLTextureSwizzle)w->swizzle_a);
    }
    return d;
}

static void fillDeviceInfo(id<MTLDevice> dev, AgxDeviceInfoWire *out) {
    memset(out, 0, sizeof(*out));
    out->registry_id = dev.registryID;
    out->recommended_max_working_set_size = dev.recommendedMaxWorkingSetSize;
    out->max_buffer_length = dev.maxBufferLength;
    out->max_threadgroup_memory_length = dev.maxThreadgroupMemoryLength;
    MTLSize tptg = dev.maxThreadsPerThreadgroup;
    out->max_threads_per_tg_w = tptg.width;
    out->max_threads_per_tg_h = tptg.height;
    out->max_threads_per_tg_d = tptg.depth;
    out->max_arg_buf_sampler_count = dev.maxArgumentBufferSamplerCount;
    out->arg_buffers_support = (uint64_t)dev.argumentBuffersSupport;
    out->rw_texture_support = (uint64_t)dev.readWriteTextureSupport;
    if ([dev respondsToSelector:@selector(sparseTileSizeInBytes)]) {
        out->sparse_tile_size = dev.sparseTileSizeInBytes;
    }
    if ([dev respondsToSelector:@selector(maxTransferRate)]) {
        out->max_transfer_rate = dev.maxTransferRate;
    }
    uint32_t fl = 0;
    if (dev.hasUnifiedMemory) fl |= (1u << 0);
    if (dev.isLowPower) fl |= (1u << 1);
    if (dev.isHeadless) fl |= (1u << 2);
    if (dev.isRemovable) fl |= (1u << 3);
    if (dev.supportsBCTextureCompression) fl |= (1u << 4);
    if (dev.supports32BitFloatFiltering) fl |= (1u << 5);
    if (dev.supports32BitMSAA) fl |= (1u << 6);
    if (dev.supportsQueryTextureLOD) fl |= (1u << 7);
    if (dev.supportsFunctionPointers) fl |= (1u << 8);
    if (dev.supportsDynamicLibraries) fl |= (1u << 9);
    if (dev.supportsPullModelInterpolation) fl |= (1u << 10);
    if (dev.supportsShaderBarycentricCoordinates) fl |= (1u << 11);
    if (dev.supportsRaytracing) fl |= (1u << 12);
    if (dev.isDepth24Stencil8PixelFormatSupported) fl |= (1u << 13);
    out->flags = fl;

    for (unsigned s = 0; s < 8; s++) {
        if ([dev supportsTextureSampleCount:(1u << s)]) out->sample_count_mask |= (1u << s);
    }
    for (int f = 1001; f <= 1010; f++) {
        if ([dev supportsFamily:(MTLGPUFamily)f]) out->apple_family_mask |= (1ULL << (f - 1001));
    }
    for (int f = 3001; f <= 3003; f++) {
        if ([dev supportsFamily:(MTLGPUFamily)f]) out->common_family_mask |= (1ULL << (f - 3001));
    }
    for (int f = 2001; f <= 2002; f++) {
        if ([dev supportsFamily:(MTLGPUFamily)f]) out->mac_family_mask |= (1ULL << (f - 2001));
    }
    for (int f = 5001; f <= 5002; f++) {
        if ([dev supportsFamily:(MTLGPUFamily)f]) out->metal_family_mask |= (1ULL << (f - 5001));
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    for (unsigned fs = 0; fs < 32; fs++) {
        if ([dev supportsFeatureSet:(MTLFeatureSet)fs]) out->feature_set_mask |= (1ULL << fs);
    }
#pragma clang diagnostic pop

    const char *nm = [dev.name UTF8String];
    if (nm) strlcpy(out->name, nm, sizeof(out->name));
    if ([dev respondsToSelector:@selector(featureProfile)]) {
        out->feature_profile = ((NSUInteger (*)(id, SEL))objc_msgSend)(dev, @selector(featureProfile));
    }
    if ([dev respondsToSelector:@selector(architecture)]) {
        id arch = ((id (*)(id, SEL))objc_msgSend)(dev, @selector(architecture));
        if (arch) {
            if ([arch respondsToSelector:@selector(cpuType)])
                out->arch_cpu_type = ((uint32_t (*)(id, SEL))objc_msgSend)(arch, @selector(cpuType));
            if ([arch respondsToSelector:@selector(cpuSubtype)])
                out->arch_cpu_subtype = ((uint32_t (*)(id, SEL))objc_msgSend)(arch, @selector(cpuSubtype));
            if ([arch respondsToSelector:@selector(revision)]) {
                NSString *rev = ((id (*)(id, SEL))objc_msgSend)(arch, @selector(revision));
                if (rev) strlcpy(out->arch_rev, [rev UTF8String], sizeof(out->arch_rev));
            }
        }
    }
    if ([dev respondsToSelector:@selector(targetDeviceArchitecture)]) {
        id tda = ((id (*)(id, SEL))objc_msgSend)(dev, @selector(targetDeviceArchitecture));
        if (tda) {
            if (!out->arch_cpu_type && [tda respondsToSelector:@selector(cpuType)])
                out->arch_cpu_type = ((uint32_t (*)(id, SEL))objc_msgSend)(tda, @selector(cpuType));
            if (!out->arch_cpu_subtype && [tda respondsToSelector:@selector(subType)])
                out->arch_cpu_subtype = ((uint32_t (*)(id, SEL))objc_msgSend)(tda, @selector(subType));
            if ([tda respondsToSelector:@selector(driverVersion)])
                out->arch_driver_ver = ((uint64_t (*)(id, SEL))objc_msgSend)(tda, @selector(driverVersion));
        }
    }
}

/* Stream reader helper for batched command execution */
typedef struct {
    const uint8_t *p;
    const uint8_t *end;
    int err;
} CmdReader;

static inline int rd_bytes(CmdReader *r, void *dst, size_t n) {
    if ((size_t)(r->end - r->p) < n) { r->err = 1; return 0; }
    memcpy(dst, r->p, n);
    r->p += n;
    return 1;
}
static inline uint8_t  rd_u8(CmdReader *r)  { uint8_t  v = 0; rd_bytes(r, &v, 1); return v; }
static inline uint32_t rd_u32(CmdReader *r) { uint32_t v = 0; rd_bytes(r, &v, 4); return v; }
static inline int32_t  rd_i32(CmdReader *r) { int32_t  v = 0; rd_bytes(r, &v, 4); return v; }
static inline uint64_t rd_u64(CmdReader *r) { uint64_t v = 0; rd_bytes(r, &v, 8); return v; }
static inline float    rd_f32(CmdReader *r) { float    v = 0; rd_bytes(r, &v, 4); return v; }

static BOOL replayCommandStream(AgxClientState *st, id<MTLCommandBuffer> cb,
                                const uint8_t *bytes, size_t len) {
    CmdReader r = { bytes, bytes + len, 0 };
    id<MTLRenderCommandEncoder> rend = nil;
    id<MTLComputeCommandEncoder> comp = nil;
    id<MTLBlitCommandEncoder> blit = nil;

    while (r.p < r.end && !r.err) {
        uint8_t op = rd_u8(&r);
        if (op == AGX_CMD_END) break;

        switch (op) {
        case AGX_CMD_ENCODE_SIGNAL_EVENT: {
            uint64_t eid = rd_u64(&r), val = rd_u64(&r);
            id<MTLEvent> ev = [st objectForId:eid];
            if (ev) [cb encodeSignalEvent:ev value:val];
            break;
        }
        case AGX_CMD_ENCODE_WAIT_EVENT: {
            uint64_t eid = rd_u64(&r), val = rd_u64(&r);
            id<MTLEvent> ev = [st objectForId:eid];
            if (ev) [cb encodeWaitForEvent:ev value:val];
            break;
        }
        case AGX_CMD_END_ENCODING: {
            if (rend) { [rend endEncoding]; rend = nil; }
            if (comp) { [comp endEncoding]; comp = nil; }
            if (blit) { [blit endEncoding]; blit = nil; }
            break;
        }

        /* ---- Render Command Encoder ---- */
        case AGX_CMD_BEGIN_RENDER: {
            AgxRenderPassWire w;
            if (!rd_bytes(&r, &w, sizeof(w))) break;
            MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
            for (int i = 0; i < 8; i++) {
                if (w.color[i].tex_id) {
                    MTLRenderPassColorAttachmentDescriptor *ca = rpd.colorAttachments[i];
                    ca.texture = [st objectForId:w.color[i].tex_id];
                    ca.level = (NSUInteger)w.color[i].level;
                    ca.slice = (NSUInteger)w.color[i].slice;
                    ca.depthPlane = (NSUInteger)w.color[i].depth_plane;
                    if (w.color[i].resolve_tex_id) {
                        ca.resolveTexture = [st objectForId:w.color[i].resolve_tex_id];
                        ca.resolveLevel = (NSUInteger)w.color[i].resolve_level;
                        ca.resolveSlice = (NSUInteger)w.color[i].resolve_slice;
                        ca.resolveDepthPlane = (NSUInteger)w.color[i].resolve_depth_plane;
                    }
                    ca.loadAction = (MTLLoadAction)w.color[i].load_action;
                    ca.storeAction = (MTLStoreAction)w.color[i].store_action;
                    ca.storeActionOptions = (MTLStoreActionOptions)w.color[i].store_action_opts;
                    ca.clearColor = MTLClearColorMake(w.color[i].clear_r, w.color[i].clear_g,
                                                      w.color[i].clear_b, w.color[i].clear_a);
                }
            }
            if (w.depth.tex_id) {
                MTLRenderPassDepthAttachmentDescriptor *da = rpd.depthAttachment;
                da.texture = [st objectForId:w.depth.tex_id];
                da.level = (NSUInteger)w.depth.level;
                da.slice = (NSUInteger)w.depth.slice;
                da.depthPlane = (NSUInteger)w.depth.depth_plane;
                if (w.depth.resolve_tex_id) {
                    da.resolveTexture = [st objectForId:w.depth.resolve_tex_id];
                    da.resolveLevel = (NSUInteger)w.depth.resolve_level;
                    da.resolveSlice = (NSUInteger)w.depth.resolve_slice;
                    da.resolveDepthPlane = (NSUInteger)w.depth.resolve_depth_plane;
                    da.depthResolveFilter = (MTLMultisampleDepthResolveFilter)w.depth.resolve_filter;
                }
                da.loadAction = (MTLLoadAction)w.depth.load_action;
                da.storeAction = (MTLStoreAction)w.depth.store_action;
                da.storeActionOptions = (MTLStoreActionOptions)w.depth.store_action_opts;
                da.clearDepth = w.depth.clear_depth;
            }
            if (w.stencil.tex_id) {
                MTLRenderPassStencilAttachmentDescriptor *sa = rpd.stencilAttachment;
                sa.texture = [st objectForId:w.stencil.tex_id];
                sa.level = (NSUInteger)w.stencil.level;
                sa.slice = (NSUInteger)w.stencil.slice;
                sa.depthPlane = (NSUInteger)w.stencil.depth_plane;
                if (w.stencil.resolve_tex_id) {
                    sa.resolveTexture = [st objectForId:w.stencil.resolve_tex_id];
                    sa.resolveLevel = (NSUInteger)w.stencil.resolve_level;
                    sa.resolveSlice = (NSUInteger)w.stencil.resolve_slice;
                    sa.resolveDepthPlane = (NSUInteger)w.stencil.resolve_depth_plane;
                    sa.stencilResolveFilter = (MTLMultisampleStencilResolveFilter)w.stencil.resolve_filter;
                }
                sa.loadAction = (MTLLoadAction)w.stencil.load_action;
                sa.storeAction = (MTLStoreAction)w.stencil.store_action;
                sa.storeActionOptions = (MTLStoreActionOptions)w.stencil.store_action_opts;
                sa.clearStencil = w.stencil.clear_stencil;
            }
            if (w.visibility_buf_id) rpd.visibilityResultBuffer = [st objectForId:w.visibility_buf_id];
            if (w.render_target_array_length) rpd.renderTargetArrayLength = (NSUInteger)w.render_target_array_length;
            if (w.render_target_width) rpd.renderTargetWidth = (NSUInteger)w.render_target_width;
            if (w.render_target_height) rpd.renderTargetHeight = (NSUInteger)w.render_target_height;
            if (w.default_raster_sample_count) rpd.defaultRasterSampleCount = (NSUInteger)w.default_raster_sample_count;
            rend = [cb renderCommandEncoderWithDescriptor:rpd];
            break;
        }
        case AGX_CMD_R_SET_PSO: {
            id<MTLRenderPipelineState> pso = [st objectForId:rd_u64(&r)];
            if (rend && pso) [rend setRenderPipelineState:pso];
            break;
        }
        case AGX_CMD_R_SET_DS: {
            id<MTLDepthStencilState> ds = [st objectForId:rd_u64(&r)];
            if (rend) [rend setDepthStencilState:ds];
            break;
        }
        case AGX_CMD_R_SET_VIEWPORT: {
            uint32_t cnt = rd_u32(&r);
            if (cnt == 0 || cnt > 16) { r.err = 1; break; }
            MTLViewport vps[16];
            for (uint32_t i = 0; i < cnt; i++) {
                AgxViewportWire vw;
                if (!rd_bytes(&r, &vw, sizeof(vw))) break;
                vps[i] = (MTLViewport){ vw.originX, vw.originY, vw.width, vw.height, vw.znear, vw.zfar };
            }
            if (!r.err && rend) {
                if (cnt == 1) [rend setViewport:vps[0]];
                else [rend setViewports:vps count:cnt];
            }
            break;
        }
        case AGX_CMD_R_SET_SCISSOR: {
            uint32_t cnt = rd_u32(&r);
            if (cnt == 0 || cnt > 16) { r.err = 1; break; }
            MTLScissorRect srs[16];
            for (uint32_t i = 0; i < cnt; i++) {
                AgxScissorWire sw;
                if (!rd_bytes(&r, &sw, sizeof(sw))) break;
                srs[i] = (MTLScissorRect){ (NSUInteger)sw.x, (NSUInteger)sw.y, (NSUInteger)sw.width, (NSUInteger)sw.height };
            }
            if (!r.err && rend) {
                if (cnt == 1) [rend setScissorRect:srs[0]];
                else [rend setScissorRects:srs count:cnt];
            }
            break;
        }
        case AGX_CMD_R_SET_CULL_MODE: {
            uint32_t m = rd_u32(&r);
            if (rend) [rend setCullMode:(MTLCullMode)m];
            break;
        }
        case AGX_CMD_R_SET_FRONT_FACING: {
            uint32_t w = rd_u32(&r);
            if (rend) [rend setFrontFacingWinding:(MTLWinding)w];
            break;
        }
        case AGX_CMD_R_SET_DEPTH_CLIP: {
            uint32_t m = rd_u32(&r);
            if (rend) [rend setDepthClipMode:(MTLDepthClipMode)m];
            break;
        }
        case AGX_CMD_R_SET_DEPTH_BIAS: {
            float b = rd_f32(&r), s = rd_f32(&r), c = rd_f32(&r);
            if (rend) [rend setDepthBias:b slopeScale:s clamp:c];
            break;
        }
        case AGX_CMD_R_SET_FILL_MODE: {
            uint32_t m = rd_u32(&r);
            if (rend) [rend setTriangleFillMode:(MTLTriangleFillMode)m];
            break;
        }
        case AGX_CMD_R_SET_BLEND_COLOR: {
            float cr = rd_f32(&r), cg = rd_f32(&r), cbv = rd_f32(&r), ca = rd_f32(&r);
            if (rend) [rend setBlendColorRed:cr green:cg blue:cbv alpha:ca];
            break;
        }
        case AGX_CMD_R_SET_STENCIL_REF: {
            uint32_t f = rd_u32(&r), b = rd_u32(&r);
            if (rend) [rend setStencilFrontReferenceValue:f backReferenceValue:b];
            break;
        }
        case AGX_CMD_R_SET_VERTEX_BUF: {
            uint32_t idx = rd_u32(&r); uint64_t bid = rd_u64(&r), off = rd_u64(&r);
            if (rend) [rend setVertexBuffer:[st objectForId:bid] offset:(NSUInteger)off atIndex:idx];
            break;
        }
        case AGX_CMD_R_SET_VERTEX_BUF_OFF: {
            uint32_t idx = rd_u32(&r); uint64_t off = rd_u64(&r);
            if (rend) [rend setVertexBufferOffset:(NSUInteger)off atIndex:idx];
            break;
        }
        case AGX_CMD_R_SET_VERTEX_BYTES: {
            uint32_t idx = rd_u32(&r), blen = rd_u32(&r);
            if ((size_t)(r.end - r.p) < blen) { r.err = 1; break; }
            if (rend) [rend setVertexBytes:r.p length:blen atIndex:idx];
            r.p += blen;
            break;
        }
        case AGX_CMD_R_SET_VERTEX_TEX: {
            uint32_t idx = rd_u32(&r); uint64_t tid = rd_u64(&r);
            if (rend) [rend setVertexTexture:[st objectForId:tid] atIndex:idx];
            break;
        }
        case AGX_CMD_R_SET_VERTEX_SAMP: {
            uint32_t idx = rd_u32(&r); uint64_t sid = rd_u64(&r);
            if (rend) [rend setVertexSamplerState:[st objectForId:sid] atIndex:idx];
            break;
        }
        case AGX_CMD_R_SET_FRAG_BUF: {
            uint32_t idx = rd_u32(&r); uint64_t bid = rd_u64(&r), off = rd_u64(&r);
            if (rend) [rend setFragmentBuffer:[st objectForId:bid] offset:(NSUInteger)off atIndex:idx];
            break;
        }
        case AGX_CMD_R_SET_FRAG_BUF_OFF: {
            uint32_t idx = rd_u32(&r); uint64_t off = rd_u64(&r);
            if (rend) [rend setFragmentBufferOffset:(NSUInteger)off atIndex:idx];
            break;
        }
        case AGX_CMD_R_SET_FRAG_BYTES: {
            uint32_t idx = rd_u32(&r), blen = rd_u32(&r);
            if ((size_t)(r.end - r.p) < blen) { r.err = 1; break; }
            if (rend) [rend setFragmentBytes:r.p length:blen atIndex:idx];
            r.p += blen;
            break;
        }
        case AGX_CMD_R_SET_FRAG_TEX: {
            uint32_t idx = rd_u32(&r); uint64_t tid = rd_u64(&r);
            if (rend) [rend setFragmentTexture:[st objectForId:tid] atIndex:idx];
            break;
        }
        case AGX_CMD_R_SET_FRAG_SAMP: {
            uint32_t idx = rd_u32(&r); uint64_t sid = rd_u64(&r);
            if (rend) [rend setFragmentSamplerState:[st objectForId:sid] atIndex:idx];
            break;
        }
        case AGX_CMD_R_DRAW_PRIMITIVES: {
            uint32_t pt = rd_u32(&r), vs = rd_u32(&r), vc = rd_u32(&r), ic = rd_u32(&r), bi = rd_u32(&r);
            if (rend) [rend drawPrimitives:(MTLPrimitiveType)pt vertexStart:vs vertexCount:vc instanceCount:ic baseInstance:bi];
            break;
        }
        case AGX_CMD_R_DRAW_INDEXED: {
            uint32_t pt = rd_u32(&r), ic = rd_u32(&r), it = rd_u32(&r);
            uint64_t ibuf = rd_u64(&r), ioff = rd_u64(&r);
            uint32_t instc = rd_u32(&r); int32_t bv = rd_i32(&r); uint32_t bi = rd_u32(&r);
            id<MTLBuffer> b = [st objectForId:ibuf];
            if (rend && b) [rend drawIndexedPrimitives:(MTLPrimitiveType)pt indexCount:ic indexType:(MTLIndexType)it indexBuffer:b indexBufferOffset:(NSUInteger)ioff instanceCount:instc baseVertex:bv baseInstance:bi];
            break;
        }
        case AGX_CMD_R_DRAW_INDIRECT: {
            uint32_t pt = rd_u32(&r); uint64_t bid = rd_u64(&r), off = rd_u64(&r);
            id<MTLBuffer> b = [st objectForId:bid];
            if (rend && b) [rend drawPrimitives:(MTLPrimitiveType)pt indirectBuffer:b indirectBufferOffset:(NSUInteger)off];
            break;
        }
        case AGX_CMD_R_DRAW_INDEXED_INDIRECT: {
            uint32_t pt = rd_u32(&r), it = rd_u32(&r);
            uint64_t ib = rd_u64(&r), io = rd_u64(&r), indb = rd_u64(&r), indo = rd_u64(&r);
            id<MTLBuffer> b1 = [st objectForId:ib], b2 = [st objectForId:indb];
            if (rend && b1 && b2) [rend drawIndexedPrimitives:(MTLPrimitiveType)pt indexType:(MTLIndexType)it indexBuffer:b1 indexBufferOffset:(NSUInteger)io indirectBuffer:b2 indirectBufferOffset:(NSUInteger)indo];
            break;
        }
        case AGX_CMD_R_UPDATE_FENCE: {
            uint64_t fid = rd_u64(&r); uint32_t stages = rd_u32(&r);
            id<MTLFence> f = [st objectForId:fid];
            if (rend && f) [rend updateFence:f afterStages:(MTLRenderStages)stages];
            break;
        }
        case AGX_CMD_R_WAIT_FENCE: {
            uint64_t fid = rd_u64(&r); uint32_t stages = rd_u32(&r);
            id<MTLFence> f = [st objectForId:fid];
            if (rend && f) [rend waitForFence:f beforeStages:(MTLRenderStages)stages];
            break;
        }
        case AGX_CMD_R_MEMORY_BARRIER: {
            uint32_t sc = rd_u32(&r), af = rd_u32(&r), bf = rd_u32(&r);
            if (rend) [rend memoryBarrierWithScope:(MTLBarrierScope)sc afterStages:(MTLRenderStages)af beforeStages:(MTLRenderStages)bf];
            break;
        }
        case AGX_CMD_R_USE_RESOURCE: {
            uint64_t rid = rd_u64(&r); uint32_t u = rd_u32(&r), stg = rd_u32(&r);
            id<MTLResource> res = [st objectForId:rid];
            if (rend && res) {
                if (stg) [rend useResource:res usage:(MTLResourceUsage)u stages:(MTLRenderStages)stg];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
                else [rend useResource:res usage:(MTLResourceUsage)u];
#pragma clang diagnostic pop
            }
            break;
        }
        case AGX_CMD_R_SET_VISIBILITY_MODE: {
            uint32_t m = rd_u32(&r); uint64_t off = rd_u64(&r);
            if (rend) [rend setVisibilityResultMode:(MTLVisibilityResultMode)m offset:(NSUInteger)off];
            break;
        }
        case AGX_CMD_R_SET_VERTEX_SAMP_LOD: {
            uint32_t idx = rd_u32(&r); uint64_t sid = rd_u64(&r);
            float lmin = rd_f32(&r), lmax = rd_f32(&r);
            if (rend) [rend setVertexSamplerState:[st objectForId:sid] lodMinClamp:lmin lodMaxClamp:lmax atIndex:idx];
            break;
        }
        case AGX_CMD_R_SET_FRAG_SAMP_LOD: {
            uint32_t idx = rd_u32(&r); uint64_t sid = rd_u64(&r);
            float lmin = rd_f32(&r), lmax = rd_f32(&r);
            if (rend) [rend setFragmentSamplerState:[st objectForId:sid] lodMinClamp:lmin lodMaxClamp:lmax atIndex:idx];
            break;
        }
        case AGX_CMD_R_SET_COLOR_STORE: {
            uint32_t idx = rd_u32(&r), act = rd_u32(&r), opts = rd_u32(&r);
            if (rend) {
                [rend setColorStoreAction:(MTLStoreAction)act atIndex:idx];
                if (opts) [rend setColorStoreActionOptions:(MTLStoreActionOptions)opts atIndex:idx];
            }
            break;
        }
        case AGX_CMD_R_SET_DEPTH_STORE: {
            uint32_t act = rd_u32(&r), opts = rd_u32(&r);
            if (rend) {
                [rend setDepthStoreAction:(MTLStoreAction)act];
                if (opts) [rend setDepthStoreActionOptions:(MTLStoreActionOptions)opts];
            }
            break;
        }
        case AGX_CMD_R_SET_STENCIL_STORE: {
            uint32_t act = rd_u32(&r), opts = rd_u32(&r);
            if (rend) {
                [rend setStencilStoreAction:(MTLStoreAction)act];
                if (opts) [rend setStencilStoreActionOptions:(MTLStoreActionOptions)opts];
            }
            break;
        }
        case AGX_CMD_R_USE_HEAP: {
            uint64_t hid = rd_u64(&r); uint32_t stg = rd_u32(&r);
            id<MTLHeap> h = [st objectForId:hid];
            if (rend && h) {
                if (stg) [rend useHeap:h stages:(MTLRenderStages)stg];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
                else [rend useHeap:h];
#pragma clang diagnostic pop
            }
            break;
        }
        case AGX_CMD_R_SET_TG_MEM: {
            uint32_t idx = rd_u32(&r), tlen = rd_u32(&r), off = rd_u32(&r);
            if (rend) [rend setThreadgroupMemoryLength:tlen offset:off atIndex:idx];
            break;
        }
        case AGX_CMD_R_DISPATCH_TILE: {
            uint64_t tw = rd_u64(&r), th = rd_u64(&r), td = rd_u64(&r);
            if (rend) [rend dispatchThreadsPerTile:MTLSizeMake((NSUInteger)tw, (NSUInteger)th, (NSUInteger)td)];
            break;
        }
        case AGX_CMD_R_SET_TILE_BUF: {
            uint32_t idx = rd_u32(&r); uint64_t bid = rd_u64(&r), off = rd_u64(&r);
            if (rend) [rend setTileBuffer:[st objectForId:bid] offset:(NSUInteger)off atIndex:idx];
            break;
        }
        case AGX_CMD_R_SET_TILE_BYTES: {
            uint32_t idx = rd_u32(&r), blen = rd_u32(&r);
            if ((size_t)(r.end - r.p) < blen) { r.err = 1; break; }
            if (rend) [rend setTileBytes:r.p length:blen atIndex:idx];
            r.p += blen;
            break;
        }
        case AGX_CMD_R_SET_TILE_TEX: {
            uint32_t idx = rd_u32(&r); uint64_t tid = rd_u64(&r);
            if (rend) [rend setTileTexture:[st objectForId:tid] atIndex:idx];
            break;
        }
        case AGX_CMD_R_SET_TILE_SAMP: {
            uint32_t idx = rd_u32(&r); uint64_t sid = rd_u64(&r);
            if (rend) [rend setTileSamplerState:[st objectForId:sid] atIndex:idx];
            break;
        }
        case AGX_CMD_R_SET_TESS_BUF: {
            uint64_t bid = rd_u64(&r), off = rd_u64(&r); uint32_t stride = rd_u32(&r);
            if (rend) [rend setTessellationFactorBuffer:[st objectForId:bid] offset:(NSUInteger)off instanceStride:stride];
            break;
        }
        case AGX_CMD_R_SET_TESS_SCALE: {
            float sc = rd_f32(&r);
            if (rend) [rend setTessellationFactorScale:sc];
            break;
        }
        case AGX_CMD_R_DRAW_PATCHES: {
            uint32_t ncp = rd_u32(&r), ps = rd_u32(&r), pc = rd_u32(&r);
            uint64_t pb = rd_u64(&r), po = rd_u64(&r);
            uint32_t ic = rd_u32(&r), bi = rd_u32(&r);
            if (rend) [rend drawPatches:ncp patchStart:ps patchCount:pc
                       patchIndexBuffer:[st objectForId:pb] patchIndexBufferOffset:(NSUInteger)po
                          instanceCount:ic baseInstance:bi];
            break;
        }
        case AGX_CMD_R_DRAW_INDEXED_PATCHES: {
            uint32_t ncp = rd_u32(&r), ps = rd_u32(&r), pc = rd_u32(&r);
            uint64_t pb = rd_u64(&r), po = rd_u64(&r), cb2 = rd_u64(&r), co2 = rd_u64(&r);
            uint32_t ic = rd_u32(&r), bi = rd_u32(&r);
            if (rend) [rend drawIndexedPatches:ncp patchStart:ps patchCount:pc
                              patchIndexBuffer:[st objectForId:pb] patchIndexBufferOffset:(NSUInteger)po
                       controlPointIndexBuffer:[st objectForId:cb2] controlPointIndexBufferOffset:(NSUInteger)co2
                                 instanceCount:ic baseInstance:bi];
            break;
        }
        case AGX_CMD_R_SET_VERTEX_AMP: {
            uint32_t cnt = rd_u32(&r);
            if (cnt > 8) { r.err = 1; break; }
            MTLVertexAmplificationViewMapping vm[8];
            for (uint32_t i = 0; i < cnt; i++) {
                AgxVertexAmpWire aw;
                if (!rd_bytes(&r, &aw, sizeof(aw))) break;
                vm[i].viewportArrayIndexOffset = aw.viewport_idx_offset;
                vm[i].renderTargetArrayIndexOffset = aw.render_target_idx_offset;
            }
            if (!r.err && rend) [rend setVertexAmplificationCount:cnt viewMappings:cnt ? vm : NULL];
            break;
        }
        case AGX_CMD_R_SET_LINE_WIDTH: {
            float lw = rd_f32(&r);
            if (rend && [rend respondsToSelector:@selector(setLineWidth:)])
                ((void (*)(id, SEL, float))objc_msgSend)(rend, @selector(setLineWidth:), lw);
            break;
        }
        case AGX_CMD_R_SET_POINT_SIZE: {
            float ps = rd_f32(&r);
            if (rend && [rend respondsToSelector:@selector(setPointSize:)])
                ((void (*)(id, SEL, float))objc_msgSend)(rend, @selector(setPointSize:), ps);
            break;
        }
        case AGX_CMD_R_SET_PROVOKING_VERTEX: {
            uint32_t mode = rd_u32(&r);
            if (rend && [rend respondsToSelector:@selector(setProvokingVertexMode:)])
                ((void (*)(id, SEL, NSUInteger))objc_msgSend)(rend, @selector(setProvokingVertexMode:), (NSUInteger)mode);
            break;
        }
        case AGX_CMD_R_SET_PRIM_RESTART: {
            uint32_t en = rd_u32(&r), idx = rd_u32(&r);
            if (rend && [rend respondsToSelector:@selector(setPrimitiveRestartEnabled:index:)])
                ((void (*)(id, SEL, BOOL, NSUInteger))objc_msgSend)(rend, @selector(setPrimitiveRestartEnabled:index:), en != 0, (NSUInteger)idx);
            break;
        }
        case AGX_CMD_R_SET_GL_BOOL_STATE: {
            uint32_t which = rd_u32(&r), val = rd_u32(&r);
            SEL s = NULL;
            if (which == 1) s = @selector(setViewportTransformEnabled:);
            else if (which == 2) s = @selector(setTwoSideEnabled:);
            else if (which == 3) s = @selector(setDitherEnabled:);
            else if (which == 4) s = @selector(setPointCoordYFlipEnabled:);
            else if (which == 5) s = @selector(setDepthStencilWriteDisabled:);
            if (rend && s && [rend respondsToSelector:s])
                ((void (*)(id, SEL, BOOL))objc_msgSend)(rend, s, val != 0);
            break;
        }
        case AGX_CMD_R_SET_RESOLVE_TEX: {
            uint32_t kind = rd_u32(&r), idx = rd_u32(&r);
            uint64_t tid = rd_u64(&r), sl = rd_u64(&r), dp = rd_u64(&r), lv = rd_u64(&r);
            uint32_t yi = rd_u32(&r);
            id<MTLTexture> t = [st objectForId:tid];
            if (rend && t) {
                if (kind == 0 && [rend respondsToSelector:@selector(setColorResolveTexture:slice:depthPlane:level:yInvert:atIndex:)])
                    ((void (*)(id, SEL, id, NSUInteger, NSUInteger, NSUInteger, BOOL, NSUInteger))objc_msgSend)(
                        rend, @selector(setColorResolveTexture:slice:depthPlane:level:yInvert:atIndex:), t, sl, dp, lv, yi != 0, idx);
                else if (kind == 1 && [rend respondsToSelector:@selector(setDepthResolveTexture:slice:depthPlane:level:yInvert:)])
                    ((void (*)(id, SEL, id, NSUInteger, NSUInteger, NSUInteger, BOOL))objc_msgSend)(
                        rend, @selector(setDepthResolveTexture:slice:depthPlane:level:yInvert:), t, sl, dp, lv, yi != 0);
                else if (kind == 2 && [rend respondsToSelector:@selector(setStencilResolveTexture:slice:depthPlane:level:yInvert:)])
                    ((void (*)(id, SEL, id, NSUInteger, NSUInteger, NSUInteger, BOOL))objc_msgSend)(
                        rend, @selector(setStencilResolveTexture:slice:depthPlane:level:yInvert:), t, sl, dp, lv, yi != 0);
            }
            break;
        }

        /* ---- Compute Command Encoder ---- */
        case AGX_CMD_BEGIN_COMPUTE: {
            uint32_t dt = rd_u32(&r);
            comp = [cb computeCommandEncoderWithDispatchType:(MTLDispatchType)dt];
            break;
        }
        case AGX_CMD_C_SET_PSO: {
            id<MTLComputePipelineState> pso = [st objectForId:rd_u64(&r)];
            if (comp && pso) [comp setComputePipelineState:pso];
            break;
        }
        case AGX_CMD_C_SET_BUF: {
            uint32_t idx = rd_u32(&r); uint64_t bid = rd_u64(&r), off = rd_u64(&r);
            if (comp) [comp setBuffer:[st objectForId:bid] offset:(NSUInteger)off atIndex:idx];
            break;
        }
        case AGX_CMD_C_SET_BUF_OFF: {
            uint32_t idx = rd_u32(&r); uint64_t off = rd_u64(&r);
            if (comp) [comp setBufferOffset:(NSUInteger)off atIndex:idx];
            break;
        }
        case AGX_CMD_C_SET_BYTES: {
            uint32_t idx = rd_u32(&r), blen = rd_u32(&r);
            if ((size_t)(r.end - r.p) < blen) { r.err = 1; break; }
            if (comp) [comp setBytes:r.p length:blen atIndex:idx];
            r.p += blen;
            break;
        }
        case AGX_CMD_C_SET_TEX: {
            uint32_t idx = rd_u32(&r); uint64_t tid = rd_u64(&r);
            if (comp) [comp setTexture:[st objectForId:tid] atIndex:idx];
            break;
        }
        case AGX_CMD_C_SET_SAMP: {
            uint32_t idx = rd_u32(&r); uint64_t sid = rd_u64(&r);
            if (comp) [comp setSamplerState:[st objectForId:sid] atIndex:idx];
            break;
        }
        case AGX_CMD_C_SET_TG_MEM: {
            uint32_t idx = rd_u32(&r), tlen = rd_u32(&r);
            if (comp) [comp setThreadgroupMemoryLength:tlen atIndex:idx];
            break;
        }
        case AGX_CMD_C_DISPATCH_TG: {
            uint64_t gw = rd_u64(&r), gh = rd_u64(&r), gd = rd_u64(&r);
            uint64_t tw = rd_u64(&r), th = rd_u64(&r), td = rd_u64(&r);
            if (comp) [comp dispatchThreadgroups:MTLSizeMake((NSUInteger)gw, (NSUInteger)gh, (NSUInteger)gd)
                           threadsPerThreadgroup:MTLSizeMake((NSUInteger)tw, (NSUInteger)th, (NSUInteger)td)];
            break;
        }
        case AGX_CMD_C_DISPATCH_THREADS: {
            uint64_t gw = rd_u64(&r), gh = rd_u64(&r), gd = rd_u64(&r);
            uint64_t tw = rd_u64(&r), th = rd_u64(&r), td = rd_u64(&r);
            if (comp) [comp dispatchThreads:MTLSizeMake((NSUInteger)gw, (NSUInteger)gh, (NSUInteger)gd)
                      threadsPerThreadgroup:MTLSizeMake((NSUInteger)tw, (NSUInteger)th, (NSUInteger)td)];
            break;
        }
        case AGX_CMD_C_DISPATCH_INDIRECT: {
            uint64_t bid = rd_u64(&r), off = rd_u64(&r);
            uint64_t tw = rd_u64(&r), th = rd_u64(&r), td = rd_u64(&r);
            id<MTLBuffer> b = [st objectForId:bid];
            if (comp && b) [comp dispatchThreadgroupsWithIndirectBuffer:b indirectBufferOffset:(NSUInteger)off
                                                  threadsPerThreadgroup:MTLSizeMake((NSUInteger)tw, (NSUInteger)th, (NSUInteger)td)];
            break;
        }
        case AGX_CMD_C_MEMORY_BARRIER: {
            uint32_t sc = rd_u32(&r);
            if (comp) [comp memoryBarrierWithScope:(MTLBarrierScope)sc];
            break;
        }
        case AGX_CMD_C_UPDATE_FENCE: {
            id<MTLFence> f = [st objectForId:rd_u64(&r)];
            if (comp && f) [comp updateFence:f];
            break;
        }
        case AGX_CMD_C_WAIT_FENCE: {
            id<MTLFence> f = [st objectForId:rd_u64(&r)];
            if (comp && f) [comp waitForFence:f];
            break;
        }
        case AGX_CMD_C_USE_RESOURCE: {
            uint64_t rid = rd_u64(&r); uint32_t u = rd_u32(&r);
            id<MTLResource> res = [st objectForId:rid];
            if (comp && res) [comp useResource:res usage:(MTLResourceUsage)u];
            break;
        }
        case AGX_CMD_C_SET_STAGE_IN_REGION: {
            uint64_t ox = rd_u64(&r), oy = rd_u64(&r), oz = rd_u64(&r);
            uint64_t sw = rd_u64(&r), sh = rd_u64(&r), sd = rd_u64(&r);
            if (comp) [comp setStageInRegion:MTLRegionMake3D((NSUInteger)ox, (NSUInteger)oy, (NSUInteger)oz,
                                                             (NSUInteger)sw, (NSUInteger)sh, (NSUInteger)sd)];
            break;
        }
        case AGX_CMD_C_SET_SAMP_LOD: {
            uint32_t idx = rd_u32(&r); uint64_t sid = rd_u64(&r);
            float lmin = rd_f32(&r), lmax = rd_f32(&r);
            if (comp) [comp setSamplerState:[st objectForId:sid] lodMinClamp:lmin lodMaxClamp:lmax atIndex:idx];
            break;
        }
        case AGX_CMD_C_USE_HEAP: {
            id<MTLHeap> h = [st objectForId:rd_u64(&r)];
            if (comp && h) [comp useHeap:h];
            break;
        }

        /* ---- Blit Command Encoder ---- */
        case AGX_CMD_BEGIN_BLIT: {
            blit = [cb blitCommandEncoder];
            break;
        }
        case AGX_CMD_B_COPY_BUF_TO_BUF: {
            uint64_t sb = rd_u64(&r), so = rd_u64(&r), db = rd_u64(&r), d_o = rd_u64(&r), sz = rd_u64(&r);
            id<MTLBuffer> s = [st objectForId:sb], d = [st objectForId:db];
            if (blit && s && d) [blit copyFromBuffer:s sourceOffset:(NSUInteger)so toBuffer:d destinationOffset:(NSUInteger)d_o size:(NSUInteger)sz];
            break;
        }
        case AGX_CMD_B_FILL_BUF: {
            uint64_t bid = rd_u64(&r), loc = rd_u64(&r), flen = rd_u64(&r);
            uint8_t val = rd_u8(&r);
            id<MTLBuffer> b = [st objectForId:bid];
            if (blit && b) [blit fillBuffer:b range:NSMakeRange((NSUInteger)loc, (NSUInteger)flen) value:val];
            break;
        }
        case AGX_CMD_B_COPY_TEX_TO_TEX: {
            AgxCopyTexToTexWire w;
            if (!rd_bytes(&r, &w, sizeof(w))) break;
            id<MTLTexture> s = [st objectForId:w.src_tex], d = [st objectForId:w.dst_tex];
            if (blit && s && d) {
                [blit copyFromTexture:s sourceSlice:(NSUInteger)w.src_slice sourceLevel:(NSUInteger)w.src_level
                         sourceOrigin:MTLOriginMake((NSUInteger)w.sx, (NSUInteger)w.sy, (NSUInteger)w.sz)
                           sourceSize:MTLSizeMake((NSUInteger)w.sw, (NSUInteger)w.sh, (NSUInteger)w.sd)
                            toTexture:d destinationSlice:(NSUInteger)w.dst_slice destinationLevel:(NSUInteger)w.dst_level
                    destinationOrigin:MTLOriginMake((NSUInteger)w.dx, (NSUInteger)w.dy, (NSUInteger)w.dz)];
            }
            break;
        }
        case AGX_CMD_B_COPY_BUF_TO_TEX: {
            AgxCopyBufTexWire w;
            if (!rd_bytes(&r, &w, sizeof(w))) break;
            id<MTLBuffer> b = [st objectForId:w.buf_id];
            id<MTLTexture> t = [st objectForId:w.tex_id];
            if (blit && b && t) {
                [blit copyFromBuffer:b sourceOffset:(NSUInteger)w.buf_off
                   sourceBytesPerRow:(NSUInteger)w.buf_bpr sourceBytesPerImage:(NSUInteger)w.buf_bpi
                          sourceSize:MTLSizeMake((NSUInteger)w.sw, (NSUInteger)w.sh, (NSUInteger)w.sd)
                           toTexture:t destinationSlice:(NSUInteger)w.tex_slice destinationLevel:(NSUInteger)w.tex_level
                   destinationOrigin:MTLOriginMake((NSUInteger)w.ox, (NSUInteger)w.oy, (NSUInteger)w.oz)
                             options:(MTLBlitOption)w.options];
            }
            break;
        }
        case AGX_CMD_B_COPY_TEX_TO_BUF: {
            AgxCopyBufTexWire w;
            if (!rd_bytes(&r, &w, sizeof(w))) break;
            id<MTLTexture> t = [st objectForId:w.tex_id];
            id<MTLBuffer> b = [st objectForId:w.buf_id];
            if (blit && t && b) {
                [blit copyFromTexture:t sourceSlice:(NSUInteger)w.tex_slice sourceLevel:(NSUInteger)w.tex_level
                         sourceOrigin:MTLOriginMake((NSUInteger)w.ox, (NSUInteger)w.oy, (NSUInteger)w.oz)
                           sourceSize:MTLSizeMake((NSUInteger)w.sw, (NSUInteger)w.sh, (NSUInteger)w.sd)
                             toBuffer:b destinationOffset:(NSUInteger)w.buf_off
               destinationBytesPerRow:(NSUInteger)w.buf_bpr destinationBytesPerImage:(NSUInteger)w.buf_bpi
                              options:(MTLBlitOption)w.options];
            }
            break;
        }
        case AGX_CMD_B_GEN_MIPMAPS: {
            id<MTLTexture> t = [st objectForId:rd_u64(&r)];
            if (blit && t) [blit generateMipmapsForTexture:t];
            break;
        }
        case AGX_CMD_B_SYNC_RESOURCE: {
            (void)rd_u64(&r); /* UMA: Shared memory is already coherent */
            break;
        }
        case AGX_CMD_B_UPDATE_FENCE: {
            id<MTLFence> f = [st objectForId:rd_u64(&r)];
            if (blit && f) [blit updateFence:f];
            break;
        }
        case AGX_CMD_B_WAIT_FENCE: {
            id<MTLFence> f = [st objectForId:rd_u64(&r)];
            if (blit && f) [blit waitForFence:f];
            break;
        }
        case AGX_CMD_B_OPTIMIZE_TEX: {
            id<MTLTexture> t = [st objectForId:rd_u64(&r)];
            uint32_t m = rd_u32(&r);
            if (blit && t) {
                if (m == 0) [blit optimizeContentsForGPUAccess:t];
                else [blit optimizeContentsForCPUAccess:t];
            }
            break;
        }
        case AGX_CMD_B_COPY_TEX_RANGE: {
            uint64_t stid = rd_u64(&r), ss = rd_u64(&r), sl = rd_u64(&r);
            uint64_t dtid = rd_u64(&r), ds = rd_u64(&r), dl = rd_u64(&r);
            uint64_t sc = rd_u64(&r), lc = rd_u64(&r);
            id<MTLTexture> s = [st objectForId:stid], d = [st objectForId:dtid];
            if (blit && s && d) {
                [blit copyFromTexture:s sourceSlice:(NSUInteger)ss sourceLevel:(NSUInteger)sl
                            toTexture:d destinationSlice:(NSUInteger)ds destinationLevel:(NSUInteger)dl
                           sliceCount:(NSUInteger)sc levelCount:(NSUInteger)lc];
            }
            break;
        }
        default:
            r.err = 1;
            break;
        }
    }

    if (rend) [rend endEncoding];
    if (comp) [comp endEncoding];
    if (blit) [blit endEncoding];
    return !r.err;
}

/* Serialize MTLBinding / MTLArgument array to property-list-compatible NSArray<NSDictionary *> */
static NSArray<NSDictionary *> *serializeBindings(NSArray<id<MTLBinding>> *bindings) {
    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:bindings.count];
    for (id<MTLBinding> b in bindings) {
        NSMutableDictionary *d = [NSMutableDictionary dictionary];
        d[@"name"] = b.name ?: @"";
        d[@"type"] = @(b.type);
        d[@"access"] = @(b.access);
        d[@"index"] = @(b.index);
        d[@"used"] = @(b.isUsed);
        d[@"arg"] = @(b.isArgument);
        if (b.type == MTLBindingTypeBuffer) {
            id<MTLBufferBinding> bb = (id<MTLBufferBinding>)b;
            d[@"buf_align"] = @(bb.bufferAlignment);
            d[@"buf_size"] = @(bb.bufferDataSize);
            d[@"buf_dtype"] = @(bb.bufferDataType);
        } else if (b.type == MTLBindingTypeTexture) {
            id<MTLTextureBinding> tb = (id<MTLTextureBinding>)b;
            d[@"tex_type"] = @(tb.textureType);
            d[@"tex_dtype"] = @(tb.textureDataType);
            d[@"tex_depth"] = @(tb.isDepthTexture);
            d[@"arr_len"] = @(tb.arrayLength);
        } else if (b.type == MTLBindingTypeThreadgroupMemory) {
            id<MTLThreadgroupBinding> tg = (id<MTLThreadgroupBinding>)b;
            d[@"tg_align"] = @(tg.threadgroupMemoryAlignment);
            d[@"tg_size"] = @(tg.threadgroupMemoryDataSize);
        }
        [arr addObject:d];
    }
    return arr;
}

static NSData *serializeFunctionMeta(id<MTLFunction> fn) {
    NSMutableDictionary *meta = [NSMutableDictionary dictionary];
    NSMutableArray *vas = [NSMutableArray array];
    for (MTLVertexAttribute *va in fn.vertexAttributes) {
        [vas addObject:@{
            @"name": va.name ?: @"",
            @"idx": @(va.attributeIndex),
            @"type": @(va.attributeType),
            @"active": @(va.isActive),
            @"patch": @(va.isPatchData),
            @"patch_cp": @(va.isPatchControlPointData),
        }];
    }
    meta[@"va"] = vas;
    NSMutableArray *sia = [NSMutableArray array];
    for (MTLAttribute *a in fn.stageInputAttributes) {
        [sia addObject:@{
            @"name": a.name ?: @"",
            @"idx": @(a.attributeIndex),
            @"type": @(a.attributeType),
            @"active": @(a.isActive),
            @"patch": @(a.isPatchData),
            @"patch_cp": @(a.isPatchControlPointData),
        }];
    }
    meta[@"sia"] = sia;
    NSMutableDictionary *fcs = [NSMutableDictionary dictionary];
    [fn.functionConstantsDictionary enumerateKeysAndObjectsUsingBlock:^(NSString *k, MTLFunctionConstant *c, BOOL *stop) {
        (void)stop;
        fcs[k] = @{
            @"name": c.name ?: k,
            @"type": @(c.type),
            @"idx": @(c.index),
            @"req": @(c.required),
        };
    }];
    meta[@"fcs"] = fcs;
    return [NSPropertyListSerialization dataWithPropertyList:meta format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
}

static id decodeStitchRef(NSDictionary *d, NSArray *decodedNodes) {
    NSString *kind = d[@"kind"];
    if ([kind isEqualToString:@"ref"]) {
        NSUInteger idx = [d[@"idx"] unsignedIntegerValue];
        return (idx < decodedNodes.count) ? decodedNodes[idx] : nil;
    }
    if ([kind isEqualToString:@"input"]) {
        return [[MTLFunctionStitchingInputNode alloc] initWithArgumentIndex:[d[@"arg_idx"] unsignedIntegerValue]];
    }
    if ([kind isEqualToString:@"builtin_grid"]) {
        Class c = objc_getClass("MTLFunctionStitchingBuiltinThreadPositionInGrid");
        return c ? [[c alloc] init] : nil;
    }
    if ([kind isEqualToString:@"builtin_tg"]) {
        Class c = objc_getClass("MTLFunctionStitchingBuiltinThreadPositionInThreadgroup");
        return c ? [[c alloc] init] : nil;
    }
    if ([kind isEqualToString:@"in_buf_addr"]) {
        Class c = objc_getClass("MTLFunctionStitchingInputBufferAddress");
        if (!c) return nil;
        return ((id (*)(id, SEL, NSUInteger, NSUInteger, BOOL))objc_msgSend)(
            [c alloc], @selector(initWithBindIndex:byteOffset:dereference:),
            [d[@"bind_idx"] unsignedIntegerValue],
            [d[@"byte_off"] unsignedIntegerValue],
            [d[@"deref"] boolValue]);
    }
    if ([kind hasPrefix:@"MTLFunctionStitchingInput"]) {
        Class c = objc_getClass([kind UTF8String]);
        if (!c) return nil;
        return ((id (*)(id, SEL, NSUInteger))objc_msgSend)(
            [c alloc], @selector(initWithBindIndex:), [d[@"bind_idx"] unsignedIntegerValue]);
    }
    if ([kind isEqualToString:@"early_ret"]) {
        Class c = objc_getClass("MTLFunctionStitchingEarlyReturnNode");
        if (!c) return nil;
        id cond = d[@"cond"] ? decodeStitchRef(d[@"cond"], decodedNodes) : nil;
        NSMutableArray *deps = [NSMutableArray array];
        for (NSDictionary *dd in d[@"deps"]) {
            id dn = decodeStitchRef(dd, decodedNodes);
            if (dn) [deps addObject:dn];
        }
        return ((id (*)(id, SEL, id, id))objc_msgSend)(
            [c alloc], @selector(initWithCondition:controlDependencies:), cond, deps);
    }
    NSString *name = d[@"name"] ?: @"";
    NSMutableArray *args = [NSMutableArray array];
    for (NSDictionary *ad in d[@"args"]) {
        id n = decodeStitchRef(ad, decodedNodes);
        if (n) [args addObject:n];
    }
    NSMutableArray *deps = [NSMutableArray array];
    for (NSDictionary *dd in d[@"deps"]) {
        id dn = decodeStitchRef(dd, decodedNodes);
        if (dn) [deps addObject:dn];
    }
    if ([kind isEqualToString:@"fn_spi"]) {
        Class c = objc_getClass("MTLFunctionStitchingFunctionNodeSPI");
        if (c) {
            return ((id (*)(id, SEL, id, id, id, BOOL))objc_msgSend)(
                [c alloc], @selector(initWithName:arguments:controlDependencies:isEarlyReturn:),
                name, args, deps, [d[@"is_early"] boolValue]);
        }
    }
    return [[MTLFunctionStitchingFunctionNode alloc] initWithName:name arguments:args controlDependencies:deps];
}

static void handleMessage(AgxClientState *st, xpc_connection_t peer, xpc_object_t msg) {
    @autoreleasepool {
        uint64_t op = xpc_dictionary_get_uint64(msg, "op");
        xpc_object_t reply = xpc_dictionary_create_reply(msg);

        switch (op) {
        case AGX_OP_GET_DEVICE_INFO: {
            AgxDeviceInfoWire info;
            fillDeviceInfo(gRealDevice, &info);
            if (reply) xpc_dictionary_set_data(reply, "info", &info, sizeof(info));
            break;
        }
        case AGX_OP_RELEASE_OBJ: {
            uint64_t oid = xpc_dictionary_get_uint64(msg, "id");
            [st removeObject:oid];
            break;
        }
        case AGX_OP_NEW_COMMAND_QUEUE: {
            uint64_t maxCB = xpc_dictionary_get_uint64(msg, "max_cb");
            id<MTLCommandQueue> q = maxCB ? [gRealDevice newCommandQueueWithMaxCommandBufferCount:(NSUInteger)maxCB]
                                          : [gRealDevice newCommandQueue];
            if (reply) xpc_dictionary_set_uint64(reply, "id", [st addObject:q]);
            break;
        }
        case AGX_OP_NEW_BUFFER: {
            uint64_t len = xpc_dictionary_get_uint64(msg, "len");
            MTLResourceOptions opts = normalizeResourceOptions((MTLResourceOptions)xpc_dictionary_get_uint64(msg, "opts"));
            xpc_object_t sh = xpc_dictionary_get_value(msg, "shmem");
            id<MTLBuffer> buf = nil;
            if (sh && xpc_get_type(sh) == XPC_TYPE_SHMEM) {
                void *mapped = NULL;
                size_t msz = xpc_shmem_map(sh, &mapped);
                if (mapped && msz > 0) {
                    size_t blen = (len > 0 && len <= msz) ? (size_t)len : msz;
                    /* Round up to page size for newBufferWithBytesNoCopy if needed, keeping exact msz */
                    buf = [gRealDevice newBufferWithBytesNoCopy:mapped
                                                         length:msz
                                                        options:(opts & ~MTLResourceStorageModeMask) | MTLResourceStorageModeShared
                                                    deallocator:^(void *ptr, NSUInteger l) {
                                                        munmap(ptr, l);
                                                    }];
                    (void)blen;
                    if (!buf) munmap(mapped, msz);
                }
            } else {
                size_t initLen = 0;
                const void *initBytes = xpc_dictionary_get_data(msg, "bytes", &initLen);
                if (initBytes && initLen > 0) {
                    buf = [gRealDevice newBufferWithBytes:initBytes length:(NSUInteger)len options:opts];
                } else {
                    buf = [gRealDevice newBufferWithLength:(NSUInteger)(len ? len : 16) options:opts];
                }
            }
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:buf]);
                if (buf && [buf respondsToSelector:@selector(gpuAddress)]) {
                    xpc_dictionary_set_uint64(reply, "gpu_addr", buf.gpuAddress);
                }
            }
            break;
        }
        case AGX_OP_BUFFER_DID_MODIFY:
            /* UMA shared memory is already coherent */
            break;

        case AGX_OP_NEW_TEXTURE: {
            size_t dlen = 0;
            const AgxTexDescWire *w = xpc_dictionary_get_data(msg, "desc", &dlen);
            id<MTLTexture> tex = nil;
            if (w && dlen == sizeof(*w)) {
                tex = [gRealDevice newTextureWithDescriptor:texDescFromWire(w)];
            }
            if (reply) xpc_dictionary_set_uint64(reply, "id", [st addObject:tex]);
            break;
        }
        case AGX_OP_NEW_TEXTURE_IOSURFACE: {
            size_t dlen = 0;
            const AgxTexDescWire *w = xpc_dictionary_get_data(msg, "desc", &dlen);
            xpc_object_t surfXpc = xpc_dictionary_get_value(msg, "iosurface_xpc");
            uint32_t sid = (uint32_t)xpc_dictionary_get_uint64(msg, "iosurface_id");
            uint64_t plane = xpc_dictionary_get_uint64(msg, "plane");
            id<MTLTexture> tex = nil;
            if (w && dlen == sizeof(*w)) {
                IOSurfaceRef surf = surfXpc ? IOSurfaceLookupFromXPCObject(surfXpc)
                                            : (sid ? IOSurfaceLookup(sid) : NULL);
                if (surf) {
                    tex = [gRealDevice newTextureWithDescriptor:texDescFromWire(w)
                                                      iosurface:surf
                                                          plane:(NSUInteger)plane];
                    CFRelease(surf);
                }
            }
            if (reply) xpc_dictionary_set_uint64(reply, "id", [st addObject:tex]);
            break;
        }
        case AGX_OP_NEW_TEXTURE_VIEW: {
            id<MTLTexture> parent = [st objectForId:xpc_dictionary_get_uint64(msg, "parent")];
            MTLPixelFormat pf = (MTLPixelFormat)xpc_dictionary_get_uint64(msg, "pf");
            MTLTextureType tt = (MTLTextureType)xpc_dictionary_get_uint64(msg, "tt");
            uint64_t ll = xpc_dictionary_get_uint64(msg, "ll");
            uint64_t lc = xpc_dictionary_get_uint64(msg, "lc");
            uint64_t sl = xpc_dictionary_get_uint64(msg, "sl");
            uint64_t sc = xpc_dictionary_get_uint64(msg, "sc");
            uint32_t sw = (uint32_t)xpc_dictionary_get_uint64(msg, "swizzle");
            id<MTLTexture> view = nil;
            if (parent) {
                if (sw) {
                    MTLTextureSwizzleChannels swc = MTLTextureSwizzleChannelsMake(
                        (MTLTextureSwizzle)(sw & 0xFF),
                        (MTLTextureSwizzle)((sw >> 8) & 0xFF),
                        (MTLTextureSwizzle)((sw >> 16) & 0xFF),
                        (MTLTextureSwizzle)((sw >> 24) & 0xFF));
                    view = [parent newTextureViewWithPixelFormat:pf textureType:tt
                                                          levels:NSMakeRange((NSUInteger)ll, (NSUInteger)lc)
                                                          slices:NSMakeRange((NSUInteger)sl, (NSUInteger)sc)
                                                         swizzle:swc];
                } else {
                    view = [parent newTextureViewWithPixelFormat:pf textureType:tt
                                                          levels:NSMakeRange((NSUInteger)ll, (NSUInteger)lc)
                                                          slices:NSMakeRange((NSUInteger)sl, (NSUInteger)sc)];
                }
            }
            if (reply) xpc_dictionary_set_uint64(reply, "id", [st addObject:view]);
            break;
        }
        case AGX_OP_NEW_BUFFER_TEXTURE: {
            id<MTLBuffer> buf = [st objectForId:xpc_dictionary_get_uint64(msg, "buf")];
            size_t dlen = 0;
            const AgxTexDescWire *w = xpc_dictionary_get_data(msg, "desc", &dlen);
            uint64_t off = xpc_dictionary_get_uint64(msg, "off");
            uint64_t bpr = xpc_dictionary_get_uint64(msg, "bpr");
            id<MTLTexture> tex = nil;
            if (buf && w && dlen == sizeof(*w)) {
                tex = [buf newTextureWithDescriptor:texDescFromWire(w)
                                             offset:(NSUInteger)off
                                        bytesPerRow:(NSUInteger)bpr];
            }
            if (reply) xpc_dictionary_set_uint64(reply, "id", [st addObject:tex]);
            break;
        }
        case AGX_OP_TEX_REPLACE_REGION: {
            id<MTLTexture> tex = [st objectForId:xpc_dictionary_get_uint64(msg, "id")];
            MTLRegion reg = MTLRegionMake3D(
                (NSUInteger)xpc_dictionary_get_uint64(msg, "ox"),
                (NSUInteger)xpc_dictionary_get_uint64(msg, "oy"),
                (NSUInteger)xpc_dictionary_get_uint64(msg, "oz"),
                (NSUInteger)xpc_dictionary_get_uint64(msg, "sw"),
                (NSUInteger)xpc_dictionary_get_uint64(msg, "sh"),
                (NSUInteger)xpc_dictionary_get_uint64(msg, "sd"));
            NSUInteger level = (NSUInteger)xpc_dictionary_get_uint64(msg, "level");
            NSUInteger slice = (NSUInteger)xpc_dictionary_get_uint64(msg, "slice");
            NSUInteger bpr   = (NSUInteger)xpc_dictionary_get_uint64(msg, "bpr");
            NSUInteger bpi   = (NSUInteger)xpc_dictionary_get_uint64(msg, "bpi");
            xpc_object_t sh = xpc_dictionary_get_value(msg, "shmem");
            if (tex) {
                if (sh && xpc_get_type(sh) == XPC_TYPE_SHMEM) {
                    void *mapped = NULL;
                    size_t msz = xpc_shmem_map(sh, &mapped);
                    if (mapped && msz > 0) {
                        [tex replaceRegion:reg mipmapLevel:level slice:slice
                                 withBytes:mapped bytesPerRow:bpr bytesPerImage:bpi];
                        munmap(mapped, msz);
                    }
                } else {
                    size_t blen = 0;
                    const void *b = xpc_dictionary_get_data(msg, "bytes", &blen);
                    if (b && blen > 0) {
                        [tex replaceRegion:reg mipmapLevel:level slice:slice
                                 withBytes:b bytesPerRow:bpr bytesPerImage:bpi];
                    }
                }
            }
            if (reply) xpc_dictionary_set_bool(reply, "ok", tex != nil);
            break;
        }
        case AGX_OP_TEX_GET_BYTES: {
            id<MTLTexture> tex = [st objectForId:xpc_dictionary_get_uint64(msg, "id")];
            MTLRegion reg = MTLRegionMake3D(
                (NSUInteger)xpc_dictionary_get_uint64(msg, "ox"),
                (NSUInteger)xpc_dictionary_get_uint64(msg, "oy"),
                (NSUInteger)xpc_dictionary_get_uint64(msg, "oz"),
                (NSUInteger)xpc_dictionary_get_uint64(msg, "sw"),
                (NSUInteger)xpc_dictionary_get_uint64(msg, "sh"),
                (NSUInteger)xpc_dictionary_get_uint64(msg, "sd"));
            NSUInteger level = (NSUInteger)xpc_dictionary_get_uint64(msg, "level");
            NSUInteger slice = (NSUInteger)xpc_dictionary_get_uint64(msg, "slice");
            NSUInteger bpr   = (NSUInteger)xpc_dictionary_get_uint64(msg, "bpr");
            NSUInteger bpi   = (NSUInteger)xpc_dictionary_get_uint64(msg, "bpi");
            NSUInteger total = (NSUInteger)xpc_dictionary_get_uint64(msg, "total");
            xpc_object_t sh = xpc_dictionary_get_value(msg, "shmem");
            if (tex && sh && xpc_get_type(sh) == XPC_TYPE_SHMEM) {
                void *mapped = NULL;
                size_t msz = xpc_shmem_map(sh, &mapped);
                if (mapped && msz > 0) {
                    [tex getBytes:mapped bytesPerRow:bpr bytesPerImage:bpi
                       fromRegion:reg mipmapLevel:level slice:slice];
                    munmap(mapped, msz);
                    if (reply) xpc_dictionary_set_bool(reply, "ok", true);
                }
            } else if (tex && total > 0 && total <= 64u * 1024u * 1024u) {
                void *tmp = malloc(total);
                if (tmp) {
                    [tex getBytes:tmp bytesPerRow:bpr bytesPerImage:bpi
                       fromRegion:reg mipmapLevel:level slice:slice];
                    if (reply) xpc_dictionary_set_data(reply, "bytes", tmp, total);
                    free(tmp);
                }
            }
            break;
        }
        case AGX_OP_NEW_SAMPLER: {
            size_t dlen = 0;
            const AgxSamplerDescWire *w = xpc_dictionary_get_data(msg, "desc", &dlen);
            id<MTLSamplerState> s = nil;
            if (w && dlen == sizeof(*w)) {
                MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
                sd.minFilter = (MTLSamplerMinMagFilter)w->min_filter;
                sd.magFilter = (MTLSamplerMinMagFilter)w->mag_filter;
                sd.mipFilter = (MTLSamplerMipFilter)w->mip_filter;
                sd.maxAnisotropy = w->max_anisotropy ? w->max_anisotropy : 1;
                sd.sAddressMode = (MTLSamplerAddressMode)w->s_addr;
                sd.tAddressMode = (MTLSamplerAddressMode)w->t_addr;
                sd.rAddressMode = (MTLSamplerAddressMode)w->r_addr;
                sd.borderColor = (MTLSamplerBorderColor)w->border_color;
                sd.normalizedCoordinates = (w->normalized_coords != 0);
                sd.supportArgumentBuffers = (w->support_arg_buffers != 0);
                sd.lodMinClamp = w->lod_min;
                sd.lodMaxClamp = w->lod_max;
                sd.compareFunction = (MTLCompareFunction)w->compare_func;
                s = [gRealDevice newSamplerStateWithDescriptor:sd];
            }
            if (reply) xpc_dictionary_set_uint64(reply, "id", [st addObject:s]);
            break;
        }
        case AGX_OP_NEW_DEPTH_STENCIL: {
            size_t dlen = 0;
            const AgxDepthStencilDescWire *w = xpc_dictionary_get_data(msg, "desc", &dlen);
            id<MTLDepthStencilState> ds = nil;
            if (w && dlen == sizeof(*w)) {
                MTLDepthStencilDescriptor *d = [[MTLDepthStencilDescriptor alloc] init];
                d.depthCompareFunction = (MTLCompareFunction)w->depth_compare;
                d.depthWriteEnabled = (w->depth_write != 0);
                if (w->has_front_stencil) {
                    MTLStencilDescriptor *fs = [[MTLStencilDescriptor alloc] init];
                    fs.stencilCompareFunction = (MTLCompareFunction)w->front_stencil.stencil_compare;
                    fs.stencilFailureOperation = (MTLStencilOperation)w->front_stencil.stencil_fail;
                    fs.depthFailureOperation = (MTLStencilOperation)w->front_stencil.depth_fail;
                    fs.depthStencilPassOperation = (MTLStencilOperation)w->front_stencil.depth_stencil_pass;
                    fs.readMask = w->front_stencil.read_mask;
                    fs.writeMask = w->front_stencil.write_mask;
                    d.frontFaceStencil = fs;
                }
                if (w->has_back_stencil) {
                    MTLStencilDescriptor *bs = [[MTLStencilDescriptor alloc] init];
                    bs.stencilCompareFunction = (MTLCompareFunction)w->back_stencil.stencil_compare;
                    bs.stencilFailureOperation = (MTLStencilOperation)w->back_stencil.stencil_fail;
                    bs.depthFailureOperation = (MTLStencilOperation)w->back_stencil.depth_fail;
                    bs.depthStencilPassOperation = (MTLStencilOperation)w->back_stencil.depth_stencil_pass;
                    bs.readMask = w->back_stencil.read_mask;
                    bs.writeMask = w->back_stencil.write_mask;
                    d.backFaceStencil = bs;
                }
                ds = [gRealDevice newDepthStencilStateWithDescriptor:d];
            }
            if (reply) xpc_dictionary_set_uint64(reply, "id", [st addObject:ds]);
            break;
        }
        case AGX_OP_NEW_LIBRARY_SOURCE: {
            const char *srcC = xpc_dictionary_get_string(msg, "source");
            MTLCompileOptions *opts = nil;
            if (xpc_dictionary_get_bool(msg, "has_opts")) {
                opts = [[MTLCompileOptions alloc] init];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
                opts.fastMathEnabled = xpc_dictionary_get_bool(msg, "fast_math");
#pragma clang diagnostic pop
                uint64_t lv = xpc_dictionary_get_uint64(msg, "lang_ver");
                if (lv) opts.languageVersion = (MTLLanguageVersion)lv;
                size_t mlen = 0;
                const void *mb = xpc_dictionary_get_data(msg, "macros", &mlen);
                if (mb && mlen > 0) {
                    NSData *md = [NSData dataWithBytes:mb length:mlen];
                    NSDictionary *macros = [NSPropertyListSerialization propertyListWithData:md
                                                                                     options:0 format:NULL error:nil];
                    if ([macros isKindOfClass:[NSDictionary class]]) {
                        opts.preprocessorMacros = macros;
                    }
                }
            }
            NSError *err = nil;
            id<MTLLibrary> lib = srcC ? [gRealDevice newLibraryWithSource:@(srcC) options:opts error:&err] : nil;
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:lib]);
                if (lib) {
                    NSData *fnData = [NSPropertyListSerialization dataWithPropertyList:(lib.functionNames ?: @[])
                                                                                format:NSPropertyListBinaryFormat_v1_0
                                                                               options:0 error:nil];
                    if (fnData) xpc_dictionary_set_data(reply, "fn_names", fnData.bytes, fnData.length);
                }
                if (err) {
                    xpc_dictionary_set_string(reply, "err", [[err localizedDescription] UTF8String] ?: "compile error");
                    xpc_dictionary_set_int64(reply, "err_code", err.code);
                }
            }
            break;
        }
        case AGX_OP_NEW_LIBRARY_DATA: {
            size_t dlen = 0;
            const void *bytes = xpc_dictionary_get_data(msg, "data", &dlen);
            NSError *err = nil;
            id<MTLLibrary> lib = nil;
            if (bytes && dlen > 0) {
                dispatch_data_t dd = dispatch_data_create(bytes, dlen, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
                lib = [gRealDevice newLibraryWithData:dd error:&err];
            }
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:lib]);
                if (lib) {
                    NSData *fnData = [NSPropertyListSerialization dataWithPropertyList:(lib.functionNames ?: @[])
                                                                                format:NSPropertyListBinaryFormat_v1_0
                                                                               options:0 error:nil];
                    if (fnData) xpc_dictionary_set_data(reply, "fn_names", fnData.bytes, fnData.length);
                }
                if (err) {
                    xpc_dictionary_set_string(reply, "err", [[err localizedDescription] UTF8String] ?: "metallib error");
                    xpc_dictionary_set_int64(reply, "err_code", err.code);
                }
            }
            break;
        }
        case AGX_OP_NEW_FUNCTION: {
            id<MTLLibrary> lib = [st objectForId:xpc_dictionary_get_uint64(msg, "lib")];
            const char *nameC = xpc_dictionary_get_string(msg, "name");
            NSError *err = nil;
            id<MTLFunction> fn = nil;
            if (lib && nameC) {
                size_t clen = 0;
                const uint8_t *cb = xpc_dictionary_get_data(msg, "consts", &clen);
                if (cb && clen > 0) {
                    MTLFunctionConstantValues *fcv = [[MTLFunctionConstantValues alloc] init];
                    CmdReader cr = { cb, cb + clen, 0 };
                    uint32_t cnt = rd_u32(&cr);
                    for (uint32_t i = 0; i < cnt && !cr.err; i++) {
                        uint8_t byName = rd_u8(&cr);
                        uint32_t dtype = rd_u32(&cr);
                        uint32_t idx = rd_u32(&cr);
                        uint32_t nlen = rd_u32(&cr);
                        NSString *cname = nil;
                        if (nlen > 0 && (size_t)(cr.end - cr.p) >= nlen) {
                            cname = [[NSString alloc] initWithBytes:cr.p length:nlen encoding:NSUTF8StringEncoding];
                            cr.p += nlen;
                        }
                        uint32_t vlen = rd_u32(&cr);
                        if ((size_t)(cr.end - cr.p) >= vlen) {
                            if (byName && cname) [fcv setConstantValue:cr.p type:(MTLDataType)dtype withName:cname];
                            else [fcv setConstantValue:cr.p type:(MTLDataType)dtype atIndex:idx];
                            cr.p += vlen;
                        } else {
                            cr.err = 1;
                        }
                    }
                    fn = [lib newFunctionWithName:@(nameC) constantValues:fcv error:&err];
                } else {
                    fn = [lib newFunctionWithName:@(nameC)];
                }
            }
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:fn]);
                if (fn) {
                    xpc_dictionary_set_uint64(reply, "fn_type", (uint64_t)fn.functionType);
                    xpc_dictionary_set_uint64(reply, "patch_type", (uint64_t)fn.patchType);
                    xpc_dictionary_set_int64(reply, "patch_cp", (int64_t)fn.patchControlPointCount);
                    NSData *meta = serializeFunctionMeta(fn);
                    if (meta) xpc_dictionary_set_data(reply, "meta", meta.bytes, meta.length);
                }
                if (err) {
                    xpc_dictionary_set_string(reply, "err", [[err localizedDescription] UTF8String] ?: "function error");
                    xpc_dictionary_set_int64(reply, "err_code", err.code);
                }
            }
            break;
        }
        case AGX_OP_NEW_COMPUTE_PSO: {
            id<MTLFunction> fn = [st objectForId:xpc_dictionary_get_uint64(msg, "fn")];
            MTLComputePipelineDescriptor *desc = [[MTLComputePipelineDescriptor alloc] init];
            desc.computeFunction = fn;
            if (xpc_dictionary_get_bool(msg, "tg_even")) {
                desc.threadGroupSizeIsMultipleOfThreadExecutionWidth = YES;
            }
            uint64_t maxTG = xpc_dictionary_get_uint64(msg, "max_tg");
            if (maxTG) desc.maxTotalThreadsPerThreadgroup = (NSUInteger)maxTG;
            BOOL wantRefl = xpc_dictionary_get_bool(msg, "want_refl");
            MTLPipelineOption callerOpts = (MTLPipelineOption)xpc_dictionary_get_uint64(msg, "opts");
            MTLPipelineOption pOpts = callerOpts | (wantRefl ? (MTLPipelineOptionBindingInfo | MTLPipelineOptionBufferTypeInfo)
                                                             : MTLPipelineOptionNone);
            MTLComputePipelineReflection *refl = nil;
            NSError *err = nil;
            id<MTLComputePipelineState> pso = fn ? [gRealDevice newComputePipelineStateWithDescriptor:desc
                                                                                              options:pOpts
                                                                                           reflection:wantRefl ? &refl : nil
                                                                                                error:&err] : nil;
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:pso]);
                if (pso) {
                    xpc_dictionary_set_uint64(reply, "max_tptg", pso.maxTotalThreadsPerThreadgroup);
                    xpc_dictionary_set_uint64(reply, "tew", pso.threadExecutionWidth);
                    xpc_dictionary_set_uint64(reply, "static_tgmem", pso.staticThreadgroupMemoryLength);
                }
                if (refl) {
                    NSMutableDictionary *rdict = [NSMutableDictionary dictionaryWithObject:serializeBindings(refl.bindings) forKey:@"bindings"];
                    if ([refl respondsToSelector:@selector(performanceStatistics)]) {
                        NSDictionary *ps = ((id (*)(id, SEL))objc_msgSend)(refl, @selector(performanceStatistics));
                        if ([ps isKindOfClass:[NSDictionary class]] &&
                            [NSPropertyListSerialization propertyList:ps isValidForFormat:NSPropertyListBinaryFormat_v1_0]) {
                            rdict[@"perf"] = ps;
                        }
                    }
                    if ([refl respondsToSelector:@selector(pluginReturnData)]) {
                        NSData *pr = ((id (*)(id, SEL))objc_msgSend)(refl, @selector(pluginReturnData));
                        if ([pr isKindOfClass:[NSData class]]) rdict[@"pr"] = pr;
                    }
                    if ([refl respondsToSelector:@selector(usageFlags)]) {
                        uint64_t uf = ((uint64_t (*)(id, SEL))objc_msgSend)(refl, @selector(usageFlags));
                        rdict[@"uf"] = @(uf);
                    }
                    NSData *rd = [NSPropertyListSerialization dataWithPropertyList:rdict
                                                                            format:NSPropertyListBinaryFormat_v1_0
                                                                           options:0 error:nil];
                    if (rd) xpc_dictionary_set_data(reply, "refl", rd.bytes, rd.length);
                }
                if (err) {
                    xpc_dictionary_set_string(reply, "err", [[err localizedDescription] UTF8String] ?: "compute PSO error");
                    xpc_dictionary_set_int64(reply, "err_code", err.code);
                }
            }
            break;
        }
        case AGX_OP_NEW_RENDER_PSO: {
            size_t dlen = 0;
            const AgxRenderPSODescWire *w = xpc_dictionary_get_data(msg, "desc", &dlen);
            BOOL wantRefl = xpc_dictionary_get_bool(msg, "want_refl");
            MTLRenderPipelineReflection *refl = nil;
            NSError *err = nil;
            id<MTLRenderPipelineState> pso = nil;
            if (w && dlen == sizeof(*w)) {
                id<MTLFunction> vfn = [st objectForId:w->vertex_fn_id];
                id<MTLFunction> ffn = [st objectForId:w->fragment_fn_id];
                if (!vfn) {
                    err = [NSError errorWithDomain:@"AGXMetalProxy" code:1
                                          userInfo:@{NSLocalizedDescriptionKey: @"Missing vertexFunction in render PSO"}];
                } else {
                    MTLRenderPipelineDescriptor *d = [[MTLRenderPipelineDescriptor alloc] init];
                    d.vertexFunction = vfn;
                    d.fragmentFunction = ffn;
                    MTLPixelFormat dfmt = (MTLPixelFormat)w->depth_format;
                    if (dfmt == (MTLPixelFormat)255 /* Depth24Unorm_Stencil8 */) {
                        dfmt = MTLPixelFormatDepth32Float_Stencil8;
                    }
                    d.depthAttachmentPixelFormat = dfmt;
                    d.stencilAttachmentPixelFormat = (MTLPixelFormat)w->stencil_format;
                    NSUInteger rsc = (NSUInteger)(w->raster_sample_count ? w->raster_sample_count : 1);
                    if (![gRealDevice supportsTextureSampleCount:rsc]) rsc = 1;
                    d.rasterSampleCount = rsc;
                    d.inputPrimitiveTopology = (MTLPrimitiveTopologyClass)w->input_primitive_topology;
                    d.alphaToCoverageEnabled = (w->alpha_to_coverage != 0);
                    d.alphaToOneEnabled = (w->alpha_to_one != 0);
                    d.rasterizationEnabled = (w->rasterization_enabled != 0);
                    d.supportIndirectCommandBuffers = (w->support_icb != 0);
                    for (int i = 0; i < 8; i++) {
                        if (w->color[i].pixel_format != MTLPixelFormatInvalid) {
                            MTLRenderPipelineColorAttachmentDescriptor *ca = d.colorAttachments[i];
                            ca.pixelFormat = (MTLPixelFormat)w->color[i].pixel_format;
                            ca.blendingEnabled = (w->color[i].blending_enabled != 0);
                            ca.writeMask = (MTLColorWriteMask)w->color[i].write_mask;
                            ca.sourceRGBBlendFactor = (MTLBlendFactor)w->color[i].src_rgb;
                            ca.destinationRGBBlendFactor = (MTLBlendFactor)w->color[i].dst_rgb;
                            ca.rgbBlendOperation = (MTLBlendOperation)w->color[i].op_rgb;
                            ca.sourceAlphaBlendFactor = (MTLBlendFactor)w->color[i].src_alpha;
                            ca.destinationAlphaBlendFactor = (MTLBlendFactor)w->color[i].dst_alpha;
                            ca.alphaBlendOperation = (MTLBlendOperation)w->color[i].op_alpha;
                        }
                    }
                    if (w->num_attrs > 0 || w->num_layouts > 0) {
                        MTLVertexDescriptor *vd = [MTLVertexDescriptor vertexDescriptor];
                        uint32_t na = w->num_attrs < 31 ? w->num_attrs : 31;
                        for (uint32_t i = 0; i < na; i++) {
                            uint32_t ai = w->attrs[i].attr_index;
                            if (ai < 31) {
                                vd.attributes[ai].format = (MTLVertexFormat)w->attrs[i].format;
                                vd.attributes[ai].offset = w->attrs[i].offset;
                                vd.attributes[ai].bufferIndex = w->attrs[i].buffer_index;
                            }
                        }
                        uint32_t nl = w->num_layouts < 31 ? w->num_layouts : 31;
                        for (uint32_t i = 0; i < nl; i++) {
                            uint32_t li = w->layouts[i].layout_index;
                            if (li < 31) {
                                vd.layouts[li].stride = (w->layouts[i].stride == 0xFFFFFFFFu)
                                    ? MTLBufferLayoutStrideDynamic : (NSUInteger)w->layouts[i].stride;
                                vd.layouts[li].stepFunction = (MTLVertexStepFunction)w->layouts[i].step_function;
                                vd.layouts[li].stepRate = w->layouts[i].step_rate;
                            }
                        }
                        d.vertexDescriptor = vd;
                    }
                    const char *lbl = xpc_dictionary_get_string(msg, "label");
                    if (lbl && *lbl) d.label = @(lbl);
                    if (xpc_dictionary_get_bool(msg, "gl_mode")) {
                        if ([d respondsToSelector:@selector(setOpenGLModeEnabled:)])
                            ((void (*)(id, SEL, BOOL))objc_msgSend)(d, @selector(setOpenGLModeEnabled:), YES);
                        if ([d respondsToSelector:@selector(setPointCoordLowerLeft:)])
                            ((void (*)(id, SEL, BOOL))objc_msgSend)(d, @selector(setPointCoordLowerLeft:),
                                                                    xpc_dictionary_get_bool(msg, "gl_pll"));
                        if ([d respondsToSelector:@selector(setPointSmoothEnabled:)])
                            ((void (*)(id, SEL, BOOL))objc_msgSend)(d, @selector(setPointSmoothEnabled:),
                                                                    xpc_dictionary_get_bool(msg, "gl_psm"));
                        if ([d respondsToSelector:@selector(setPointSizeOutputVS:)])
                            ((void (*)(id, SEL, BOOL))objc_msgSend)(d, @selector(setPointSizeOutputVS:),
                                                                    xpc_dictionary_get_bool(msg, "gl_psz"));
                        if ([d respondsToSelector:@selector(setLogicOperationEnabled:)])
                            ((void (*)(id, SEL, BOOL))objc_msgSend)(d, @selector(setLogicOperationEnabled:),
                                                                    xpc_dictionary_get_bool(msg, "gl_log_en"));
                        if ([d respondsToSelector:@selector(setLogicOperation:)])
                            ((void (*)(id, SEL, NSUInteger))objc_msgSend)(d, @selector(setLogicOperation:),
                                                                          (NSUInteger)xpc_dictionary_get_uint64(msg, "gl_log_op"));
                        if (xpc_dictionary_get_value(msg, "gl_smask") && [d respondsToSelector:@selector(setSampleMask:)])
                            ((void (*)(id, SEL, NSUInteger))objc_msgSend)(d, @selector(setSampleMask:),
                                                                          (NSUInteger)xpc_dictionary_get_uint64(msg, "gl_smask"));
                        if (xpc_dictionary_get_value(msg, "gl_scov") && [d respondsToSelector:@selector(setSampleCoverage:)])
                            ((void (*)(id, SEL, float))objc_msgSend)(d, @selector(setSampleCoverage:),
                                                                     (float)xpc_dictionary_get_double(msg, "gl_scov"));
                    }
                    MTLPipelineOption callerOpts = (MTLPipelineOption)xpc_dictionary_get_uint64(msg, "opts");
                    MTLPipelineOption pOpts = callerOpts | (wantRefl ? (MTLPipelineOptionBindingInfo | MTLPipelineOptionBufferTypeInfo)
                                                                     : MTLPipelineOptionNone);
                    pso = [gRealDevice newRenderPipelineStateWithDescriptor:d
                                                                    options:pOpts
                                                                 reflection:wantRefl ? &refl : nil
                                                                      error:&err];
                }
            }
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:pso]);
                if (pso) {
                    xpc_dictionary_set_uint64(reply, "max_tptg", pso.maxTotalThreadsPerThreadgroup);
                }
                if (refl) {
                    NSMutableDictionary *rd = [NSMutableDictionary dictionaryWithDictionary:@{
                        @"v": serializeBindings(refl.vertexBindings),
                        @"f": serializeBindings(refl.fragmentBindings),
                    }];
                    if ([refl respondsToSelector:@selector(performanceStatistics)]) {
                        NSDictionary *ps = ((id (*)(id, SEL))objc_msgSend)(refl, @selector(performanceStatistics));
                        if ([ps isKindOfClass:[NSDictionary class]] &&
                            [NSPropertyListSerialization propertyList:ps isValidForFormat:NSPropertyListBinaryFormat_v1_0]) {
                            rd[@"perf"] = ps;
                        }
                    }
                    if ([refl respondsToSelector:@selector(vertexPluginReturnData)]) {
                        NSData *vpr = ((id (*)(id, SEL))objc_msgSend)(refl, @selector(vertexPluginReturnData));
                        if ([vpr isKindOfClass:[NSData class]]) rd[@"vpr"] = vpr;
                    }
                    if ([refl respondsToSelector:@selector(fragmentPluginReturnData)]) {
                        NSData *fpr = ((id (*)(id, SEL))objc_msgSend)(refl, @selector(fragmentPluginReturnData));
                        if ([fpr isKindOfClass:[NSData class]]) rd[@"fpr"] = fpr;
                    }
                    if ([refl respondsToSelector:@selector(usageFlags)]) {
                        uint64_t uf = ((uint64_t (*)(id, SEL))objc_msgSend)(refl, @selector(usageFlags));
                        rd[@"uf"] = @(uf);
                    }
                    NSData *rb = [NSPropertyListSerialization dataWithPropertyList:rd format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
                    if (rb) xpc_dictionary_set_data(reply, "refl", rb.bytes, rb.length);
                }
                if (err) {
                    xpc_dictionary_set_string(reply, "err", [[err localizedDescription] UTF8String] ?: "render PSO error");
                    xpc_dictionary_set_int64(reply, "err_code", err.code);
                }
            }
            break;
        }
        case AGX_OP_NEW_FUNCTION_GLIR: {
            uint32_t kind = (uint32_t)xpc_dictionary_get_uint64(msg, "kind");
            MTLFunctionType ft = (MTLFunctionType)xpc_dictionary_get_uint64(msg, "ft");
            size_t irLen = 0;
            const void *ir = xpc_dictionary_get_data(msg, "ir", &irLen);
            size_t inLen = 0;
            const void *inBytes = xpc_dictionary_get_data(msg, "inputs", &inLen);
            dispatch_data_t inputsDD = (inBytes && inLen > 0)
                ? dispatch_data_create(inBytes, inLen, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT) : nil;
            id<MTLFunction> fn = nil;
            if (ir && irLen >= 4) {
                SEL sel = (kind == 1) ? @selector(newFunctionWithGLIR:inputsDescription:functionType:)
                        : (kind == 2) ? @selector(newFunctionWithGLESIR:inputsDescription:functionType:)
                                      : @selector(newFunctionWithGLCoreIR:inputsDescription:functionType:);
                if ([gRealDevice respondsToSelector:sel]) {
                    fn = ((id (*)(id, SEL, const void *, id, NSUInteger))objc_msgSend)(
                        gRealDevice, sel, ir, inputsDD, (NSUInteger)ft);
                }
            }
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:fn]);
                if (fn) {
                    if (fn.name) xpc_dictionary_set_string(reply, "name", [fn.name UTF8String]);
                    xpc_dictionary_set_uint64(reply, "fn_type", (uint64_t)fn.functionType);
                    xpc_dictionary_set_uint64(reply, "patch_type", (uint64_t)fn.patchType);
                    xpc_dictionary_set_int64(reply, "patch_cp", (int64_t)fn.patchControlPointCount);
                    if ([fn respondsToSelector:@selector(bitcodeType)]) {
                        uint8_t bt = ((uint8_t (*)(id, SEL))objc_msgSend)(fn, @selector(bitcodeType));
                        xpc_dictionary_set_uint64(reply, "bt", bt);
                    }
                }
            }
            break;
        }
        case AGX_OP_NEW_FUNCTION_PLUGIN_DATA: {
            id<MTLFunction> parent = [st objectForId:xpc_dictionary_get_uint64(msg, "parent")];
            uint8_t bt = (uint8_t)xpc_dictionary_get_uint64(msg, "bt");
            size_t pdLen = 0;
            const void *pdBytes = xpc_dictionary_get_data(msg, "plugin_data", &pdLen);
            NSData *pd = (pdBytes && pdLen > 0) ? [NSData dataWithBytes:pdBytes length:pdLen] : nil;
            id<MTLFunction> fn = nil;
            if (parent && [parent respondsToSelector:@selector(newFunctionWithPluginData:bitcodeType:)]) {
                fn = ((id (*)(id, SEL, id, uint8_t))objc_msgSend)(
                    parent, @selector(newFunctionWithPluginData:bitcodeType:), pd, bt);
            }
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:fn]);
                if (fn) {
                    xpc_dictionary_set_uint64(reply, "fn_type", (uint64_t)fn.functionType);
                    xpc_dictionary_set_uint64(reply, "patch_type", (uint64_t)fn.patchType);
                    xpc_dictionary_set_int64(reply, "patch_cp", (int64_t)fn.patchControlPointCount);
                }
            }
            break;
        }
        case AGX_OP_NEW_STITCHED_LIBRARY: {
            size_t plen = 0;
            const void *pb = xpc_dictionary_get_data(msg, "plist", &plen);
            NSError *err = nil;
            id<MTLLibrary> lib = nil;
            if (pb && plen > 0) {
                NSDictionary *pd = [NSPropertyListSerialization propertyListWithData:[NSData dataWithBytes:pb length:plen]
                                                                             options:0 format:NULL error:nil];
                if ([pd isKindOfClass:[NSDictionary class]]) {
                    MTLStitchedLibraryDescriptor *sld = [[MTLStitchedLibraryDescriptor alloc] init];
                    NSMutableArray<id<MTLFunction>> *fns = [NSMutableArray array];
                    for (NSNumber *fid in pd[@"fn_ids"]) {
                        id<MTLFunction> f = [st objectForId:fid.unsignedLongLongValue];
                        if (f) [fns addObject:f];
                    }
                    sld.functions = fns;
                    if ([pd[@"arch_ids"] count] > 0 && [sld respondsToSelector:@selector(setBinaryArchives:)]) {
                        NSMutableArray *bas = [NSMutableArray array];
                        for (NSNumber *aid in pd[@"arch_ids"]) {
                            id ba = [st objectForId:aid.unsignedLongLongValue];
                            if (ba) [bas addObject:ba];
                        }
                        ((void (*)(id, SEL, id))objc_msgSend)(sld, @selector(setBinaryArchives:), bas);
                    }
                    if ([pd[@"opts"] unsignedIntegerValue] && [sld respondsToSelector:@selector(setOptions:)]) {
                        ((void (*)(id, SEL, NSUInteger))objc_msgSend)(
                            sld, @selector(setOptions:), [pd[@"opts"] unsignedIntegerValue]);
                    }
                    NSMutableArray<MTLFunctionStitchingGraph *> *graphs = [NSMutableArray array];
                    for (NSDictionary *gd in pd[@"graphs"]) {
                        NSString *gname = gd[@"name"] ?: @"";
                        NSMutableArray *nodes = [NSMutableArray array];
                        for (NSDictionary *nd in gd[@"nodes"]) {
                            id n = decodeStitchRef(nd, nodes);
                            if (n) [nodes addObject:n];
                        }
                        MTLFunctionStitchingFunctionNode *outNode = gd[@"out"] ? (id)decodeStitchRef(gd[@"out"], nodes) : nil;
                        NSMutableArray *attrs = [NSMutableArray array];
                        for (NSString *aname in gd[@"attrs"]) {
                            Class ac = objc_getClass([aname UTF8String]);
                            if (ac) {
                                id a = [[ac alloc] init];
                                if (a) [attrs addObject:a];
                            }
                        }
                        Class gCls = [gd[@"is_spi"] boolValue] ? (objc_getClass("MTLFunctionStitchingGraphSPI") ?: [MTLFunctionStitchingGraph class])
                                                               : [MTLFunctionStitchingGraph class];
                        MTLFunctionStitchingGraph *g =
                            [[gCls alloc] initWithFunctionName:gname
                                                         nodes:nodes
                                                    outputNode:outNode
                                                    attributes:attrs];
                        [graphs addObject:g];
                    }
                    sld.functionGraphs = graphs;
                    lib = [gRealDevice newLibraryWithStitchedDescriptor:sld error:&err];
                }
            }
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:lib]);
                if (lib) {
                    NSData *fnData = [NSPropertyListSerialization dataWithPropertyList:(lib.functionNames ?: @[])
                                                                                format:NSPropertyListBinaryFormat_v1_0
                                                                               options:0 error:nil];
                    if (fnData) xpc_dictionary_set_data(reply, "fn_names", fnData.bytes, fnData.length);
                }
                if (err) {
                    xpc_dictionary_set_string(reply, "err", [[err localizedDescription] UTF8String] ?: "stitched library error");
                    xpc_dictionary_set_int64(reply, "err_code", err.code);
                }
            }
            break;
        }
        case AGX_OP_NEW_DYNAMIC_LIBRARY: {
            NSError *err = nil;
            id<MTLDynamicLibrary> dlib = nil;
            uint64_t lid = xpc_dictionary_get_uint64(msg, "lib");
            const char *path = xpc_dictionary_get_string(msg, "path");
            if (lid) {
                id<MTLLibrary> lib = [st objectForId:lid];
                if (lib) dlib = [gRealDevice newDynamicLibrary:lib error:&err];
            } else if (path) {
                dlib = [gRealDevice newDynamicLibraryWithURL:[NSURL fileURLWithPath:@(path)] error:&err];
            }
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:dlib]);
                if (dlib && dlib.installName) xpc_dictionary_set_string(reply, "install_name", [dlib.installName UTF8String]);
                if (err) {
                    xpc_dictionary_set_string(reply, "err", [[err localizedDescription] UTF8String] ?: "dynamic lib error");
                    xpc_dictionary_set_int64(reply, "err_code", err.code);
                }
            }
            break;
        }
        case AGX_OP_NEW_BINARY_ARCHIVE: {
            MTLBinaryArchiveDescriptor *bd = [[MTLBinaryArchiveDescriptor alloc] init];
            const char *path = xpc_dictionary_get_string(msg, "path");
            if (path && *path) bd.url = [NSURL fileURLWithPath:@(path)];
            NSError *err = nil;
            id<MTLBinaryArchive> ba = [gRealDevice newBinaryArchiveWithDescriptor:bd error:&err];
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:ba]);
                if (err) {
                    xpc_dictionary_set_string(reply, "err", [[err localizedDescription] UTF8String] ?: "binary archive error");
                    xpc_dictionary_set_int64(reply, "err_code", err.code);
                }
            }
            break;
        }
        case AGX_OP_BINARY_ARCHIVE_ADD: {
            id<MTLBinaryArchive> ba = [st objectForId:xpc_dictionary_get_uint64(msg, "id")];
            uint64_t kind = xpc_dictionary_get_uint64(msg, "kind");
            NSError *err = nil;
            BOOL ok = NO;
            if (ba && kind == 1) {
                MTLComputePipelineDescriptor *d = [[MTLComputePipelineDescriptor alloc] init];
                d.computeFunction = [st objectForId:xpc_dictionary_get_uint64(msg, "fn")];
                ok = [ba addComputePipelineFunctionsWithDescriptor:d error:&err];
            } else if (ba && kind == 2) {
                size_t dlen = 0;
                const AgxRenderPSODescWire *w = xpc_dictionary_get_data(msg, "desc", &dlen);
                if (w && dlen == sizeof(*w)) {
                    MTLRenderPipelineDescriptor *d = [[MTLRenderPipelineDescriptor alloc] init];
                    d.vertexFunction = [st objectForId:w->vertex_fn_id];
                    d.fragmentFunction = [st objectForId:w->fragment_fn_id];
                    d.depthAttachmentPixelFormat = (MTLPixelFormat)w->depth_format;
                    d.stencilAttachmentPixelFormat = (MTLPixelFormat)w->stencil_format;
                    for (int i = 0; i < 8; i++) {
                        if (w->color[i].pixel_format) d.colorAttachments[i].pixelFormat = (MTLPixelFormat)w->color[i].pixel_format;
                    }
                    ok = [ba addRenderPipelineFunctionsWithDescriptor:d error:&err];
                }
            }
            if (reply) {
                xpc_dictionary_set_bool(reply, "ok", ok);
                if (err) xpc_dictionary_set_string(reply, "err", [[err localizedDescription] UTF8String] ?: "archive add error");
            }
            break;
        }
        case AGX_OP_BINARY_ARCHIVE_SERIAL: {
            id<MTLBinaryArchive> ba = [st objectForId:xpc_dictionary_get_uint64(msg, "id")];
            const char *path = xpc_dictionary_get_string(msg, "path");
            NSError *err = nil;
            BOOL ok = (ba && path) ? [ba serializeToURL:[NSURL fileURLWithPath:@(path)] error:&err] : NO;
            if (reply) {
                xpc_dictionary_set_bool(reply, "ok", ok);
                if (err) xpc_dictionary_set_string(reply, "err", [[err localizedDescription] UTF8String] ?: "archive serialize error");
            }
            break;
        }
        case AGX_OP_NEW_ARG_ENCODER: {
            id<MTLArgumentEncoder> enc = nil;
            uint64_t fid = xpc_dictionary_get_uint64(msg, "fn");
            if (fid) {
                id<MTLFunction> fn = [st objectForId:fid];
                NSUInteger bidx = (NSUInteger)xpc_dictionary_get_uint64(msg, "buf_idx");
                if (fn) enc = [fn newArgumentEncoderWithBufferIndex:bidx];
            } else {
                size_t alen = 0;
                const void *ab = xpc_dictionary_get_data(msg, "args", &alen);
                if (ab && alen > 0) {
                    NSArray *arr = [NSPropertyListSerialization propertyListWithData:[NSData dataWithBytes:ab length:alen]
                                                                             options:0 format:NULL error:nil];
                    NSMutableArray<MTLArgumentDescriptor *> *descs = [NSMutableArray array];
                    for (NSDictionary *d in arr) {
                        MTLArgumentDescriptor *ad = [MTLArgumentDescriptor argumentDescriptor];
                        ad.dataType = (MTLDataType)[d[@"dtype"] unsignedIntegerValue];
                        ad.index = [d[@"idx"] unsignedIntegerValue];
                        ad.arrayLength = [d[@"alen"] unsignedIntegerValue];
                        ad.access = (MTLBindingAccess)[d[@"acc"] unsignedIntegerValue];
                        ad.textureType = (MTLTextureType)[d[@"ttype"] unsignedIntegerValue];
                        ad.constantBlockAlignment = [d[@"align"] unsignedIntegerValue];
                        [descs addObject:ad];
                    }
                    enc = [gRealDevice newArgumentEncoderWithArguments:descs];
                }
            }
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:enc]);
                if (enc) {
                    xpc_dictionary_set_uint64(reply, "enc_len", enc.encodedLength);
                    xpc_dictionary_set_uint64(reply, "align", enc.alignment);
                }
            }
            break;
        }
        case AGX_OP_ARG_ENCODER_ENCODE: {
            id<MTLArgumentEncoder> enc = [st objectForId:xpc_dictionary_get_uint64(msg, "id")];
            uint64_t sub = xpc_dictionary_get_uint64(msg, "sub");
            if (enc) {
                if (sub == 0) { /* setArgumentBuffer:offset: */
                    id<MTLBuffer> b = [st objectForId:xpc_dictionary_get_uint64(msg, "buf")];
                    [enc setArgumentBuffer:b offset:(NSUInteger)xpc_dictionary_get_uint64(msg, "off")];
                } else if (sub == 1) { /* setBuffer:offset:atIndex: */
                    id<MTLBuffer> b = [st objectForId:xpc_dictionary_get_uint64(msg, "buf")];
                    [enc setBuffer:b offset:(NSUInteger)xpc_dictionary_get_uint64(msg, "off")
                           atIndex:(NSUInteger)xpc_dictionary_get_uint64(msg, "idx")];
                } else if (sub == 2) { /* setTexture:atIndex: */
                    id<MTLTexture> t = [st objectForId:xpc_dictionary_get_uint64(msg, "tex")];
                    [enc setTexture:t atIndex:(NSUInteger)xpc_dictionary_get_uint64(msg, "idx")];
                } else if (sub == 3) { /* setSamplerState:atIndex: */
                    id<MTLSamplerState> s = [st objectForId:xpc_dictionary_get_uint64(msg, "samp")];
                    [enc setSamplerState:s atIndex:(NSUInteger)xpc_dictionary_get_uint64(msg, "idx")];
                } else if (sub == 4) { /* constantDataAtIndex: copy bytes */
                    void *dst = [enc constantDataAtIndex:(NSUInteger)xpc_dictionary_get_uint64(msg, "idx")];
                    size_t blen = 0;
                    const void *src = xpc_dictionary_get_data(msg, "bytes", &blen);
                    if (dst && src && blen > 0) memcpy(dst, src, blen);
                } else if (sub == 5) { /* setRenderPipelineState:atIndex: */
                    id<MTLRenderPipelineState> p = [st objectForId:xpc_dictionary_get_uint64(msg, "pso")];
                    [enc setRenderPipelineState:p atIndex:(NSUInteger)xpc_dictionary_get_uint64(msg, "idx")];
                } else if (sub == 6) { /* setComputePipelineState:atIndex: */
                    id<MTLComputePipelineState> p = [st objectForId:xpc_dictionary_get_uint64(msg, "pso")];
                    [enc setComputePipelineState:p atIndex:(NSUInteger)xpc_dictionary_get_uint64(msg, "idx")];
                }
            }
            if (reply) xpc_dictionary_set_bool(reply, "ok", enc != nil);
            break;
        }
        case AGX_OP_QUEUE_CONTROL: {
            id<MTLCommandQueue> q = [st objectForId:xpc_dictionary_get_uint64(msg, "id")];
            uint64_t sub = xpc_dictionary_get_uint64(msg, "sub");
            BOOL ok = YES;
            if (q) {
                if (sub == 1 && [q respondsToSelector:@selector(setGPUPriority:offset:)]) {
                    ok = ((BOOL (*)(id, SEL, NSUInteger, uint16_t))objc_msgSend)(
                        q, @selector(setGPUPriority:offset:),
                        (NSUInteger)xpc_dictionary_get_uint64(msg, "prio"),
                        (uint16_t)xpc_dictionary_get_uint64(msg, "off"));
                } else if (sub == 2 && [q respondsToSelector:@selector(setBackgroundGPUPriority:offset:)]) {
                    ok = ((BOOL (*)(id, SEL, NSUInteger, uint16_t))objc_msgSend)(
                        q, @selector(setBackgroundGPUPriority:offset:),
                        (NSUInteger)xpc_dictionary_get_uint64(msg, "prio"),
                        (uint16_t)xpc_dictionary_get_uint64(msg, "off"));
                } else if (sub == 3) {
                    /* finish: drain queue via empty fence command buffer */
                    id<MTLCommandBuffer> fcb = [q commandBuffer];
                    [fcb commit];
                    [fcb waitUntilCompleted];
                } else if (sub == 4 && [q respondsToSelector:@selector(setIsOpenGLQueue:)]) {
                    ((void (*)(id, SEL, BOOL))objc_msgSend)(q, @selector(setIsOpenGLQueue:),
                                                            xpc_dictionary_get_bool(msg, "val") ? YES : NO);
                }
            }
            if (reply) xpc_dictionary_set_bool(reply, "ok", ok);
            break;
        }
        case AGX_OP_HEAP_QUERY: {
            id<MTLHeap> h = [st objectForId:xpc_dictionary_get_uint64(msg, "id")];
            NSUInteger align = (NSUInteger)xpc_dictionary_get_uint64(msg, "align");
            if (reply) {
                xpc_dictionary_set_uint64(reply, "used", h ? h.usedSize : 0);
                xpc_dictionary_set_uint64(reply, "alloc", h ? h.currentAllocatedSize : 0);
                xpc_dictionary_set_uint64(reply, "avail", h ? [h maxAvailableSizeWithAlignment:align ? align : 256] : 0);
            }
            break;
        }
        case AGX_OP_RESOURCE_WAIT_COMPLETE: {
            id res = [st objectForId:xpc_dictionary_get_uint64(msg, "id")];
            BOOL checkOnly = xpc_dictionary_get_bool(msg, "check_only");
            BOOL complete = YES;
            if (res) {
                if (checkOnly) {
                    if ([res respondsToSelector:@selector(isComplete)]) {
                        complete = ((BOOL (*)(id, SEL))objc_msgSend)(res, @selector(isComplete));
                    }
                } else {
                    if ([res respondsToSelector:@selector(waitUntilComplete)]) {
                        ((void (*)(id, SEL))objc_msgSend)(res, @selector(waitUntilComplete));
                    }
                }
            }
            if (reply) xpc_dictionary_set_bool(reply, "complete", complete);
            break;
        }
        case AGX_OP_SHARED_EVENT_WAIT: {
            id<MTLSharedEvent> ev = [st objectForId:xpc_dictionary_get_uint64(msg, "id")];
            uint64_t val = xpc_dictionary_get_uint64(msg, "val");
            if (ev && reply) {
                static MTLSharedEventListener *gEvListener = nil;
                static dispatch_once_t once;
                dispatch_once(&once, ^{
                    gEvListener = [[MTLSharedEventListener alloc] initWithDispatchQueue:
                        dispatch_queue_create("com.macosonipad.agx_metal_proxy.ev", DISPATCH_QUEUE_CONCURRENT)];
                });
                [ev notifyListener:gEvListener atValue:val block:^(id<MTLSharedEvent> e, uint64_t sv) {
                    (void)e;
                    xpc_dictionary_set_uint64(reply, "val", sv);
                    xpc_connection_send_message(peer, reply);
                }];
                return;
            }
            break;
        }
        case AGX_OP_NEW_FENCE: {
            if (reply) xpc_dictionary_set_uint64(reply, "id", [st addObject:[gRealDevice newFence]]);
            break;
        }
        case AGX_OP_NEW_EVENT: {
            if (reply) xpc_dictionary_set_uint64(reply, "id", [st addObject:[gRealDevice newEvent]]);
            break;
        }
        case AGX_OP_NEW_SHARED_EVENT: {
            if (reply) xpc_dictionary_set_uint64(reply, "id", [st addObject:[gRealDevice newSharedEvent]]);
            break;
        }
        case AGX_OP_SHARED_EVENT_SIGNAL: {
            id<MTLSharedEvent> ev = [st objectForId:xpc_dictionary_get_uint64(msg, "id")];
            if (ev) ev.signaledValue = xpc_dictionary_get_uint64(msg, "val");
            if (reply) xpc_dictionary_set_bool(reply, "ok", ev != nil);
            break;
        }
        case AGX_OP_SHARED_EVENT_VALUE: {
            id<MTLSharedEvent> ev = [st objectForId:xpc_dictionary_get_uint64(msg, "id")];
            if (reply) xpc_dictionary_set_uint64(reply, "val", ev ? ev.signaledValue : 0);
            break;
        }
        case AGX_OP_NEW_HEAP: {
            MTLHeapDescriptor *hd = [[MTLHeapDescriptor alloc] init];
            hd.size = (NSUInteger)xpc_dictionary_get_uint64(msg, "size");
            hd.storageMode = normalizeStorageMode((MTLStorageMode)xpc_dictionary_get_uint64(msg, "storage"));
            hd.cpuCacheMode = (MTLCPUCacheMode)xpc_dictionary_get_uint64(msg, "cache");
            hd.hazardTrackingMode = (MTLHazardTrackingMode)xpc_dictionary_get_uint64(msg, "hazard");
            hd.type = (MTLHeapType)xpc_dictionary_get_uint64(msg, "type");
            id<MTLHeap> h = [gRealDevice newHeapWithDescriptor:hd];
            if (reply) xpc_dictionary_set_uint64(reply, "id", [st addObject:h]);
            break;
        }
        case AGX_OP_HEAP_NEW_BUFFER: {
            id<MTLHeap> h = [st objectForId:xpc_dictionary_get_uint64(msg, "heap")];
            uint64_t len = xpc_dictionary_get_uint64(msg, "len");
            MTLResourceOptions opts = normalizeResourceOptions((MTLResourceOptions)xpc_dictionary_get_uint64(msg, "opts"));
            BOOL hasOff = xpc_dictionary_get_bool(msg, "has_off");
            uint64_t off = xpc_dictionary_get_uint64(msg, "off");
            id<MTLBuffer> b = nil;
            if (h) {
                b = hasOff ? [h newBufferWithLength:(NSUInteger)len options:opts offset:(NSUInteger)off]
                           : [h newBufferWithLength:(NSUInteger)len options:opts];
            }
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:b]);
                if (b) xpc_dictionary_set_uint64(reply, "heap_off", b.heapOffset);
            }
            break;
        }
        case AGX_OP_HEAP_NEW_TEXTURE: {
            id<MTLHeap> h = [st objectForId:xpc_dictionary_get_uint64(msg, "heap")];
            size_t dlen = 0;
            const AgxTexDescWire *w = xpc_dictionary_get_data(msg, "desc", &dlen);
            BOOL hasOff = xpc_dictionary_get_bool(msg, "has_off");
            uint64_t off = xpc_dictionary_get_uint64(msg, "off");
            id<MTLTexture> t = nil;
            if (h && w && dlen == sizeof(*w)) {
                t = hasOff ? [h newTextureWithDescriptor:texDescFromWire(w) offset:(NSUInteger)off]
                           : [h newTextureWithDescriptor:texDescFromWire(w)];
            }
            if (reply) {
                xpc_dictionary_set_uint64(reply, "id", [st addObject:t]);
                if (t) xpc_dictionary_set_uint64(reply, "heap_off", t.heapOffset);
            }
            break;
        }
        case AGX_OP_COMMIT_CMD_BUF: {
            id<MTLCommandQueue> q = [st objectForId:xpc_dictionary_get_uint64(msg, "queue")];
            size_t clen = 0;
            const uint8_t *cmds = xpc_dictionary_get_data(msg, "cmds", &clen);
            BOOL waitComplete = xpc_dictionary_get_bool(msg, "wait");
            if (!q) {
                if (reply) {
                    xpc_dictionary_set_uint64(reply, "status", MTLCommandBufferStatusError);
                    xpc_connection_send_message(peer, reply);
                }
                return;
            }
            id<MTLCommandBuffer> cb = [q commandBuffer];
            if (cmds && clen > 0) {
                replayCommandStream(st, cb, cmds, clen);
            }
            if (reply && waitComplete) {
                [cb addCompletedHandler:^(id<MTLCommandBuffer> doneCB) {
                    xpc_dictionary_set_uint64(reply, "status", (uint64_t)doneCB.status);
                    xpc_dictionary_set_double(reply, "gpu_start", doneCB.GPUStartTime);
                    xpc_dictionary_set_double(reply, "gpu_end", doneCB.GPUEndTime);
                    xpc_dictionary_set_double(reply, "kern_start", doneCB.kernelStartTime);
                    xpc_dictionary_set_double(reply, "kern_end", doneCB.kernelEndTime);
                    if (doneCB.error) {
                        xpc_dictionary_set_string(reply, "err", [[doneCB.error localizedDescription] UTF8String] ?: "GPU error");
                    }
                    xpc_connection_send_message(peer, reply);
                }];
                [cb commit];
                return; /* reply sent asynchronously upon GPU completion */
            } else {
                [cb commit];
                if (reply) {
                    xpc_dictionary_set_uint64(reply, "status", (uint64_t)MTLCommandBufferStatusCommitted);
                }
            }
            break;
        }
        default:
            break;
        }

        if (reply) {
            xpc_connection_send_message(peer, reply);
        }
    }
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        gLog = os_log_create("com.macosonipad.agx_metal_proxy", "daemon");
        gRealDevice = MTLCreateSystemDefaultDevice();
        if (!gRealDevice) {
            os_log_error(gLog, "MTLCreateSystemDefaultDevice() returned nil!");
            return 1;
        }
        const char *svcName = getenv("AGX_METAL_PROXY_SERVICE");
        if (argc >= 3 && strcmp(argv[1], "--service") == 0) svcName = argv[2];
        if (!svcName || !*svcName) svcName = AGX_PROXY_DEFAULT_SERVICE;

        os_log_info(gLog, "agx_metal_proxy starting on %{public}s (GPU=%{public}@)", svcName, gRealDevice.name);

        dispatch_queue_t mainQ = dispatch_queue_create("com.macosonipad.agx_metal_proxy.listener", DISPATCH_QUEUE_SERIAL);
        xpc_connection_t listener = xpc_connection_create_mach_service(svcName, mainQ, XPC_CONNECTION_MACH_SERVICE_LISTENER);
        xpc_connection_set_event_handler(listener, ^(xpc_object_t event) {
            if (xpc_get_type(event) != XPC_TYPE_CONNECTION) return;
            xpc_connection_t peer = (xpc_connection_t)event;
            AgxClientState *st = [[AgxClientState alloc] init];
            xpc_connection_set_target_queue(peer, st->serialQueue);
            xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
                xpc_type_t t = xpc_get_type(msg);
                if (t == XPC_TYPE_DICTIONARY) {
                    handleMessage(st, peer, msg);
                } else if (t == XPC_TYPE_ERROR) {
                    [st->objects removeAllObjects];
                }
            });
            xpc_connection_resume(peer);
        });
        xpc_connection_resume(listener);
        dispatch_main();
    }
    return 0;
}
