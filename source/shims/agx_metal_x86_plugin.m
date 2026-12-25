/*
 * agx_metal_x86_plugin.m — Thin x86_64 Metal plugin slice for Rosetta 2.
 *
 * Lipo'd as the x86_64 slice of /System/Library/Extensions/AGXMetalA12.bundle/Contents/MacOS/AGXMetalA12.
 * Subclasses Metal.framework's real _MTL* base classes and proxies Metal calls over XPC to the
 * native arm64e agx_metal_proxy daemon (which drives the real arm64e AGXMetalA12 + AGXCompiler + GPU):
 *   - Shared/Managed MTLBuffer: zero-copy xpc_shmem shared physical pages
 *   - IOSurface MTLTexture:     zero-copy IOSurfaceID -> IOSurfaceLookup
 *   - MTLCommandBuffer:         zero-IPC-per-draw batched binary command stream
 */

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <IOSurface/IOSurface.h>
#import <IOKit/IOKitLib.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <xpc/xpc.h>
#import <mach/mach.h>
#import <malloc/malloc.h>
#import <os/lock.h>

#include "agx_metal_proxy_proto.h"

/* Private Metal.framework base classes (resolved via metal_private.tbd) */
@interface _MTLObjectWithLabel : NSObject
@property (nullable, copy, atomic) NSString *label;
@end
@interface _MTLAllocation : _MTLObjectWithLabel
@end
@interface _MTLResource : _MTLAllocation
@end
@interface _MTLDevice : NSObject
- (instancetype)init;
@end
@interface _MTLCommandQueue : _MTLObjectWithLabel
- (instancetype)initWithDevice:(id<MTLDevice>)device maxCommandBufferCount:(NSUInteger)maxCount;
@end
@interface _MTLCommandBuffer : _MTLObjectWithLabel
@end
@interface _MTLCommandEncoder : _MTLObjectWithLabel
@end
@interface _MTLSamplerState : NSObject
@end
@interface _MTLDepthStencilState : NSObject
@end
@interface _MTLLibrary : _MTLObjectWithLabel
@end
@interface _MTLFunction : _MTLObjectWithLabel
@end
@interface _MTLRenderPipelineState : _MTLAllocation
@end
@interface _MTLComputePipelineState : _MTLAllocation
@end
@interface _MTLFence : _MTLObjectWithLabel
@end
@interface _MTLHeap : _MTLAllocation
@end

static void addProto(Class cls, const char *name) {
    Protocol *p = objc_getProtocol(name);
    if (p) class_addProtocol(cls, p);
}

static NSError *proxyError(NSInteger code, const char *desc) {
    NSString *msg = desc ? @(desc) : @"Metal proxy operation failed";
    return [NSError errorWithDomain:MTLLibraryErrorDomain
                               code:code
                           userInfo:@{ NSLocalizedDescriptionKey: msg }];
}

/* Forward declarations */
@class AGXProxyDevice;
@class AGXProxyCommandQueue;
@class AGXProxyCommandBuffer;
@class AGXProxyBuffer;
@class AGXProxyTexture;
@class AGXProxySamplerState;
@class AGXProxyDepthStencilState;
@class AGXProxyLibrary;
@class AGXProxyFunction;
@class AGXProxyRenderPipelineState;
@class AGXProxyComputePipelineState;
@class AGXProxyFence;
@class AGXProxyEvent;
@class AGXProxySharedEvent;
@class AGXProxyHeap;

/* Helper protocol for uniform remote ID extraction */
@protocol AGXProxyObject <NSObject>
@property (nonatomic, readonly) uint64_t remoteId;
@end

static inline uint64_t remoteIdOf(id obj) {
    if (!obj) return 0;
    if ([obj conformsToProtocol:@protocol(AGXProxyObject)]) {
        return [(id<AGXProxyObject>)obj remoteId];
    }
    return 0;
}

static void fillTexDescWire(MTLTextureDescriptor *d, AgxTexDescWire *w) {
    memset(w, 0, sizeof(*w));
    if (!d) return;
    w->texture_type         = (uint64_t)d.textureType;
    w->pixel_format         = (uint64_t)d.pixelFormat;
    w->width                = (uint64_t)d.width;
    w->height               = (uint64_t)d.height;
    w->depth                = (uint64_t)d.depth;
    w->mipmap_level_count   = (uint64_t)d.mipmapLevelCount;
    w->sample_count         = (uint64_t)d.sampleCount;
    w->array_length         = (uint64_t)d.arrayLength;
    w->resource_options     = (uint64_t)d.resourceOptions;
    w->cpu_cache_mode       = (uint64_t)d.cpuCacheMode;
    w->storage_mode         = (uint64_t)d.storageMode;
    w->hazard_tracking_mode = (uint64_t)d.hazardTrackingMode;
    w->usage                = (uint64_t)d.usage;
    w->allow_gpu_optimized  = d.allowGPUOptimizedContents ? 1 : 0;
    MTLTextureSwizzleChannels sw = d.swizzle;
    w->swizzle_r = (uint8_t)sw.red;
    w->swizzle_g = (uint8_t)sw.green;
    w->swizzle_b = (uint8_t)sw.blue;
    w->swizzle_a = (uint8_t)sw.alpha;
}

static size_t computeTexRegionBytes(MTLPixelFormat pf, MTLRegion reg, NSUInteger bpr, NSUInteger bpi) {
    size_t depth = reg.size.depth ? reg.size.depth : 1;
    if (bpi > 0) return bpi * depth;
    /* Block-compressed formats have 4-row (or larger) blocks */
    size_t rows = reg.size.height ? reg.size.height : 1;
    if ((pf >= 130 && pf <= 153) || (pf >= 160 && pf <= 238)) {
        rows = (rows + 3) / 4;
    }
    if (bpr > 0) return bpr * rows * depth;
    return reg.size.width * rows * depth * 4;
}

/* ============================================================================
 * XPC Client Connection Wrapper (inside AGXProxyDevice)
 * ============================================================================ */

@interface AGXProxyDevice : _MTLDevice {
@public
    xpc_connection_t _conn;
    dispatch_queue_t _xpcQueue;
    dispatch_queue_t _completionQueue;
    AgxDeviceInfoWire _info;
    NSString *_cachedName;
    id _cachedArch;
    id _cachedTargetArch;
    io_service_t _accelPort;
    __weak id _accelService;
}
- (xpc_object_t)sendSync:(xpc_object_t)req;
- (void)sendRelease:(uint64_t)oid;
- (instancetype)initWithAcceleratorPort:(io_service_t)port;
- (instancetype)initWithAcceleratorPort:(io_service_t)port simultaneousInstances:(unsigned long)instances;
@end

/* ============================================================================
 * Resource / Buffer / Texture / Sampler / DepthStencil / Fence / Event / Heap
 * ============================================================================ */

@interface AGXProxyBuffer : _MTLResource <AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
    uint64_t _gpuAddress;
    NSUInteger _length;
    MTLResourceOptions _options;
    void *_ptr;
    void *_shadowUserPtr; /* non-NULL if caller gave a non-shmem-compatible noCopy pointer */
    BOOL _shadowWritable; /* YES only if _shadowUserPtr is writable (safe for GPU->CPU writeback) */
    size_t _allocLen;
    BOOL _ownsVm;
    __weak id<MTLHeap> _heap;
    NSUInteger _heapOffset;
    void (^_userDeallocator)(void *, NSUInteger);
}
@end

@implementation AGXProxyBuffer
+ (void)load {
    addProto(self, "MTLBuffer");
    addProto(self, "MTLBufferSPI");
    addProto(self, "MTLResource");
    addProto(self, "MTLResourceSPI");
}
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (NSUInteger)length { return _length; }
- (void *)contents { return _shadowUserPtr ? _shadowUserPtr : _ptr; }
- (void *)virtualAddress { return [self contents]; }
- (uint64_t)gpuAddress { return _gpuAddress; }
- (uint64_t)gpuHandle { return _remoteId; }
- (uint32_t)resourceID { return (uint32_t)_remoteId; }
- (NSUInteger)resourceSize { return [self allocatedSize]; }
- (MTLResourceOptions)unfilteredResourceOptions { return _options; }
- (NSUInteger)protectionOptions { return 0; }
- (BOOL)isWriteComplete { return [self isComplete]; }
- (BOOL)isPurgeable { return NO; }
- (BOOL)doesAliasResource:(id<MTLResource>)r { return r == (id)self; }
- (BOOL)doesAliasAllResources:(const id<MTLResource> *)rs count:(NSUInteger)c { (void)rs; return c == 0; }
- (BOOL)doesAliasAnyResources:(const id<MTLResource> *)rs count:(NSUInteger)c {
    for (NSUInteger i = 0; i < c; i++) if (rs[i] == (id)self) return YES;
    return NO;
}
- (int)responsibleProcess { return 0; }
- (void)setResponsibleProcess:(int)pid { (void)pid; }
- (int)setOwnerWithIdentity:(uint32_t)ident { (void)ident; return 0; }
- (IOSurfaceRef)iosurface { return NULL; }
- (IOSurfaceRef)_aneIOSurface { return NULL; }
- (MTLResourceOptions)resourceOptions { return _options; }
- (MTLStorageMode)storageMode {
    MTLResourceOptions sm = (_options & MTLResourceStorageModeMask) >> MTLResourceStorageModeShift;
    return (MTLStorageMode)sm;
}
- (MTLCPUCacheMode)cpuCacheMode {
    return (MTLCPUCacheMode)(_options & MTLResourceCPUCacheModeMask);
}
- (MTLHazardTrackingMode)hazardTrackingMode {
    return (MTLHazardTrackingMode)((_options & MTLResourceHazardTrackingModeMask) >> MTLResourceHazardTrackingModeShift);
}
- (NSUInteger)allocatedSize { return _allocLen ? _allocLen : _length; }
- (id<MTLHeap>)heap { return _heap; }
- (NSUInteger)heapOffset { return _heapOffset; }
- (BOOL)isComplete {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_RESOURCE_WAIT_COMPLETE);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_bool(req, "check_only", true);
    xpc_object_t rep = [_device sendSync:req];
    return rep ? xpc_dictionary_get_bool(rep, "complete") : YES;
}
- (void)waitUntilComplete {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_RESOURCE_WAIT_COMPLETE);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    [_device sendSync:req];
}
- (BOOL)isAliasable { return NO; }
- (void)makeAliasable {}
- (MTLPurgeableState)setPurgeableState:(MTLPurgeableState)state { (void)state; return MTLPurgeableStateNonVolatile; }
- (void)didModifyRange:(NSRange)range {
    if (_shadowUserPtr && _ptr && range.location < _length) {
        size_t n = MIN(range.length, _length - range.location);
        memcpy((uint8_t *)_ptr + range.location, (const uint8_t *)_shadowUserPtr + range.location, n);
    }
}
- (void)addDebugMarker:(NSString *)marker range:(NSRange)range { (void)marker; (void)range; }
- (void)removeAllDebugMarkers {}
- (void)dealloc {
    [_device sendRelease:_remoteId];
    if (_userDeallocator && (_shadowUserPtr || _ptr)) {
        _userDeallocator(_shadowUserPtr ? _shadowUserPtr : _ptr, _length);
    }
    if (_ownsVm && _ptr && _allocLen) {
        vm_deallocate(mach_task_self(), (vm_address_t)_ptr, _allocLen);
    }
}
@end

@interface AGXProxyTexture : _MTLResource <AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
    MTLTextureType _textureType;
    MTLPixelFormat _pixelFormat;
    NSUInteger _width, _height, _depth;
    NSUInteger _mipmapLevelCount, _sampleCount, _arrayLength;
    MTLTextureUsage _usage;
    MTLResourceOptions _options;
    BOOL _framebufferOnly;
    BOOL _allowGPUOptimized;
    MTLTextureSwizzleChannels _swizzle;
    IOSurfaceRef _iosurface;
    NSUInteger _iosurfacePlane;
    id<MTLBuffer> _parentBuffer;
    NSUInteger _bufferOffset;
    NSUInteger _bufferBytesPerRow;
    id<MTLTexture> _parentTexture;
    __weak id<MTLHeap> _heap;
    NSUInteger _heapOffset;
}
@end

@implementation AGXProxyTexture
+ (void)load {
    addProto(self, "MTLTexture");
    addProto(self, "MTLTextureSPI");
    addProto(self, "MTLTextureImplementation");
    addProto(self, "MTLResource");
    addProto(self, "MTLResourceSPI");
}
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (MTLTextureType)textureType { return _textureType; }
- (MTLPixelFormat)pixelFormat { return _pixelFormat; }
- (NSUInteger)width { return _width; }
- (NSUInteger)height { return _height; }
- (NSUInteger)depth { return _depth; }
- (NSUInteger)mipmapLevelCount { return _mipmapLevelCount; }
- (NSUInteger)sampleCount { return _sampleCount; }
- (NSUInteger)arrayLength { return _arrayLength; }
- (MTLTextureUsage)usage { return _usage; }
- (BOOL)isFramebufferOnly { return _framebufferOnly; }
- (BOOL)allowGPUOptimizedContents { return _allowGPUOptimized; }
- (MTLTextureSwizzleChannels)swizzle {
    if (_swizzle.red == 0 && _swizzle.green == 0 && _swizzle.blue == 0 && _swizzle.alpha == 0) {
        return MTLTextureSwizzleChannelsDefault;
    }
    return _swizzle;
}
- (uint32_t)swizzleKey {
    MTLTextureSwizzleChannels s = [self swizzle];
    return ((uint32_t)s.red) | ((uint32_t)s.green << 8) |
           ((uint32_t)s.blue << 16) | ((uint32_t)s.alpha << 24);
}
- (BOOL)isDrawable { return _iosurface != NULL; }
- (NSInteger)compressionType { return 0; }
- (NSUInteger)compressionFootprint { return 0; }
- (NSInteger)compressionFeedback { return 0; }
- (uint64_t)gpuHandle { return _remoteId; }
- (uint32_t)resourceID { return (uint32_t)_remoteId; }
- (NSUInteger)resourceSize { return [self allocatedSize]; }
- (void *)virtualAddress { return NULL; }
- (MTLResourceOptions)unfilteredResourceOptions { return _options; }
- (NSUInteger)protectionOptions { return 0; }
- (BOOL)isWriteComplete { return [self isComplete]; }
- (BOOL)isPurgeable { return NO; }
- (BOOL)doesAliasResource:(id<MTLResource>)r { return r == (id)self; }
- (BOOL)doesAliasAllResources:(const id<MTLResource> *)rs count:(NSUInteger)c { (void)rs; return c == 0; }
- (BOOL)doesAliasAnyResources:(const id<MTLResource> *)rs count:(NSUInteger)c {
    for (NSUInteger i = 0; i < c; i++) if (rs[i] == (id)self) return YES;
    return NO;
}
- (int)responsibleProcess { return 0; }
- (void)setResponsibleProcess:(int)pid { (void)pid; }
- (int)setOwnerWithIdentity:(uint32_t)ident { (void)ident; return 0; }
- (NSUInteger)colorSpaceConversionMatrix { return 0; }
- (NSUInteger)sparseSurfaceDefaultValue { return 0; }
- (void)didModifyData {}
- (uint64_t)uniqueIdentifier { return _remoteId; }
- (IOSurfaceRef)iosurface { return _iosurface; }
- (NSUInteger)iosurfacePlane { return _iosurfacePlane; }
- (id<MTLBuffer>)buffer { return _parentBuffer; }
- (NSUInteger)bufferOffset { return _bufferOffset; }
- (NSUInteger)bufferBytesPerRow { return _bufferBytesPerRow; }
- (id<MTLTexture>)parentTexture { return _parentTexture; }
- (NSUInteger)parentRelativeLevel { return 0; }
- (NSUInteger)parentRelativeSlice { return 0; }
- (MTLResourceOptions)resourceOptions { return _options; }
- (MTLStorageMode)storageMode { return (MTLStorageMode)((_options & MTLResourceStorageModeMask) >> MTLResourceStorageModeShift); }
- (MTLCPUCacheMode)cpuCacheMode { return (MTLCPUCacheMode)(_options & MTLResourceCPUCacheModeMask); }
- (MTLHazardTrackingMode)hazardTrackingMode { return (MTLHazardTrackingMode)((_options & MTLResourceHazardTrackingModeMask) >> MTLResourceHazardTrackingModeShift); }
- (MTLPurgeableState)setPurgeableState:(MTLPurgeableState)state { (void)state; return MTLPurgeableStateNonVolatile; }
- (BOOL)isAliasable { return NO; }
- (void)makeAliasable {}
- (id<MTLHeap>)heap { return _heap; }
- (NSUInteger)heapOffset { return _heapOffset; }
- (BOOL)isComplete {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_RESOURCE_WAIT_COMPLETE);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_bool(req, "check_only", true);
    xpc_object_t rep = [_device sendSync:req];
    return rep ? xpc_dictionary_get_bool(rep, "complete") : YES;
}
- (void)waitUntilComplete {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_RESOURCE_WAIT_COMPLETE);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    [_device sendSync:req];
}
- (NSUInteger)allocatedSize { return _width * _height * (_depth ? _depth : 1) * 4; }
- (BOOL)isShareable { return _iosurface != NULL; }
- (BOOL)isSparse { return NO; }
- (NSUInteger)firstMipmapInTail { return 0; }
- (NSUInteger)tailSizeInBytes { return 0; }
- (NSUInteger)numFaces { return (_textureType == MTLTextureTypeCube || _textureType == MTLTextureTypeCubeArray) ? 6 : 1; }
- (NSUInteger)rotation { return 0; }
- (BOOL)isCompressed { return (_pixelFormat >= 130 && _pixelFormat <= 238); }

- (void)replaceRegion:(MTLRegion)region mipmapLevel:(NSUInteger)level slice:(NSUInteger)slice
            withBytes:(const void *)pixelBytes bytesPerRow:(NSUInteger)bytesPerRow bytesPerImage:(NSUInteger)bytesPerImage {
    if (!pixelBytes || !_remoteId) return;
    size_t total = computeTexRegionBytes(_pixelFormat, region, bytesPerRow, bytesPerImage);
    if (total == 0) return;

    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_TEX_REPLACE_REGION);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "ox", region.origin.x);
    xpc_dictionary_set_uint64(req, "oy", region.origin.y);
    xpc_dictionary_set_uint64(req, "oz", region.origin.z);
    xpc_dictionary_set_uint64(req, "sw", region.size.width);
    xpc_dictionary_set_uint64(req, "sh", region.size.height);
    xpc_dictionary_set_uint64(req, "sd", region.size.depth);
    xpc_dictionary_set_uint64(req, "level", level);
    xpc_dictionary_set_uint64(req, "slice", slice);
    xpc_dictionary_set_uint64(req, "bpr", bytesPerRow);
    xpc_dictionary_set_uint64(req, "bpi", bytesPerImage);

    vm_address_t shAddr = 0;
    size_t shLen = 0;
    if (total >= 262144) {
        shLen = (total + 16383) & ~(size_t)16383;
        if (vm_allocate(mach_task_self(), &shAddr, shLen, VM_FLAGS_ANYWHERE) == KERN_SUCCESS) {
            memcpy((void *)shAddr, pixelBytes, total);
            xpc_object_t sh = xpc_shmem_create((void *)shAddr, shLen);
            xpc_dictionary_set_value(req, "shmem", sh);
        }
    }
    if (!shAddr) {
        xpc_dictionary_set_data(req, "bytes", pixelBytes, total);
    }
    [_device sendSync:req];
    if (shAddr) vm_deallocate(mach_task_self(), shAddr, shLen);
}

- (void)replaceRegion:(MTLRegion)region mipmapLevel:(NSUInteger)level
            withBytes:(const void *)pixelBytes bytesPerRow:(NSUInteger)bytesPerRow {
    [self replaceRegion:region mipmapLevel:level slice:0 withBytes:pixelBytes bytesPerRow:bytesPerRow bytesPerImage:0];
}

- (void)getBytes:(void *)pixelBytes bytesPerRow:(NSUInteger)bytesPerRow bytesPerImage:(NSUInteger)bytesPerImage
      fromRegion:(MTLRegion)region mipmapLevel:(NSUInteger)level slice:(NSUInteger)slice {
    if (!pixelBytes || !_remoteId) return;
    size_t total = computeTexRegionBytes(_pixelFormat, region, bytesPerRow, bytesPerImage);
    if (total == 0) return;

    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_TEX_GET_BYTES);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "ox", region.origin.x);
    xpc_dictionary_set_uint64(req, "oy", region.origin.y);
    xpc_dictionary_set_uint64(req, "oz", region.origin.z);
    xpc_dictionary_set_uint64(req, "sw", region.size.width);
    xpc_dictionary_set_uint64(req, "sh", region.size.height);
    xpc_dictionary_set_uint64(req, "sd", region.size.depth);
    xpc_dictionary_set_uint64(req, "level", level);
    xpc_dictionary_set_uint64(req, "slice", slice);
    xpc_dictionary_set_uint64(req, "bpr", bytesPerRow);
    xpc_dictionary_set_uint64(req, "bpi", bytesPerImage);
    xpc_dictionary_set_uint64(req, "total", total);

    vm_address_t shAddr = 0;
    size_t shLen = 0;
    if (total >= 262144) {
        shLen = (total + 16383) & ~(size_t)16383;
        if (vm_allocate(mach_task_self(), &shAddr, shLen, VM_FLAGS_ANYWHERE) == KERN_SUCCESS) {
            xpc_object_t sh = xpc_shmem_create((void *)shAddr, shLen);
            xpc_dictionary_set_value(req, "shmem", sh);
        }
    }
    xpc_object_t rep = [_device sendSync:req];
    if (shAddr) {
        memcpy(pixelBytes, (void *)shAddr, total);
        vm_deallocate(mach_task_self(), shAddr, shLen);
    } else if (rep) {
        size_t rlen = 0;
        const void *rb = xpc_dictionary_get_data(rep, "bytes", &rlen);
        if (rb && rlen > 0) memcpy(pixelBytes, rb, rlen < total ? rlen : total);
    }
}

- (void)getBytes:(void *)pixelBytes bytesPerRow:(NSUInteger)bytesPerRow
      fromRegion:(MTLRegion)region mipmapLevel:(NSUInteger)level {
    [self getBytes:pixelBytes bytesPerRow:bytesPerRow bytesPerImage:0 fromRegion:region mipmapLevel:level slice:0];
}

- (id<MTLTexture>)newTextureViewWithPixelFormat:(MTLPixelFormat)pixelFormat
                                    textureType:(MTLTextureType)textureType
                                         levels:(NSRange)levelRange
                                         slices:(NSRange)sliceRange
                                        swizzle:(MTLTextureSwizzleChannels)swizzle {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_TEXTURE_VIEW);
    xpc_dictionary_set_uint64(req, "parent", _remoteId);
    xpc_dictionary_set_uint64(req, "pf", (uint64_t)pixelFormat);
    xpc_dictionary_set_uint64(req, "tt", (uint64_t)textureType);
    xpc_dictionary_set_uint64(req, "ll", (uint64_t)levelRange.location);
    xpc_dictionary_set_uint64(req, "lc", (uint64_t)levelRange.length);
    xpc_dictionary_set_uint64(req, "sl", (uint64_t)sliceRange.location);
    xpc_dictionary_set_uint64(req, "sc", (uint64_t)sliceRange.length);
    uint32_t sw = ((uint32_t)swizzle.red) | ((uint32_t)swizzle.green << 8) |
                  ((uint32_t)swizzle.blue << 16) | ((uint32_t)swizzle.alpha << 24);
    xpc_dictionary_set_uint64(req, "swizzle", sw);
    xpc_object_t rep = [_device sendSync:req];
    uint64_t vid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!vid) return nil;
    AGXProxyTexture *v = [[AGXProxyTexture alloc] init];
    v->_device = _device;
    v->_remoteId = vid;
    v->_textureType = textureType;
    v->_pixelFormat = pixelFormat;
    v->_width = MAX((NSUInteger)1, _width >> levelRange.location);
    v->_height = MAX((NSUInteger)1, _height >> levelRange.location);
    v->_depth = MAX((NSUInteger)1, _depth >> levelRange.location);
    v->_mipmapLevelCount = levelRange.length;
    v->_sampleCount = _sampleCount;
    v->_arrayLength = sliceRange.length;
    v->_usage = _usage;
    v->_options = _options;
    v->_swizzle = swizzle;
    v->_parentTexture = (id<MTLTexture>)self;
    return (id<MTLTexture>)v;
}

- (id<MTLTexture>)newTextureViewWithPixelFormat:(MTLPixelFormat)pixelFormat
                                    textureType:(MTLTextureType)textureType
                                         levels:(NSRange)levelRange
                                         slices:(NSRange)sliceRange {
    MTLTextureSwizzleChannels zero = {0, 0, 0, 0};
    return [self newTextureViewWithPixelFormat:pixelFormat textureType:textureType levels:levelRange slices:sliceRange swizzle:zero];
}

- (id<MTLTexture>)newTextureViewWithPixelFormat:(MTLPixelFormat)pixelFormat {
    return [self newTextureViewWithPixelFormat:pixelFormat textureType:_textureType
                                        levels:NSMakeRange(0, _mipmapLevelCount)
                                        slices:NSMakeRange(0, _arrayLength * [self numFaces])];
}

- (id<MTLTexture>)newTextureViewWithPixelFormat:(MTLPixelFormat)pixelFormat
                                    textureType:(MTLTextureType)textureType
                                         levels:(NSRange)levelRange
                                         slices:(NSRange)sliceRange
                                        swizzle:(MTLTextureSwizzleChannels)swizzle
                                  resourceIndex:(NSUInteger)resourceIndex {
    (void)resourceIndex;
    return [self newTextureViewWithPixelFormat:pixelFormat textureType:textureType
                                        levels:levelRange slices:sliceRange swizzle:swizzle];
}

- (void)dealloc {
    [_device sendRelease:_remoteId];
    if (_iosurface) CFRelease(_iosurface);
}
@end

@implementation AGXProxyBuffer (Texture)
- (id<MTLTexture>)newLinearTextureWithDescriptor:(MTLTextureDescriptor *)desc
                                          offset:(NSUInteger)offset
                                     bytesPerRow:(NSUInteger)bytesPerRow
                                   bytesPerImage:(NSUInteger)bytesPerImage {
    (void)bytesPerImage;
    return [self newTextureWithDescriptor:desc offset:offset bytesPerRow:bytesPerRow];
}
- (id<MTLTexture>)newTextureWithDescriptor:(MTLTextureDescriptor *)descriptor
                                    offset:(NSUInteger)offset
                               bytesPerRow:(NSUInteger)bytesPerRow {
    AgxTexDescWire w;
    fillTexDescWire(descriptor, &w);
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_BUFFER_TEXTURE);
    xpc_dictionary_set_uint64(req, "buf", _remoteId);
    xpc_dictionary_set_data(req, "desc", &w, sizeof(w));
    xpc_dictionary_set_uint64(req, "off", offset);
    xpc_dictionary_set_uint64(req, "bpr", bytesPerRow);
    xpc_object_t rep = [_device sendSync:req];
    uint64_t tid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!tid) return nil;
    AGXProxyTexture *t = [[AGXProxyTexture alloc] init];
    t->_device = _device;
    t->_remoteId = tid;
    t->_textureType = descriptor.textureType;
    t->_pixelFormat = descriptor.pixelFormat;
    t->_width = descriptor.width;
    t->_height = descriptor.height;
    t->_depth = descriptor.depth;
    t->_mipmapLevelCount = descriptor.mipmapLevelCount;
    t->_sampleCount = descriptor.sampleCount;
    t->_arrayLength = descriptor.arrayLength;
    t->_usage = descriptor.usage;
    t->_options = _options;
    t->_parentBuffer = (id<MTLBuffer>)self;
    t->_bufferOffset = offset;
    t->_bufferBytesPerRow = bytesPerRow;
    return (id<MTLTexture>)t;
}
@end

@interface AGXProxySamplerState : _MTLSamplerState <AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
    NSString *_label;
}
@end
@implementation AGXProxySamplerState
+ (void)load { addProto(self, "MTLSamplerState"); addProto(self, "MTLSamplerStateSPI"); }
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (NSString *)label { return _label; }
- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

@interface AGXProxyDepthStencilState : _MTLDepthStencilState <AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
    NSString *_label;
}
@end
@implementation AGXProxyDepthStencilState
+ (void)load { addProto(self, "MTLDepthStencilState"); addProto(self, "MTLDepthStencilStateSPI"); }
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (NSString *)label { return _label; }
- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

@interface AGXProxyFence : _MTLFence <AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
}
@end
@implementation AGXProxyFence
+ (void)load { addProto(self, "MTLFence"); }
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

@interface AGXProxyEvent : _MTLObjectWithLabel <AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
}
@end
@implementation AGXProxyEvent
+ (void)load { addProto(self, "MTLEvent"); }
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

@interface AGXProxySharedEvent : AGXProxyEvent
@end
@implementation AGXProxySharedEvent
+ (void)load { addProto(self, "MTLSharedEvent"); }
- (uint64_t)signaledValue {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_SHARED_EVENT_VALUE);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_object_t rep = [_device sendSync:req];
    return rep ? xpc_dictionary_get_uint64(rep, "val") : 0;
}
- (void)setSignaledValue:(uint64_t)val {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_SHARED_EVENT_SIGNAL);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "val", val);
    [_device sendSync:req];
}
- (void)notifyListener:(MTLSharedEventListener *)listener atValue:(uint64_t)value block:(MTLSharedEventNotificationBlock)block {
    if (!block) return;
    dispatch_queue_t dq = listener.dispatchQueue ?: dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0);
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_SHARED_EVENT_WAIT);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "val", value);
    AGXProxySharedEvent *strongSelf = self;
    MTLSharedEventNotificationBlock blk = [block copy];
    xpc_connection_send_message_with_reply(_device->_conn, req, dq, ^(xpc_object_t rep) {
        uint64_t sv = (rep && xpc_get_type(rep) == XPC_TYPE_DICTIONARY)
            ? xpc_dictionary_get_uint64(rep, "val") : value;
        blk((id<MTLSharedEvent>)strongSelf, sv);
    });
}
@end

@interface AGXProxyHeap : _MTLHeap <AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
    NSUInteger _size;
    MTLStorageMode _storageMode;
    MTLCPUCacheMode _cpuCacheMode;
    MTLHazardTrackingMode _hazardMode;
    MTLHeapType _type;
}
@end
@implementation AGXProxyHeap
+ (void)load { addProto(self, "MTLHeap"); }
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (NSUInteger)size { return _size; }
- (xpc_object_t)_queryHeapAlign:(NSUInteger)align {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_HEAP_QUERY);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "align", align);
    return [_device sendSync:req];
}
- (NSUInteger)usedSize {
    xpc_object_t rep = [self _queryHeapAlign:256];
    return rep ? (NSUInteger)xpc_dictionary_get_uint64(rep, "used") : 0;
}
- (NSUInteger)currentAllocatedSize {
    xpc_object_t rep = [self _queryHeapAlign:256];
    return rep ? (NSUInteger)xpc_dictionary_get_uint64(rep, "alloc") : _size;
}
- (MTLStorageMode)storageMode { return _storageMode; }
- (MTLCPUCacheMode)cpuCacheMode { return _cpuCacheMode; }
- (MTLHazardTrackingMode)hazardTrackingMode { return _hazardMode; }
- (MTLHeapType)type { return _type; }
- (MTLResourceOptions)resourceOptions {
    return ((MTLResourceOptions)_storageMode << MTLResourceStorageModeShift) |
           (MTLResourceOptions)_cpuCacheMode |
           ((MTLResourceOptions)_hazardMode << MTLResourceHazardTrackingModeShift);
}
- (NSUInteger)maxAvailableSizeWithAlignment:(NSUInteger)alignment {
    xpc_object_t rep = [self _queryHeapAlign:alignment];
    return rep ? (NSUInteger)xpc_dictionary_get_uint64(rep, "avail") : _size;
}
- (MTLPurgeableState)setPurgeableState:(MTLPurgeableState)state { (void)state; return MTLPurgeableStateNonVolatile; }
- (id<MTLBuffer>)_newBufLen:(NSUInteger)length options:(MTLResourceOptions)options hasOff:(BOOL)hasOff offset:(NSUInteger)offset {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_HEAP_NEW_BUFFER);
    xpc_dictionary_set_uint64(req, "heap", _remoteId);
    xpc_dictionary_set_uint64(req, "len", length);
    xpc_dictionary_set_uint64(req, "opts", options);
    if (hasOff) {
        xpc_dictionary_set_bool(req, "has_off", true);
        xpc_dictionary_set_uint64(req, "off", offset);
    }
    xpc_object_t rep = [_device sendSync:req];
    uint64_t bid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!bid) return nil;
    AGXProxyBuffer *b = [[AGXProxyBuffer alloc] init];
    b->_device = _device;
    b->_remoteId = bid;
    b->_length = length;
    b->_options = options;
    b->_heap = (id<MTLHeap>)self;
    b->_heapOffset = (NSUInteger)xpc_dictionary_get_uint64(rep, "heap_off");
    return (id<MTLBuffer>)b;
}
- (id<MTLBuffer>)newBufferWithLength:(NSUInteger)length options:(MTLResourceOptions)options {
    return [self _newBufLen:length options:options hasOff:NO offset:0];
}
- (NSUInteger)protectionOptions { return 0; }
- (id<MTLBuffer>)newBufferWithLength:(NSUInteger)length options:(MTLResourceOptions)options offset:(NSUInteger)offset {
    return [self _newBufLen:length options:options hasOff:YES offset:offset];
}
- (id<MTLTexture>)_newTexDesc:(MTLTextureDescriptor *)desc hasOff:(BOOL)hasOff offset:(NSUInteger)offset {
    AgxTexDescWire w;
    fillTexDescWire(desc, &w);
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_HEAP_NEW_TEXTURE);
    xpc_dictionary_set_uint64(req, "heap", _remoteId);
    xpc_dictionary_set_data(req, "desc", &w, sizeof(w));
    if (hasOff) {
        xpc_dictionary_set_bool(req, "has_off", true);
        xpc_dictionary_set_uint64(req, "off", offset);
    }
    xpc_object_t rep = [_device sendSync:req];
    uint64_t tid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!tid) return nil;
    AGXProxyTexture *t = [[AGXProxyTexture alloc] init];
    t->_device = _device;
    t->_remoteId = tid;
    t->_textureType = desc.textureType;
    t->_pixelFormat = desc.pixelFormat;
    t->_width = desc.width;
    t->_height = desc.height;
    t->_depth = desc.depth;
    t->_mipmapLevelCount = desc.mipmapLevelCount;
    t->_sampleCount = desc.sampleCount;
    t->_arrayLength = desc.arrayLength;
    t->_usage = desc.usage;
    t->_options = desc.resourceOptions;
    t->_heap = (id<MTLHeap>)self;
    t->_heapOffset = (NSUInteger)xpc_dictionary_get_uint64(rep, "heap_off");
    return (id<MTLTexture>)t;
}
- (id<MTLTexture>)newTextureWithDescriptor:(MTLTextureDescriptor *)desc {
    return [self _newTexDesc:desc hasOff:NO offset:0];
}
- (id<MTLTexture>)newTextureWithDescriptor:(MTLTextureDescriptor *)desc offset:(NSUInteger)offset {
    return [self _newTexDesc:desc hasOff:YES offset:offset];
}
- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

/* ============================================================================
 * MTLFunctionConstantValues Recording + Reflection + DynamicLib + BinaryArchive + ArgEncoder
 * ============================================================================ */

static size_t mtlDataTypeByteSize(MTLDataType t) {
    switch (t) {
    case MTLDataTypeBool: case MTLDataTypeChar: case MTLDataTypeUChar: return 1;
    case MTLDataTypeBool2: case MTLDataTypeChar2: case MTLDataTypeUChar2:
    case MTLDataTypeShort: case MTLDataTypeUShort: case MTLDataTypeHalf: return 2;
    case MTLDataTypeBool3: case MTLDataTypeChar3: case MTLDataTypeUChar3: return 3;
    case MTLDataTypeBool4: case MTLDataTypeChar4: case MTLDataTypeUChar4:
    case MTLDataTypeShort2: case MTLDataTypeUShort2: case MTLDataTypeHalf2:
    case MTLDataTypeInt: case MTLDataTypeUInt: case MTLDataTypeFloat: return 4;
    case MTLDataTypeShort3: case MTLDataTypeUShort3: case MTLDataTypeHalf3: return 6;
    case MTLDataTypeShort4: case MTLDataTypeUShort4: case MTLDataTypeHalf4:
    case MTLDataTypeInt2: case MTLDataTypeUInt2: case MTLDataTypeFloat2:
    case MTLDataTypeLong: case MTLDataTypeULong: return 8;
    case MTLDataTypeInt3: case MTLDataTypeUInt3: case MTLDataTypeFloat3: return 12;
    case MTLDataTypeInt4: case MTLDataTypeUInt4: case MTLDataTypeFloat4:
    case MTLDataTypeLong2: case MTLDataTypeULong2:
    case MTLDataTypeHalf2x2: case MTLDataTypeFloat2x2: return 16;
    case MTLDataTypeLong3: case MTLDataTypeULong3: return 24;
    case MTLDataTypeLong4: case MTLDataTypeULong4: return 32;
    case MTLDataTypeFloat3x3: return 48;
    case MTLDataTypeFloat4x4: return 64;
    default: return 8;
    }
}

static const void *kAgxFCVKey = &kAgxFCVKey;

static NSMutableArray<NSDictionary *> *agxFcvEntries(id fcv, BOOL create) {
    NSMutableArray *arr = objc_getAssociatedObject(fcv, kAgxFCVKey);
    if (!arr && create) {
        arr = [NSMutableArray array];
        objc_setAssociatedObject(fcv, kAgxFCVKey, arr, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return arr;
}

static void (*gOrigFcvSetIdx)(id, SEL, const void *, MTLDataType, NSUInteger);
static void (*gOrigFcvSetName)(id, SEL, const void *, MTLDataType, NSString *);
static void (*gOrigFcvSetRange)(id, SEL, const void *, MTLDataType, NSRange);
static void (*gOrigFcvReset)(id, SEL);
static id   (*gOrigFcvCopy)(id, SEL, NSZone *);

static void agxFcvSetIdx(id self, SEL _cmd, const void *val, MTLDataType type, NSUInteger idx) {
    gOrigFcvSetIdx(self, _cmd, val, type, idx);
    if (val) {
        size_t sz = mtlDataTypeByteSize(type);
        [agxFcvEntries(self, YES) addObject:@{
            @"byName": @NO, @"type": @(type), @"idx": @(idx),
            @"data": [NSData dataWithBytes:val length:sz]
        }];
    }
}
static void agxFcvSetName(id self, SEL _cmd, const void *val, MTLDataType type, NSString *name) {
    gOrigFcvSetName(self, _cmd, val, type, name);
    if (val && name) {
        size_t sz = mtlDataTypeByteSize(type);
        [agxFcvEntries(self, YES) addObject:@{
            @"byName": @YES, @"type": @(type), @"name": [name copy],
            @"data": [NSData dataWithBytes:val length:sz]
        }];
    }
}
static void agxFcvSetRange(id self, SEL _cmd, const void *vals, MTLDataType type, NSRange range) {
    gOrigFcvSetRange(self, _cmd, vals, type, range);
    if (vals) {
        size_t sz = mtlDataTypeByteSize(type);
        const uint8_t *p = (const uint8_t *)vals;
        NSMutableArray *arr = agxFcvEntries(self, YES);
        for (NSUInteger i = 0; i < range.length; i++) {
            [arr addObject:@{
                @"byName": @NO, @"type": @(type), @"idx": @(range.location + i),
                @"data": [NSData dataWithBytes:p + i * sz length:sz]
            }];
        }
    }
}
static void agxFcvReset(id self, SEL _cmd) {
    gOrigFcvReset(self, _cmd);
    [agxFcvEntries(self, NO) removeAllObjects];
}
static id agxFcvCopy(id self, SEL _cmd, NSZone *zone) {
    id cp = gOrigFcvCopy(self, _cmd, zone);
    NSMutableArray *orig = agxFcvEntries(self, NO);
    if (cp && orig.count > 0) {
        objc_setAssociatedObject(cp, kAgxFCVKey, [orig mutableCopy], OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return cp;
}

__attribute__((constructor))
static void agxInstallFcvHooks(void) {
    Class c = objc_getClass("MTLFunctionConstantValuesInternal");
    if (!c) return;
    Method m;
    if ((m = class_getInstanceMethod(c, @selector(setConstantValue:type:atIndex:))))
        gOrigFcvSetIdx = (void *)method_setImplementation(m, (IMP)agxFcvSetIdx);
    if ((m = class_getInstanceMethod(c, @selector(setConstantValue:type:withName:))))
        gOrigFcvSetName = (void *)method_setImplementation(m, (IMP)agxFcvSetName);
    if ((m = class_getInstanceMethod(c, @selector(setConstantValues:type:withRange:))))
        gOrigFcvSetRange = (void *)method_setImplementation(m, (IMP)agxFcvSetRange);
    if ((m = class_getInstanceMethod(c, @selector(reset))))
        gOrigFcvReset = (void *)method_setImplementation(m, (IMP)agxFcvReset);
    if ((m = class_getInstanceMethod(c, @selector(copyWithZone:))))
        gOrigFcvCopy = (void *)method_setImplementation(m, (IMP)agxFcvCopy);
}

static NSData *serializeFunctionConstantValues(MTLFunctionConstantValues *fcv) {
    if (!fcv) return nil;
    NSArray<NSDictionary *> *entries = agxFcvEntries(fcv, NO);
    if (entries.count == 0) return nil;
    NSMutableData *out = [NSMutableData dataWithCapacity:entries.count * 24];
    uint32_t cnt = (uint32_t)entries.count;
    [out appendBytes:&cnt length:4];
    for (NSDictionary *e in entries) {
        uint8_t byName = [e[@"byName"] boolValue] ? 1 : 0;
        uint32_t dtype = [e[@"type"] unsignedIntValue];
        uint32_t idx = [e[@"idx"] unsignedIntValue];
        NSData *nbytes = [e[@"name"] dataUsingEncoding:NSUTF8StringEncoding];
        uint32_t nlen = (uint32_t)nbytes.length;
        NSData *vdata = e[@"data"];
        uint32_t vlen = (uint32_t)vdata.length;
        [out appendBytes:&byName length:1];
        [out appendBytes:&dtype length:4];
        [out appendBytes:&idx length:4];
        [out appendBytes:&nlen length:4];
        if (nlen) [out appendData:nbytes];
        [out appendBytes:&vlen length:4];
        if (vlen) [out appendData:vdata];
    }
    return out;
}

/* Reflection wrapper objects */
@interface AGXProxyVertexAttribute : MTLVertexAttribute {
@public
    NSString *_name;
    NSUInteger _idx;
    MTLDataType _type;
    BOOL _active, _patch, _patchCP;
}
@end
@implementation AGXProxyVertexAttribute
- (NSString *)name { return _name; }
- (NSUInteger)attributeIndex { return _idx; }
- (MTLDataType)attributeType { return _type; }
- (BOOL)isActive { return _active; }
- (BOOL)isPatchData { return _patch; }
- (BOOL)isPatchControlPointData { return _patchCP; }
@end

@interface AGXProxyAttribute : MTLAttribute {
@public
    NSString *_name;
    NSUInteger _idx;
    MTLDataType _type;
    BOOL _active, _patch, _patchCP;
}
@end
@implementation AGXProxyAttribute
- (NSString *)name { return _name; }
- (NSUInteger)attributeIndex { return _idx; }
- (MTLDataType)attributeType { return _type; }
- (BOOL)isActive { return _active; }
- (BOOL)isPatchData { return _patch; }
- (BOOL)isPatchControlPointData { return _patchCP; }
@end

@interface AGXProxyFunctionConstant : MTLFunctionConstant {
@public
    NSString *_name;
    MTLDataType _type;
    NSUInteger _idx;
    BOOL _req;
}
@end
@implementation AGXProxyFunctionConstant
- (NSString *)name { return _name; }
- (MTLDataType)type { return _type; }
- (NSUInteger)index { return _idx; }
- (BOOL)required { return _req; }
@end

@interface AGXProxyBinding : NSObject <MTLBufferBinding, MTLTextureBinding, MTLThreadgroupBinding> {
@public
    NSString *_name;
    MTLBindingType _type;
    MTLBindingAccess _access;
    NSUInteger _index;
    BOOL _used, _isArg;
    NSUInteger _bufAlign, _bufSize;
    MTLDataType _bufDtype;
    MTLTextureType _texType;
    MTLDataType _texDtype;
    BOOL _texDepth;
    NSUInteger _arrLen;
    NSUInteger _tgAlign, _tgSize;
}
@end
@implementation AGXProxyBinding
- (NSString *)name { return _name; }
- (MTLBindingType)type { return _type; }
- (MTLBindingAccess)access { return _access; }
- (NSUInteger)index { return _index; }
- (BOOL)isUsed { return _used; }
- (BOOL)isActive { return _used; }
- (BOOL)isArgument { return _isArg; }
- (NSUInteger)bufferAlignment { return _bufAlign; }
- (NSUInteger)bufferDataSize { return _bufSize; }
- (MTLDataType)bufferDataType { return _bufDtype; }
- (MTLStructType *)bufferStructType { return nil; }
- (MTLPointerType *)bufferPointerType { return nil; }
- (MTLTextureType)textureType { return _texType; }
- (MTLDataType)textureDataType { return _texDtype; }
- (BOOL)isDepthTexture { return _texDepth; }
- (NSUInteger)arrayLength { return _arrLen; }
- (NSUInteger)threadgroupMemoryAlignment { return _tgAlign; }
- (NSUInteger)threadgroupMemoryDataSize { return _tgSize; }
@end

static NSArray<id<MTLBinding>> *decodeBindingsArray(NSArray<NSDictionary *> *arr) {
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:arr.count];
    for (NSDictionary *d in arr) {
        AGXProxyBinding *b = [[AGXProxyBinding alloc] init];
        b->_name = d[@"name"] ?: @"";
        b->_type = (MTLBindingType)[d[@"type"] integerValue];
        b->_access = (MTLBindingAccess)[d[@"access"] unsignedIntegerValue];
        b->_index = [d[@"index"] unsignedIntegerValue];
        b->_used = [d[@"used"] boolValue];
        b->_isArg = [d[@"arg"] boolValue];
        b->_bufAlign = [d[@"buf_align"] unsignedIntegerValue];
        b->_bufSize = [d[@"buf_size"] unsignedIntegerValue];
        b->_bufDtype = (MTLDataType)[d[@"buf_dtype"] unsignedIntegerValue];
        b->_texType = (MTLTextureType)[d[@"tex_type"] unsignedIntegerValue];
        b->_texDtype = (MTLDataType)[d[@"tex_dtype"] unsignedIntegerValue];
        b->_texDepth = [d[@"tex_depth"] boolValue];
        b->_arrLen = [d[@"arr_len"] unsignedIntegerValue];
        b->_tgAlign = [d[@"tg_align"] unsignedIntegerValue];
        b->_tgSize = [d[@"tg_size"] unsignedIntegerValue];
        [out addObject:b];
    }
    return out;
}

@interface AGXProxyComputeReflection : MTLComputePipelineReflection {
@public
    NSArray<id<MTLBinding>> *_bindings;
    NSDictionary *_perfStats;
    NSData *_pluginReturnData;
    uint64_t _usageFlags;
}
@end
@implementation AGXProxyComputeReflection
- (NSArray<id<MTLBinding>> *)bindings { return _bindings ?: @[]; }
- (NSArray *)arguments { return _bindings ?: @[]; }
- (NSArray *)builtInArguments { return @[]; }
- (NSDictionary *)performanceStatistics { return _perfStats ?: @{}; }
- (NSData *)pluginReturnData { return _pluginReturnData; }
- (uint64_t)usageFlags { return _usageFlags; }
- (NSArray *)constantSamplerDescriptors { return nil; }
- (NSArray *)constantSamplerUniqueIdentifiers { return nil; }
- (NSDictionary *)computeResourceBindingIndexRemappingTable { return nil; }
- (uint32_t)traceBufferIndex { return 0; }
@end

@interface AGXProxyRenderReflection : MTLRenderPipelineReflection {
@public
    NSArray<id<MTLBinding>> *_vBindings;
    NSArray<id<MTLBinding>> *_fBindings;
    NSDictionary *_perfStats;
    NSData *_vPluginRet;
    NSData *_fPluginRet;
    uint64_t _usageFlags;
}
@end
@implementation AGXProxyRenderReflection
- (NSArray<id<MTLBinding>> *)vertexBindings { return _vBindings ?: @[]; }
- (NSArray<id<MTLBinding>> *)fragmentBindings { return _fBindings ?: @[]; }
- (NSArray *)vertexArguments { return _vBindings ?: @[]; }
- (NSArray *)fragmentArguments { return _fBindings ?: @[]; }
- (NSArray *)vertexBuiltInArguments { return @[]; }
- (NSArray *)fragmentBuiltInArguments { return @[]; }
- (NSArray<id<MTLBinding>> *)tileBindings { return @[]; }
- (NSArray *)tileArguments { return @[]; }
- (NSArray *)objectBindings { return @[]; }
- (NSArray *)objectArguments { return @[]; }
- (NSArray *)meshBindings { return @[]; }
- (NSArray *)meshArguments { return @[]; }
- (NSDictionary *)performanceStatistics { return _perfStats ?: @{}; }
- (NSData *)vertexPluginReturnData { return _vPluginRet; }
- (NSData *)fragmentPluginReturnData { return _fPluginRet; }
- (NSData *)objectPluginReturnData { return nil; }
- (NSData *)meshPluginReturnData { return nil; }
- (uint64_t)usageFlags { return _usageFlags; }
- (NSArray *)constantSamplerDescriptors { return nil; }
- (NSArray *)constantSamplerUniqueIdentifiers { return nil; }
- (NSDictionary *)vertexResourceBindingIndexRemappingTable { return nil; }
- (NSDictionary *)fragmentResourceBindingIndexRemappingTable { return nil; }
- (NSArray *)postVertexDumpOutputs { return nil; }
- (NSUInteger)postVertexDumpStride { return 0; }
- (id)imageBlockDataReturn { return nil; }
- (uint32_t)traceBufferIndex { return 0; }
@end

@interface AGXProxyDynamicLibrary : _MTLObjectWithLabel <MTLDynamicLibrary, AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
    NSString *_installName;
}
@end
@implementation AGXProxyDynamicLibrary
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (NSString *)installName { return _installName ?: @""; }
- (BOOL)serializeToURL:(NSURL *)url error:(NSError **)error {
    (void)url;
    if (error) *error = proxyError(MTLDynamicLibraryErrorInvalidFile, "serializeToURL unsupported");
    return NO;
}
- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

@interface AGXProxyBinaryArchive : _MTLObjectWithLabel <MTLBinaryArchive, AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
}
@end
@implementation AGXProxyBinaryArchive
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (BOOL)addComputePipelineFunctionsWithDescriptor:(MTLComputePipelineDescriptor *)descriptor error:(NSError **)error {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_BINARY_ARCHIVE_ADD);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "kind", 1);
    xpc_dictionary_set_uint64(req, "fn", remoteIdOf(descriptor.computeFunction));
    xpc_object_t rep = [_device sendSync:req];
    BOOL ok = rep && xpc_dictionary_get_bool(rep, "ok");
    if (!ok && error) *error = proxyError(MTLBinaryArchiveErrorCompilationFailure, rep ? xpc_dictionary_get_string(rep, "err") : NULL);
    return ok;
}
- (BOOL)addRenderPipelineFunctionsWithDescriptor:(MTLRenderPipelineDescriptor *)d error:(NSError **)error {
    AgxRenderPSODescWire w;
    memset(&w, 0, sizeof(w));
    w.vertex_fn_id = remoteIdOf(d.vertexFunction);
    w.fragment_fn_id = remoteIdOf(d.fragmentFunction);
    w.depth_format = (uint64_t)d.depthAttachmentPixelFormat;
    w.stencil_format = (uint64_t)d.stencilAttachmentPixelFormat;
    for (int i = 0; i < 8; i++) w.color[i].pixel_format = (uint64_t)d.colorAttachments[i].pixelFormat;
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_BINARY_ARCHIVE_ADD);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "kind", 2);
    xpc_dictionary_set_data(req, "desc", &w, sizeof(w));
    xpc_object_t rep = [_device sendSync:req];
    BOOL ok = rep && xpc_dictionary_get_bool(rep, "ok");
    if (!ok && error) *error = proxyError(MTLBinaryArchiveErrorCompilationFailure, rep ? xpc_dictionary_get_string(rep, "err") : NULL);
    return ok;
}
- (BOOL)addTileRenderPipelineFunctionsWithDescriptor:(MTLTileRenderPipelineDescriptor *)d error:(NSError **)error {
    (void)d; (void)error; return YES;
}
- (BOOL)addMeshRenderPipelineFunctionsWithDescriptor:(MTLMeshRenderPipelineDescriptor *)d error:(NSError **)error {
    (void)d; (void)error; return YES;
}
- (BOOL)addFunctionWithDescriptor:(MTLFunctionDescriptor *)d library:(id<MTLLibrary>)l error:(NSError **)error {
    (void)d; (void)l; (void)error; return YES;
}
- (BOOL)addLibraryWithDescriptor:(MTLStitchedLibraryDescriptor *)d error:(NSError **)error {
    (void)d; (void)error; return YES;
}
- (BOOL)serializeToURL:(NSURL *)url error:(NSError **)error {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_BINARY_ARCHIVE_SERIAL);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_string(req, "path", [url.path UTF8String] ?: "");
    xpc_object_t rep = [_device sendSync:req];
    BOOL ok = rep && xpc_dictionary_get_bool(rep, "ok");
    if (!ok && error) *error = proxyError(MTLBinaryArchiveErrorInvalidFile, rep ? xpc_dictionary_get_string(rep, "err") : NULL);
    return ok;
}
- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

@interface AGXProxyArgumentEncoder : _MTLObjectWithLabel <MTLArgumentEncoder, AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
    NSUInteger _encodedLength;
    NSUInteger _alignment;
    AGXProxyBuffer *_targetBuf;
    NSUInteger _targetOff;
}
@end
@implementation AGXProxyArgumentEncoder
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (NSUInteger)encodedLength { return _encodedLength; }
- (NSUInteger)alignment { return _alignment ? _alignment : 8; }
- (void)setArgumentBuffer:(id<MTLBuffer>)buf offset:(NSUInteger)offset {
    _targetBuf = (AGXProxyBuffer *)buf;
    _targetOff = offset;
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_ARG_ENCODER_ENCODE);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "sub", 0);
    xpc_dictionary_set_uint64(req, "buf", remoteIdOf(buf));
    xpc_dictionary_set_uint64(req, "off", offset);
    [_device sendSync:req];
}
- (void)setArgumentBuffer:(id<MTLBuffer>)buf startOffset:(NSUInteger)startOffset arrayElement:(NSUInteger)el {
    [self setArgumentBuffer:buf offset:startOffset + el * _encodedLength];
}
- (void)setBuffer:(id<MTLBuffer>)buf offset:(NSUInteger)offset atIndex:(NSUInteger)idx {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_ARG_ENCODER_ENCODE);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "sub", 1);
    xpc_dictionary_set_uint64(req, "buf", remoteIdOf(buf));
    xpc_dictionary_set_uint64(req, "off", offset);
    xpc_dictionary_set_uint64(req, "idx", idx);
    [_device sendSync:req];
}
- (void)setBuffers:(const id<MTLBuffer> __nullable [__nonnull])bufs offsets:(const NSUInteger [__nonnull])offs withRange:(NSRange)r {
    for (NSUInteger i = 0; i < r.length; i++) [self setBuffer:bufs[i] offset:offs[i] atIndex:r.location + i];
}
- (void)setTexture:(id<MTLTexture>)tex atIndex:(NSUInteger)idx {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_ARG_ENCODER_ENCODE);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "sub", 2);
    xpc_dictionary_set_uint64(req, "tex", remoteIdOf(tex));
    xpc_dictionary_set_uint64(req, "idx", idx);
    [_device sendSync:req];
}
- (void)setTextures:(const id<MTLTexture> __nullable [__nonnull])ts withRange:(NSRange)r {
    for (NSUInteger i = 0; i < r.length; i++) [self setTexture:ts[i] atIndex:r.location + i];
}
- (void)setSamplerState:(id<MTLSamplerState>)s atIndex:(NSUInteger)idx {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_ARG_ENCODER_ENCODE);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "sub", 3);
    xpc_dictionary_set_uint64(req, "samp", remoteIdOf(s));
    xpc_dictionary_set_uint64(req, "idx", idx);
    [_device sendSync:req];
}
- (void)setSamplerStates:(const id<MTLSamplerState> __nullable [__nonnull])ss withRange:(NSRange)r {
    for (NSUInteger i = 0; i < r.length; i++) [self setSamplerState:ss[i] atIndex:r.location + i];
}
- (void)setRenderPipelineState:(id<MTLRenderPipelineState>)p atIndex:(NSUInteger)idx {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_ARG_ENCODER_ENCODE);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "sub", 5);
    xpc_dictionary_set_uint64(req, "pso", remoteIdOf(p));
    xpc_dictionary_set_uint64(req, "idx", idx);
    [_device sendSync:req];
}
- (void)setRenderPipelineStates:(const id<MTLRenderPipelineState> __nullable [__nonnull])ps withRange:(NSRange)r {
    for (NSUInteger i = 0; i < r.length; i++) [self setRenderPipelineState:ps[i] atIndex:r.location + i];
}
- (void)setComputePipelineState:(id<MTLComputePipelineState>)p atIndex:(NSUInteger)idx {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_ARG_ENCODER_ENCODE);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "sub", 6);
    xpc_dictionary_set_uint64(req, "pso", remoteIdOf(p));
    xpc_dictionary_set_uint64(req, "idx", idx);
    [_device sendSync:req];
}
- (void)setComputePipelineStates:(const id<MTLComputePipelineState> __nullable [__nonnull])ps withRange:(NSRange)r {
    for (NSUInteger i = 0; i < r.length; i++) [self setComputePipelineState:ps[i] atIndex:r.location + i];
}
- (void *)constantDataAtIndex:(NSUInteger)idx {
    if (_targetBuf && _targetBuf.contents && (_targetOff + idx * 8) < _targetBuf->_length) {
        return (uint8_t *)_targetBuf.contents + _targetOff + idx * 8;
    }
    return NULL;
}
- (void)setIndirectCommandBuffer:(id<MTLIndirectCommandBuffer>)icb atIndex:(NSUInteger)idx { (void)icb; (void)idx; }
- (void)setIndirectCommandBuffers:(const id<MTLIndirectCommandBuffer> __nullable [__nonnull])icbs withRange:(NSRange)r { (void)icbs; (void)r; }
- (void)setAccelerationStructure:(id<MTLAccelerationStructure>)as atIndex:(NSUInteger)idx { (void)as; (void)idx; }
- (void)setVisibleFunctionTable:(id<MTLVisibleFunctionTable>)v atIndex:(NSUInteger)idx { (void)v; (void)idx; }
- (void)setVisibleFunctionTables:(const id<MTLVisibleFunctionTable> __nullable [__nonnull])vs withRange:(NSRange)r { (void)vs; (void)r; }
- (void)setIntersectionFunctionTable:(id<MTLIntersectionFunctionTable>)t atIndex:(NSUInteger)idx { (void)t; (void)idx; }
- (void)setIntersectionFunctionTables:(const id<MTLIntersectionFunctionTable> __nullable [__nonnull])ts withRange:(NSRange)r { (void)ts; (void)r; }
- (void)setDepthStencilState:(id<MTLDepthStencilState>)ds atIndex:(NSUInteger)idx { (void)ds; (void)idx; }
- (void)setDepthStencilStates:(const id<MTLDepthStencilState> __nullable [__nonnull])dss withRange:(NSRange)r { (void)dss; (void)r; }
- (id<MTLArgumentEncoder>)newArgumentEncoderForBufferAtIndex:(NSUInteger)idx { (void)idx; return nil; }
- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

/* ============================================================================
 * Library / Function / Pipeline States
 * ============================================================================ */

@interface AGXProxyFunction : _MTLFunction <AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
    NSString *_name;
    MTLFunctionType _functionType;
    MTLPatchType _patchType;
    NSInteger _patchControlPointCount;
    NSArray<MTLVertexAttribute *> *_vertexAttributes;
    NSArray<MTLAttribute *> *_stageInputAttributes;
    NSDictionary<NSString *, MTLFunctionConstant *> *_functionConstants;
    uint8_t _bitCodeHash[32];
    NSData *_pluginData;
    uint8_t _bitcodeType;
}
@end
@implementation AGXProxyFunction
+ (void)load { addProto(self, "MTLFunction"); addProto(self, "MTLFunctionSPI"); }
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (NSString *)name { return _name; }
- (MTLFunctionType)functionType { return _functionType; }
- (MTLPatchType)patchType { return _patchType; }
- (NSInteger)patchControlPointCount { return _patchControlPointCount; }
- (NSArray<MTLVertexAttribute *> *)vertexAttributes { return _vertexAttributes ?: @[]; }
- (NSArray<MTLAttribute *> *)stageInputAttributes { return _stageInputAttributes ?: @[]; }
- (NSDictionary<NSString *, MTLFunctionConstant *> *)functionConstantsDictionary { return _functionConstants ?: @{}; }
- (MTLFunctionOptions)options { return MTLFunctionOptionNone; }
- (NSData *)pluginData { return _pluginData; }
- (void)setPluginData:(NSData *)pd { _pluginData = [pd copy]; }
- (uint8_t)bitcodeType { return _bitcodeType; }
- (void)setBitcodeType:(uint8_t)bt { _bitcodeType = bt; }
- (id<MTLFunction>)newFunctionWithPluginData:(id)pluginData bitcodeType:(uint8_t)bitcodeType {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_FUNCTION_PLUGIN_DATA);
    xpc_dictionary_set_uint64(req, "parent", _remoteId);
    xpc_dictionary_set_uint64(req, "bt", bitcodeType);
    NSData *pdCopy = nil;
    if ([pluginData isKindOfClass:[NSData class]]) {
        NSData *nd = (NSData *)pluginData;
        pdCopy = [nd copy];
        if (nd.length > 0) xpc_dictionary_set_data(req, "plugin_data", nd.bytes, nd.length);
    } else if (pluginData) {
        const void *buf = NULL;
        size_t sz = 0;
        dispatch_data_t contig = dispatch_data_create_map((dispatch_data_t)pluginData, &buf, &sz);
        if (buf && sz > 0) {
            pdCopy = [NSData dataWithBytes:buf length:sz];
            xpc_dictionary_set_data(req, "plugin_data", buf, sz);
        }
        (void)contig;
    }
    xpc_object_t rep = [_device sendSync:req];
    uint64_t fid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!fid) return nil;
    AGXProxyFunction *fn = [[AGXProxyFunction alloc] init];
    fn->_device = _device;
    fn->_remoteId = fid;
    fn->_name = [_name copy];
    fn->_functionType = (MTLFunctionType)xpc_dictionary_get_uint64(rep, "fn_type");
    fn->_patchType = (MTLPatchType)xpc_dictionary_get_uint64(rep, "patch_type");
    fn->_patchControlPointCount = (NSInteger)xpc_dictionary_get_int64(rep, "patch_cp");
    fn->_vertexAttributes = _vertexAttributes;
    fn->_stageInputAttributes = _stageInputAttributes;
    fn->_functionConstants = _functionConstants;
    fn->_pluginData = pdCopy;
    fn->_bitcodeType = bitcodeType;
    return (id<MTLFunction>)fn;
}
- (id<MTLArgumentEncoder>)newArgumentEncoderWithBufferIndex:(NSUInteger)bufferIndex {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_ARG_ENCODER);
    xpc_dictionary_set_uint64(req, "fn", _remoteId);
    xpc_dictionary_set_uint64(req, "buf_idx", bufferIndex);
    xpc_object_t rep = [_device sendSync:req];
    uint64_t eid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!eid) return nil;
    AGXProxyArgumentEncoder *enc = [[AGXProxyArgumentEncoder alloc] init];
    enc->_device = _device;
    enc->_remoteId = eid;
    enc->_encodedLength = (NSUInteger)xpc_dictionary_get_uint64(rep, "enc_len");
    enc->_alignment = (NSUInteger)xpc_dictionary_get_uint64(rep, "align");
    return enc;
}
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
- (id<MTLArgumentEncoder>)newArgumentEncoderWithBufferIndex:(NSUInteger)bufferIndex reflection:(MTLAutoreleasedArgument *)reflection {
    if (reflection) *reflection = nil;
    return [self newArgumentEncoderWithBufferIndex:bufferIndex];
}
#pragma clang diagnostic pop
- (const void *)bitCodeHash {
    uint64_t *h = (uint64_t *)_bitCodeHash;
    if (h[0] == 0 && h[1] == 0) {
        h[0] = _remoteId ^ 0x517cc1b727220a95ULL;
        h[1] = (uint64_t)[_name hash];
        h[2] = (uint64_t)_functionType;
        h[3] = 0x41475850524f5859ULL;
    }
    return _bitCodeHash;
}
- (NSData *)bitcodeData { return nil; }
- (NSString *)unpackedFilePath { return nil; }
- (NSInteger)lineNumber { return 0; }
- (NSString *)filePath { return nil; }
- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

@interface AGXProxyLibrary : _MTLLibrary <AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
    NSArray<NSString *> *_functionNames;
}
@end
@implementation AGXProxyLibrary
+ (void)load { addProto(self, "MTLLibrary"); addProto(self, "MTLLibrarySPI"); }
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (NSArray<NSString *> *)functionNames { return _functionNames ?: @[]; }
- (NSArray<NSString *> *)externFunctionNames { return _functionNames ?: @[]; }
- (NSString *)overrideTriple { return nil; }
- (void)setOverrideTriple:(NSString *)t { (void)t; }
- (MTLLibraryType)type { return MTLLibraryTypeExecutable; }
- (NSString *)installName { return nil; }

- (id<MTLFunction>)newFunctionWithName:(NSString *)functionName {
    return [self newFunctionWithName:functionName constantValues:nil error:nil];
}

- (id<MTLFunction>)newFunctionWithName:(NSString *)name
                        constantValues:(MTLFunctionConstantValues *)constantValues
                                 error:(NSError **)error {
    if (!name || !_remoteId) return nil;
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_FUNCTION);
    xpc_dictionary_set_uint64(req, "lib", _remoteId);
    xpc_dictionary_set_string(req, "name", [name UTF8String]);
    NSData *cdata = serializeFunctionConstantValues(constantValues);
    if (cdata.length > 0) {
        xpc_dictionary_set_data(req, "consts", cdata.bytes, cdata.length);
    }
    xpc_object_t rep = [_device sendSync:req];
    uint64_t fid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!fid) {
        if (error) {
            const char *es = rep ? xpc_dictionary_get_string(rep, "err") : NULL;
            NSInteger ec = rep ? (NSInteger)xpc_dictionary_get_int64(rep, "err_code") : MTLLibraryErrorFunctionNotFound;
            *error = proxyError(ec, es ?: "Function not found");
        }
        return nil;
    }
    AGXProxyFunction *fn = [[AGXProxyFunction alloc] init];
    fn->_device = _device;
    fn->_remoteId = fid;
    fn->_name = [name copy];
    fn->_functionType = (MTLFunctionType)xpc_dictionary_get_uint64(rep, "fn_type");
    fn->_patchType = (MTLPatchType)xpc_dictionary_get_uint64(rep, "patch_type");
    fn->_patchControlPointCount = (NSInteger)xpc_dictionary_get_int64(rep, "patch_cp");
    size_t mlen = 0;
    const void *mb = xpc_dictionary_get_data(rep, "meta", &mlen);
    if (mb && mlen > 0) {
        NSDictionary *meta = [NSPropertyListSerialization propertyListWithData:[NSData dataWithBytes:mb length:mlen]
                                                                       options:0 format:NULL error:nil];
        if ([meta isKindOfClass:[NSDictionary class]]) {
            NSMutableArray *vas = [NSMutableArray array];
            for (NSDictionary *d in meta[@"va"]) {
                AGXProxyVertexAttribute *va = [[AGXProxyVertexAttribute alloc] init];
                va->_name = d[@"name"] ?: @""; va->_idx = [d[@"idx"] unsignedIntegerValue];
                va->_type = (MTLDataType)[d[@"type"] unsignedIntegerValue];
                va->_active = [d[@"active"] boolValue]; va->_patch = [d[@"patch"] boolValue];
                va->_patchCP = [d[@"patch_cp"] boolValue];
                [vas addObject:va];
            }
            fn->_vertexAttributes = vas;
            NSMutableArray *sia = [NSMutableArray array];
            for (NSDictionary *d in meta[@"sia"]) {
                AGXProxyAttribute *a = [[AGXProxyAttribute alloc] init];
                a->_name = d[@"name"] ?: @""; a->_idx = [d[@"idx"] unsignedIntegerValue];
                a->_type = (MTLDataType)[d[@"type"] unsignedIntegerValue];
                a->_active = [d[@"active"] boolValue]; a->_patch = [d[@"patch"] boolValue];
                a->_patchCP = [d[@"patch_cp"] boolValue];
                [sia addObject:a];
            }
            fn->_stageInputAttributes = sia;
            NSMutableDictionary *fcs = [NSMutableDictionary dictionary];
            [meta[@"fcs"] enumerateKeysAndObjectsUsingBlock:^(NSString *k, NSDictionary *d, BOOL *stop) {
                (void)stop;
                AGXProxyFunctionConstant *fc = [[AGXProxyFunctionConstant alloc] init];
                fc->_name = d[@"name"] ?: k; fc->_type = (MTLDataType)[d[@"type"] unsignedIntegerValue];
                fc->_idx = [d[@"idx"] unsignedIntegerValue]; fc->_req = [d[@"req"] boolValue];
                fcs[k] = fc;
            }];
            fn->_functionConstants = fcs;
        }
    }
    return (id<MTLFunction>)fn;
}

- (void)newFunctionWithName:(NSString *)name
             constantValues:(MTLFunctionConstantValues *)constantValues
          completionHandler:(void (^)(id<MTLFunction>, NSError *))completionHandler {
    NSError *err = nil;
    id<MTLFunction> fn = [self newFunctionWithName:name constantValues:constantValues error:&err];
    if (completionHandler) completionHandler(fn, err);
}

- (id<MTLFunction>)newFunctionWithDescriptor:(MTLFunctionDescriptor *)descriptor error:(NSError **)error {
    return [self newFunctionWithName:descriptor.name constantValues:descriptor.constantValues error:error];
}

- (void)newFunctionWithDescriptor:(MTLFunctionDescriptor *)descriptor
                completionHandler:(void (^)(id<MTLFunction>, NSError *))completionHandler {
    NSError *err = nil;
    id<MTLFunction> fn = [self newFunctionWithDescriptor:descriptor error:&err];
    if (completionHandler) completionHandler(fn, err);
}

- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

@interface AGXProxyComputePipelineState : _MTLComputePipelineState <AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
    NSUInteger _maxTPTG;
    NSUInteger _tew;
    NSUInteger _staticTGMem;
}
@end
@implementation AGXProxyComputePipelineState
+ (void)load { addProto(self, "MTLComputePipelineState"); addProto(self, "MTLComputePipelineStateSPI"); }
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (NSUInteger)maxTotalThreadsPerThreadgroup { return _maxTPTG ? _maxTPTG : 1024; }
- (NSUInteger)threadExecutionWidth { return _tew ? _tew : 32; }
- (NSUInteger)staticThreadgroupMemoryLength { return _staticTGMem; }
- (BOOL)supportIndirectCommandBuffers { return NO; }
- (NSUInteger)imageblockMemoryLengthForDimensions:(MTLSize)dims { (void)dims; return 0; }
- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

@interface AGXProxyRenderPipelineState : _MTLRenderPipelineState <AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
    NSUInteger _maxTPTG;
}
@end
@implementation AGXProxyRenderPipelineState
+ (void)load { addProto(self, "MTLRenderPipelineState"); addProto(self, "MTLRenderPipelineStateSPI"); }
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (NSUInteger)maxTotalThreadsPerThreadgroup { return _maxTPTG ? _maxTPTG : 1024; }
- (BOOL)threadgroupSizeMatchesTileSize { return NO; }
- (NSUInteger)imageblockSampleLength { return 0; }
- (BOOL)supportIndirectCommandBuffers { return NO; }
- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

/* ============================================================================
 * Command Stream Writer & Command Encoders / Command Buffer / Command Queue
 * ============================================================================ */

static inline void wr_bytes(NSMutableData *d, const void *p, size_t n) { [d appendBytes:p length:n]; }
static inline void wr_u8(NSMutableData *d, uint8_t v)   { [d appendBytes:&v length:1]; }
static inline void wr_u32(NSMutableData *d, uint32_t v) { [d appendBytes:&v length:4]; }
static inline void wr_i32(NSMutableData *d, int32_t v)  { [d appendBytes:&v length:4]; }
static inline void wr_u64(NSMutableData *d, uint64_t v) { [d appendBytes:&v length:8]; }
static inline void wr_f32(NSMutableData *d, float v)    { [d appendBytes:&v length:4]; }

@interface AGXProxyCommandBuffer : _MTLCommandBuffer {
@public
    AGXProxyCommandQueue *_queue;
    AGXProxyDevice *_device;
    NSMutableData *_stream;
    NSMutableArray *_retained;
    NSMutableArray<id<MTLDrawable>> *_drawables;
    NSMutableArray<MTLCommandBufferHandler> *_scheduledHandlers;
    NSMutableArray<MTLCommandBufferHandler> *_completedHandlers;
    dispatch_semaphore_t _doneSem;
    os_unfair_lock _lock;
    MTLCommandBufferStatus _status;
    NSError *_error;
    CFTimeInterval _gpuStart, _gpuEnd, _kernStart, _kernEnd;
    BOOL _committed;
    BOOL _completed;
}
- (void)retainObject:(id)obj;
- (id<MTLRenderCommandEncoder>)renderCommandEncoderWithDescriptor:(MTLRenderPassDescriptor *)rpd;
@end

@interface AGXProxyRenderCommandEncoder : _MTLCommandEncoder {
@public
    AGXProxyCommandBuffer *_cb;
    BOOL _ended;
}
@end

@implementation AGXProxyRenderCommandEncoder
+ (void)load { addProto(self, "MTLRenderCommandEncoder"); addProto(self, "MTLRenderCommandEncoderSPI"); }
- (id<MTLDevice>)device { return (id<MTLDevice>)_cb->_device; }
- (void)endEncoding {
    if (!_ended) {
        _ended = YES;
        wr_u8(_cb->_stream, AGX_CMD_END_ENCODING);
    }
}
- (void)insertDebugSignpost:(NSString *)s { (void)s; }
- (void)pushDebugGroup:(NSString *)s { (void)s; }
- (void)popDebugGroup {}

- (void)setRenderPipelineState:(id<MTLRenderPipelineState>)pso {
    [_cb retainObject:pso];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_PSO);
    wr_u64(_cb->_stream, remoteIdOf(pso));
}
- (void)setDepthStencilState:(id<MTLDepthStencilState>)ds {
    [_cb retainObject:ds];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_DS);
    wr_u64(_cb->_stream, remoteIdOf(ds));
}
- (void)setViewport:(MTLViewport)vp {
    [self setViewports:&vp count:1];
}
- (void)setViewports:(const MTLViewport *)vps count:(NSUInteger)count {
    if (!vps || count == 0) return;
    if (count > 16) count = 16;
    wr_u8(_cb->_stream, AGX_CMD_R_SET_VIEWPORT);
    wr_u32(_cb->_stream, (uint32_t)count);
    for (NSUInteger i = 0; i < count; i++) {
        AgxViewportWire w = { vps[i].originX, vps[i].originY, vps[i].width, vps[i].height, vps[i].znear, vps[i].zfar };
        wr_bytes(_cb->_stream, &w, sizeof(w));
    }
}
- (void)setScissorRect:(MTLScissorRect)sr {
    [self setScissorRects:&sr count:1];
}
- (void)setScissorRects:(const MTLScissorRect *)srs count:(NSUInteger)count {
    if (!srs || count == 0) return;
    if (count > 16) count = 16;
    wr_u8(_cb->_stream, AGX_CMD_R_SET_SCISSOR);
    wr_u32(_cb->_stream, (uint32_t)count);
    for (NSUInteger i = 0; i < count; i++) {
        AgxScissorWire w = { srs[i].x, srs[i].y, srs[i].width, srs[i].height };
        wr_bytes(_cb->_stream, &w, sizeof(w));
    }
}
- (void)setCullMode:(MTLCullMode)m { wr_u8(_cb->_stream, AGX_CMD_R_SET_CULL_MODE); wr_u32(_cb->_stream, (uint32_t)m); }
- (void)setFrontFacingWinding:(MTLWinding)w { wr_u8(_cb->_stream, AGX_CMD_R_SET_FRONT_FACING); wr_u32(_cb->_stream, (uint32_t)w); }
- (void)setDepthClipMode:(MTLDepthClipMode)m { wr_u8(_cb->_stream, AGX_CMD_R_SET_DEPTH_CLIP); wr_u32(_cb->_stream, (uint32_t)m); }
- (void)setDepthBias:(float)b slopeScale:(float)s clamp:(float)c {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_DEPTH_BIAS); wr_f32(_cb->_stream, b); wr_f32(_cb->_stream, s); wr_f32(_cb->_stream, c);
}
- (void)setTriangleFillMode:(MTLTriangleFillMode)m { wr_u8(_cb->_stream, AGX_CMD_R_SET_FILL_MODE); wr_u32(_cb->_stream, (uint32_t)m); }
- (void)setBlendColorRed:(float)r green:(float)g blue:(float)b alpha:(float)a {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_BLEND_COLOR); wr_f32(_cb->_stream, r); wr_f32(_cb->_stream, g); wr_f32(_cb->_stream, b); wr_f32(_cb->_stream, a);
}
- (void)setStencilReferenceValue:(uint32_t)v {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_STENCIL_REF); wr_u32(_cb->_stream, v); wr_u32(_cb->_stream, v);
}
- (void)setStencilFrontReferenceValue:(uint32_t)f backReferenceValue:(uint32_t)b {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_STENCIL_REF); wr_u32(_cb->_stream, f); wr_u32(_cb->_stream, b);
}

- (void)setVertexBuffer:(id<MTLBuffer>)buf offset:(NSUInteger)off atIndex:(NSUInteger)idx {
    [_cb retainObject:buf];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_VERTEX_BUF); wr_u32(_cb->_stream, (uint32_t)idx);
    wr_u64(_cb->_stream, remoteIdOf(buf)); wr_u64(_cb->_stream, off);
}
- (void)setVertexBuffers:(const id<MTLBuffer> *)bufs offsets:(const NSUInteger *)offs withRange:(NSRange)range {
    for (NSUInteger i = 0; i < range.length; i++)
        [self setVertexBuffer:bufs[i] offset:offs[i] atIndex:range.location + i];
}
- (void)setVertexBufferOffset:(NSUInteger)off atIndex:(NSUInteger)idx {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_VERTEX_BUF_OFF); wr_u32(_cb->_stream, (uint32_t)idx); wr_u64(_cb->_stream, off);
}
- (void)setVertexBytes:(const void *)bytes length:(NSUInteger)len atIndex:(NSUInteger)idx {
    if (!bytes || len == 0) return;
    wr_u8(_cb->_stream, AGX_CMD_R_SET_VERTEX_BYTES); wr_u32(_cb->_stream, (uint32_t)idx); wr_u32(_cb->_stream, (uint32_t)len);
    wr_bytes(_cb->_stream, bytes, len);
}
- (void)setVertexTexture:(id<MTLTexture>)tex atIndex:(NSUInteger)idx {
    [_cb retainObject:tex];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_VERTEX_TEX); wr_u32(_cb->_stream, (uint32_t)idx); wr_u64(_cb->_stream, remoteIdOf(tex));
}
- (void)setVertexTextures:(const id<MTLTexture> *)texs withRange:(NSRange)range {
    for (NSUInteger i = 0; i < range.length; i++) [self setVertexTexture:texs[i] atIndex:range.location + i];
}
- (void)setVertexSamplerState:(id<MTLSamplerState>)s atIndex:(NSUInteger)idx {
    [_cb retainObject:s];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_VERTEX_SAMP); wr_u32(_cb->_stream, (uint32_t)idx); wr_u64(_cb->_stream, remoteIdOf(s));
}
- (void)setVertexSamplerStates:(const id<MTLSamplerState> *)ss withRange:(NSRange)range {
    for (NSUInteger i = 0; i < range.length; i++) [self setVertexSamplerState:ss[i] atIndex:range.location + i];
}

- (void)setFragmentBuffer:(id<MTLBuffer>)buf offset:(NSUInteger)off atIndex:(NSUInteger)idx {
    [_cb retainObject:buf];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_FRAG_BUF); wr_u32(_cb->_stream, (uint32_t)idx);
    wr_u64(_cb->_stream, remoteIdOf(buf)); wr_u64(_cb->_stream, off);
}
- (void)setFragmentBuffers:(const id<MTLBuffer> *)bufs offsets:(const NSUInteger *)offs withRange:(NSRange)range {
    for (NSUInteger i = 0; i < range.length; i++)
        [self setFragmentBuffer:bufs[i] offset:offs[i] atIndex:range.location + i];
}
- (void)setFragmentBufferOffset:(NSUInteger)off atIndex:(NSUInteger)idx {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_FRAG_BUF_OFF); wr_u32(_cb->_stream, (uint32_t)idx); wr_u64(_cb->_stream, off);
}
- (void)setFragmentBytes:(const void *)bytes length:(NSUInteger)len atIndex:(NSUInteger)idx {
    if (!bytes || len == 0) return;
    wr_u8(_cb->_stream, AGX_CMD_R_SET_FRAG_BYTES); wr_u32(_cb->_stream, (uint32_t)idx); wr_u32(_cb->_stream, (uint32_t)len);
    wr_bytes(_cb->_stream, bytes, len);
}
- (void)setFragmentTexture:(id<MTLTexture>)tex atIndex:(NSUInteger)idx {
    [_cb retainObject:tex];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_FRAG_TEX); wr_u32(_cb->_stream, (uint32_t)idx); wr_u64(_cb->_stream, remoteIdOf(tex));
}
- (void)setFragmentTextures:(const id<MTLTexture> *)texs withRange:(NSRange)range {
    for (NSUInteger i = 0; i < range.length; i++) [self setFragmentTexture:texs[i] atIndex:range.location + i];
}
- (void)setFragmentSamplerState:(id<MTLSamplerState>)s atIndex:(NSUInteger)idx {
    [_cb retainObject:s];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_FRAG_SAMP); wr_u32(_cb->_stream, (uint32_t)idx); wr_u64(_cb->_stream, remoteIdOf(s));
}
- (void)setFragmentSamplerStates:(const id<MTLSamplerState> *)ss withRange:(NSRange)range {
    for (NSUInteger i = 0; i < range.length; i++) [self setFragmentSamplerState:ss[i] atIndex:range.location + i];
}

- (void)drawPrimitives:(MTLPrimitiveType)pt vertexStart:(NSUInteger)vs vertexCount:(NSUInteger)vc {
    [self drawPrimitives:pt vertexStart:vs vertexCount:vc instanceCount:1 baseInstance:0];
}
- (void)drawPrimitives:(MTLPrimitiveType)pt vertexStart:(NSUInteger)vs vertexCount:(NSUInteger)vc instanceCount:(NSUInteger)ic {
    [self drawPrimitives:pt vertexStart:vs vertexCount:vc instanceCount:ic baseInstance:0];
}
- (void)drawPrimitives:(MTLPrimitiveType)pt vertexStart:(NSUInteger)vs vertexCount:(NSUInteger)vc
         instanceCount:(NSUInteger)ic baseInstance:(NSUInteger)bi {
    wr_u8(_cb->_stream, AGX_CMD_R_DRAW_PRIMITIVES);
    wr_u32(_cb->_stream, (uint32_t)pt); wr_u32(_cb->_stream, (uint32_t)vs);
    wr_u32(_cb->_stream, (uint32_t)vc); wr_u32(_cb->_stream, (uint32_t)ic); wr_u32(_cb->_stream, (uint32_t)bi);
}
- (void)drawIndexedPrimitives:(MTLPrimitiveType)pt indexCount:(NSUInteger)ic indexType:(MTLIndexType)it
                  indexBuffer:(id<MTLBuffer>)ib indexBufferOffset:(NSUInteger)io {
    [self drawIndexedPrimitives:pt indexCount:ic indexType:it indexBuffer:ib indexBufferOffset:io instanceCount:1 baseVertex:0 baseInstance:0];
}
- (void)drawIndexedPrimitives:(MTLPrimitiveType)pt indexCount:(NSUInteger)ic indexType:(MTLIndexType)it
                  indexBuffer:(id<MTLBuffer>)ib indexBufferOffset:(NSUInteger)io instanceCount:(NSUInteger)instc {
    [self drawIndexedPrimitives:pt indexCount:ic indexType:it indexBuffer:ib indexBufferOffset:io instanceCount:instc baseVertex:0 baseInstance:0];
}
- (void)drawIndexedPrimitives:(MTLPrimitiveType)pt indexCount:(NSUInteger)ic indexType:(MTLIndexType)it
                  indexBuffer:(id<MTLBuffer>)ib indexBufferOffset:(NSUInteger)io
                instanceCount:(NSUInteger)instc baseVertex:(NSInteger)bv baseInstance:(NSUInteger)bi {
    [_cb retainObject:ib];
    wr_u8(_cb->_stream, AGX_CMD_R_DRAW_INDEXED);
    wr_u32(_cb->_stream, (uint32_t)pt); wr_u32(_cb->_stream, (uint32_t)ic); wr_u32(_cb->_stream, (uint32_t)it);
    wr_u64(_cb->_stream, remoteIdOf(ib)); wr_u64(_cb->_stream, io);
    wr_u32(_cb->_stream, (uint32_t)instc); wr_i32(_cb->_stream, (int32_t)bv); wr_u32(_cb->_stream, (uint32_t)bi);
}
- (void)drawPrimitives:(MTLPrimitiveType)pt indirectBuffer:(id<MTLBuffer>)buf indirectBufferOffset:(NSUInteger)off {
    [_cb retainObject:buf];
    wr_u8(_cb->_stream, AGX_CMD_R_DRAW_INDIRECT);
    wr_u32(_cb->_stream, (uint32_t)pt); wr_u64(_cb->_stream, remoteIdOf(buf)); wr_u64(_cb->_stream, off);
}
- (void)drawIndexedPrimitives:(MTLPrimitiveType)pt indexType:(MTLIndexType)it
                  indexBuffer:(id<MTLBuffer>)ib indexBufferOffset:(NSUInteger)io
               indirectBuffer:(id<MTLBuffer>)indb indirectBufferOffset:(NSUInteger)indo {
    [_cb retainObject:ib]; [_cb retainObject:indb];
    wr_u8(_cb->_stream, AGX_CMD_R_DRAW_INDEXED_INDIRECT);
    wr_u32(_cb->_stream, (uint32_t)pt); wr_u32(_cb->_stream, (uint32_t)it);
    wr_u64(_cb->_stream, remoteIdOf(ib)); wr_u64(_cb->_stream, io);
    wr_u64(_cb->_stream, remoteIdOf(indb)); wr_u64(_cb->_stream, indo);
}
- (void)updateFence:(id<MTLFence>)f afterStages:(MTLRenderStages)st {
    [_cb retainObject:f];
    wr_u8(_cb->_stream, AGX_CMD_R_UPDATE_FENCE); wr_u64(_cb->_stream, remoteIdOf(f)); wr_u32(_cb->_stream, (uint32_t)st);
}
- (void)waitForFence:(id<MTLFence>)f beforeStages:(MTLRenderStages)st {
    [_cb retainObject:f];
    wr_u8(_cb->_stream, AGX_CMD_R_WAIT_FENCE); wr_u64(_cb->_stream, remoteIdOf(f)); wr_u32(_cb->_stream, (uint32_t)st);
}
- (void)memoryBarrierWithScope:(MTLBarrierScope)sc afterStages:(MTLRenderStages)af beforeStages:(MTLRenderStages)bf {
    wr_u8(_cb->_stream, AGX_CMD_R_MEMORY_BARRIER); wr_u32(_cb->_stream, (uint32_t)sc);
    wr_u32(_cb->_stream, (uint32_t)af); wr_u32(_cb->_stream, (uint32_t)bf);
}
- (void)textureBarrier {
    [self memoryBarrierWithScope:MTLBarrierScopeTextures afterStages:MTLRenderStageFragment beforeStages:MTLRenderStageFragment];
}
- (void)setDepthClipModeSPI:(MTLDepthClipMode)mode {
    [self setDepthClipMode:mode];
}
- (void)setFragmentTexture:(id<MTLTexture>)tex atTextureIndex:(NSUInteger)tidx
              samplerState:(id<MTLSamplerState>)samp atSamplerIndex:(NSUInteger)sidx {
    [self setFragmentTexture:tex atIndex:tidx];
    [self setFragmentSamplerState:samp atIndex:sidx];
}
- (void)useResource:(id<MTLResource>)r usage:(MTLResourceUsage)u {
    [self useResource:r usage:u stages:0];
}
- (void)useResource:(id<MTLResource>)r usage:(MTLResourceUsage)u stages:(MTLRenderStages)st {
    [_cb retainObject:r];
    wr_u8(_cb->_stream, AGX_CMD_R_USE_RESOURCE); wr_u64(_cb->_stream, remoteIdOf(r));
    wr_u32(_cb->_stream, (uint32_t)u); wr_u32(_cb->_stream, (uint32_t)st);
}
- (void)useResources:(const id<MTLResource> *)rs count:(NSUInteger)c usage:(MTLResourceUsage)u {
    for (NSUInteger i = 0; i < c; i++) [self useResource:rs[i] usage:u];
}
- (void)useResources:(const id<MTLResource> *)rs count:(NSUInteger)c usage:(MTLResourceUsage)u stages:(MTLRenderStages)st {
    for (NSUInteger i = 0; i < c; i++) [self useResource:rs[i] usage:u stages:st];
}
- (void)setVisibilityResultMode:(MTLVisibilityResultMode)m offset:(NSUInteger)off {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_VISIBILITY_MODE); wr_u32(_cb->_stream, (uint32_t)m); wr_u64(_cb->_stream, off);
}
- (void)setVertexSamplerState:(id<MTLSamplerState>)s lodMinClamp:(float)lmin lodMaxClamp:(float)lmax atIndex:(NSUInteger)idx {
    [_cb retainObject:s];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_VERTEX_SAMP_LOD); wr_u32(_cb->_stream, (uint32_t)idx);
    wr_u64(_cb->_stream, remoteIdOf(s)); wr_f32(_cb->_stream, lmin); wr_f32(_cb->_stream, lmax);
}
- (void)setVertexSamplerStates:(const id<MTLSamplerState> *)ss lodMinClamps:(const float *)lmins lodMaxClamps:(const float *)lmaxs withRange:(NSRange)r {
    for (NSUInteger i = 0; i < r.length; i++) [self setVertexSamplerState:ss[i] lodMinClamp:lmins[i] lodMaxClamp:lmaxs[i] atIndex:r.location + i];
}
- (void)setFragmentSamplerState:(id<MTLSamplerState>)s lodMinClamp:(float)lmin lodMaxClamp:(float)lmax atIndex:(NSUInteger)idx {
    [_cb retainObject:s];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_FRAG_SAMP_LOD); wr_u32(_cb->_stream, (uint32_t)idx);
    wr_u64(_cb->_stream, remoteIdOf(s)); wr_f32(_cb->_stream, lmin); wr_f32(_cb->_stream, lmax);
}
- (void)setFragmentSamplerStates:(const id<MTLSamplerState> *)ss lodMinClamps:(const float *)lmins lodMaxClamps:(const float *)lmaxs withRange:(NSRange)r {
    for (NSUInteger i = 0; i < r.length; i++) [self setFragmentSamplerState:ss[i] lodMinClamp:lmins[i] lodMaxClamp:lmaxs[i] atIndex:r.location + i];
}
- (void)setColorStoreAction:(MTLStoreAction)act atIndex:(NSUInteger)idx {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_COLOR_STORE); wr_u32(_cb->_stream, (uint32_t)idx); wr_u32(_cb->_stream, (uint32_t)act); wr_u32(_cb->_stream, 0);
}
- (void)setColorStoreActionOptions:(MTLStoreActionOptions)opts atIndex:(NSUInteger)idx {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_COLOR_STORE); wr_u32(_cb->_stream, (uint32_t)idx); wr_u32(_cb->_stream, (uint32_t)MTLStoreActionStore); wr_u32(_cb->_stream, (uint32_t)opts);
}
- (void)setDepthStoreAction:(MTLStoreAction)act {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_DEPTH_STORE); wr_u32(_cb->_stream, (uint32_t)act); wr_u32(_cb->_stream, 0);
}
- (void)setDepthStoreActionOptions:(MTLStoreActionOptions)opts {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_DEPTH_STORE); wr_u32(_cb->_stream, (uint32_t)MTLStoreActionStore); wr_u32(_cb->_stream, (uint32_t)opts);
}
- (void)setStencilStoreAction:(MTLStoreAction)act {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_STENCIL_STORE); wr_u32(_cb->_stream, (uint32_t)act); wr_u32(_cb->_stream, 0);
}
- (void)setStencilStoreActionOptions:(MTLStoreActionOptions)opts {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_STENCIL_STORE); wr_u32(_cb->_stream, (uint32_t)MTLStoreActionStore); wr_u32(_cb->_stream, (uint32_t)opts);
}
- (void)useHeap:(id<MTLHeap>)h { [self useHeap:h stages:0]; }
- (void)useHeap:(id<MTLHeap>)h stages:(MTLRenderStages)st {
    [_cb retainObject:h];
    wr_u8(_cb->_stream, AGX_CMD_R_USE_HEAP); wr_u64(_cb->_stream, remoteIdOf(h)); wr_u32(_cb->_stream, (uint32_t)st);
}
- (void)useHeaps:(const id<MTLHeap> *)hs count:(NSUInteger)c { for (NSUInteger i = 0; i < c; i++) [self useHeap:hs[i]]; }
- (void)useHeaps:(const id<MTLHeap> *)hs count:(NSUInteger)c stages:(MTLRenderStages)st { for (NSUInteger i = 0; i < c; i++) [self useHeap:hs[i] stages:st]; }
- (void)setThreadgroupMemoryLength:(NSUInteger)len offset:(NSUInteger)off atIndex:(NSUInteger)idx {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_TG_MEM); wr_u32(_cb->_stream, (uint32_t)idx); wr_u32(_cb->_stream, (uint32_t)len); wr_u32(_cb->_stream, (uint32_t)off);
}
- (void)dispatchThreadsPerTile:(MTLSize)t {
    wr_u8(_cb->_stream, AGX_CMD_R_DISPATCH_TILE); wr_u64(_cb->_stream, t.width); wr_u64(_cb->_stream, t.height); wr_u64(_cb->_stream, t.depth);
}
- (void)setTileBuffer:(id<MTLBuffer>)b offset:(NSUInteger)off atIndex:(NSUInteger)idx {
    [_cb retainObject:b]; wr_u8(_cb->_stream, AGX_CMD_R_SET_TILE_BUF); wr_u32(_cb->_stream, (uint32_t)idx); wr_u64(_cb->_stream, remoteIdOf(b)); wr_u64(_cb->_stream, off);
}
- (void)setTileBuffers:(const id<MTLBuffer> *)bs offsets:(const NSUInteger *)offs withRange:(NSRange)r {
    for (NSUInteger i = 0; i < r.length; i++) [self setTileBuffer:bs[i] offset:offs[i] atIndex:r.location + i];
}
- (void)setTileBytes:(const void *)bytes length:(NSUInteger)len atIndex:(NSUInteger)idx {
    if (!bytes || !len) return;
    wr_u8(_cb->_stream, AGX_CMD_R_SET_TILE_BYTES); wr_u32(_cb->_stream, (uint32_t)idx); wr_u32(_cb->_stream, (uint32_t)len); wr_bytes(_cb->_stream, bytes, len);
}
- (void)setTileTexture:(id<MTLTexture>)t atIndex:(NSUInteger)idx {
    [_cb retainObject:t]; wr_u8(_cb->_stream, AGX_CMD_R_SET_TILE_TEX); wr_u32(_cb->_stream, (uint32_t)idx); wr_u64(_cb->_stream, remoteIdOf(t));
}
- (void)setTileTextures:(const id<MTLTexture> *)ts withRange:(NSRange)r { for (NSUInteger i = 0; i < r.length; i++) [self setTileTexture:ts[i] atIndex:r.location + i]; }
- (void)setTileSamplerState:(id<MTLSamplerState>)s atIndex:(NSUInteger)idx {
    [_cb retainObject:s]; wr_u8(_cb->_stream, AGX_CMD_R_SET_TILE_SAMP); wr_u32(_cb->_stream, (uint32_t)idx); wr_u64(_cb->_stream, remoteIdOf(s));
}
- (void)setTileSamplerStates:(const id<MTLSamplerState> *)ss withRange:(NSRange)r { for (NSUInteger i = 0; i < r.length; i++) [self setTileSamplerState:ss[i] atIndex:r.location + i]; }
- (void)setTessellationFactorBuffer:(id<MTLBuffer>)b offset:(NSUInteger)off instanceStride:(NSUInteger)st {
    [_cb retainObject:b]; wr_u8(_cb->_stream, AGX_CMD_R_SET_TESS_BUF); wr_u64(_cb->_stream, remoteIdOf(b)); wr_u64(_cb->_stream, off); wr_u32(_cb->_stream, (uint32_t)st);
}
- (void)setTessellationFactorScale:(float)sc { wr_u8(_cb->_stream, AGX_CMD_R_SET_TESS_SCALE); wr_f32(_cb->_stream, sc); }
- (void)drawPatches:(NSUInteger)ncp patchStart:(NSUInteger)ps patchCount:(NSUInteger)pc patchIndexBuffer:(id<MTLBuffer>)pb patchIndexBufferOffset:(NSUInteger)po instanceCount:(NSUInteger)ic baseInstance:(NSUInteger)bi {
    [_cb retainObject:pb];
    wr_u8(_cb->_stream, AGX_CMD_R_DRAW_PATCHES); wr_u32(_cb->_stream, (uint32_t)ncp); wr_u32(_cb->_stream, (uint32_t)ps); wr_u32(_cb->_stream, (uint32_t)pc);
    wr_u64(_cb->_stream, remoteIdOf(pb)); wr_u64(_cb->_stream, po); wr_u32(_cb->_stream, (uint32_t)ic); wr_u32(_cb->_stream, (uint32_t)bi);
}
- (void)drawIndexedPatches:(NSUInteger)ncp patchStart:(NSUInteger)ps patchCount:(NSUInteger)pc patchIndexBuffer:(id<MTLBuffer>)pb patchIndexBufferOffset:(NSUInteger)po controlPointIndexBuffer:(id<MTLBuffer>)cb2 controlPointIndexBufferOffset:(NSUInteger)co2 instanceCount:(NSUInteger)ic baseInstance:(NSUInteger)bi {
    [_cb retainObject:pb]; [_cb retainObject:cb2];
    wr_u8(_cb->_stream, AGX_CMD_R_DRAW_INDEXED_PATCHES); wr_u32(_cb->_stream, (uint32_t)ncp); wr_u32(_cb->_stream, (uint32_t)ps); wr_u32(_cb->_stream, (uint32_t)pc);
    wr_u64(_cb->_stream, remoteIdOf(pb)); wr_u64(_cb->_stream, po); wr_u64(_cb->_stream, remoteIdOf(cb2)); wr_u64(_cb->_stream, co2);
    wr_u32(_cb->_stream, (uint32_t)ic); wr_u32(_cb->_stream, (uint32_t)bi);
}
- (void)setVertexAmplificationCount:(NSUInteger)cnt viewMappings:(const MTLVertexAmplificationViewMapping *)vm {
    if (cnt > 8) cnt = 8;
    wr_u8(_cb->_stream, AGX_CMD_R_SET_VERTEX_AMP); wr_u32(_cb->_stream, (uint32_t)cnt);
    for (NSUInteger i = 0; i < cnt; i++) {
        AgxVertexAmpWire aw = { vm ? vm[i].viewportArrayIndexOffset : 0, vm ? vm[i].renderTargetArrayIndexOffset : 0 };
        wr_bytes(_cb->_stream, &aw, sizeof(aw));
    }
}
/* OpenGL-on-Metal (AppleMetalOpenGLRenderer) MTLRenderCommandEncoderSPI methods */
- (void)setLineWidth:(float)width {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_LINE_WIDTH); wr_f32(_cb->_stream, width);
}
- (void)setPointSize:(float)size {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_POINT_SIZE); wr_f32(_cb->_stream, size);
}
- (void)setProvokingVertexMode:(NSUInteger)mode {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_PROVOKING_VERTEX); wr_u32(_cb->_stream, (uint32_t)mode);
}
- (void)setPrimitiveRestartEnabled:(BOOL)enabled index:(NSUInteger)index {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_PRIM_RESTART); wr_u32(_cb->_stream, enabled ? 1u : 0u); wr_u32(_cb->_stream, (uint32_t)index);
}
- (void)setViewportTransformEnabled:(BOOL)e {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_GL_BOOL_STATE); wr_u32(_cb->_stream, 1u); wr_u32(_cb->_stream, e ? 1u : 0u);
}
- (void)setTwoSideEnabled:(BOOL)e {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_GL_BOOL_STATE); wr_u32(_cb->_stream, 2u); wr_u32(_cb->_stream, e ? 1u : 0u);
}
- (void)setDitherEnabled:(BOOL)e {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_GL_BOOL_STATE); wr_u32(_cb->_stream, 3u); wr_u32(_cb->_stream, e ? 1u : 0u);
}
- (void)setPointCoordYFlipEnabled:(BOOL)e {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_GL_BOOL_STATE); wr_u32(_cb->_stream, 4u); wr_u32(_cb->_stream, e ? 1u : 0u);
}
- (void)setDepthStencilWriteDisabled:(BOOL)e {
    wr_u8(_cb->_stream, AGX_CMD_R_SET_GL_BOOL_STATE); wr_u32(_cb->_stream, 5u); wr_u32(_cb->_stream, e ? 1u : 0u);
}
- (void)setCommandDataCorruptModeSPI:(NSUInteger)m { (void)m; }
- (void)setColorResolveTexture:(id<MTLTexture>)t slice:(NSUInteger)s depthPlane:(NSUInteger)dp level:(NSUInteger)l yInvert:(BOOL)yi atIndex:(NSUInteger)idx {
    [_cb retainObject:t];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_RESOLVE_TEX);
    wr_u32(_cb->_stream, 0u); wr_u32(_cb->_stream, (uint32_t)idx);
    wr_u64(_cb->_stream, remoteIdOf(t)); wr_u64(_cb->_stream, s); wr_u64(_cb->_stream, dp); wr_u64(_cb->_stream, l);
    wr_u32(_cb->_stream, yi ? 1u : 0u);
}
- (void)setColorResolveTexture:(id<MTLTexture>)t slice:(NSUInteger)s depthPlane:(NSUInteger)dp level:(NSUInteger)l atIndex:(NSUInteger)idx {
    [self setColorResolveTexture:t slice:s depthPlane:dp level:l yInvert:NO atIndex:idx];
}
- (void)setDepthResolveTexture:(id<MTLTexture>)t slice:(NSUInteger)s depthPlane:(NSUInteger)dp level:(NSUInteger)l yInvert:(BOOL)yi {
    [_cb retainObject:t];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_RESOLVE_TEX);
    wr_u32(_cb->_stream, 1u); wr_u32(_cb->_stream, 0u);
    wr_u64(_cb->_stream, remoteIdOf(t)); wr_u64(_cb->_stream, s); wr_u64(_cb->_stream, dp); wr_u64(_cb->_stream, l);
    wr_u32(_cb->_stream, yi ? 1u : 0u);
}
- (void)setDepthResolveTexture:(id<MTLTexture>)t slice:(NSUInteger)s depthPlane:(NSUInteger)dp level:(NSUInteger)l {
    [self setDepthResolveTexture:t slice:s depthPlane:dp level:l yInvert:NO];
}
- (void)setStencilResolveTexture:(id<MTLTexture>)t slice:(NSUInteger)s depthPlane:(NSUInteger)dp level:(NSUInteger)l yInvert:(BOOL)yi {
    [_cb retainObject:t];
    wr_u8(_cb->_stream, AGX_CMD_R_SET_RESOLVE_TEX);
    wr_u32(_cb->_stream, 2u); wr_u32(_cb->_stream, 0u);
    wr_u64(_cb->_stream, remoteIdOf(t)); wr_u64(_cb->_stream, s); wr_u64(_cb->_stream, dp); wr_u64(_cb->_stream, l);
    wr_u32(_cb->_stream, yi ? 1u : 0u);
}
- (void)setStencilResolveTexture:(id<MTLTexture>)t slice:(NSUInteger)s depthPlane:(NSUInteger)dp level:(NSUInteger)l {
    [self setStencilResolveTexture:t slice:s depthPlane:dp level:l yInvert:NO];
}
@end

@interface AGXProxyParallelRenderCommandEncoder : _MTLCommandEncoder {
@public
    AGXProxyCommandBuffer *_cb;
    MTLRenderPassDescriptor *_rpd;
    NSMutableArray<AGXProxyCommandBuffer *> *_subCBs;
    os_unfair_lock _lock;
    BOOL _ended;
}
@end
@implementation AGXProxyParallelRenderCommandEncoder
+ (void)load { addProto(self, "MTLParallelRenderCommandEncoder"); }
- (id<MTLDevice>)device { return (id<MTLDevice>)_cb->_device; }
- (id<MTLRenderCommandEncoder>)renderCommandEncoder {
    AGXProxyCommandBuffer *sub = [[AGXProxyCommandBuffer alloc] init];
    sub->_device = _cb->_device;
    sub->_stream = [[NSMutableData alloc] initWithCapacity:512];
    sub->_retained = [[NSMutableArray alloc] init];
    os_unfair_lock_lock(&_lock);
    [_subCBs addObject:sub];
    os_unfair_lock_unlock(&_lock);
    AGXProxyRenderCommandEncoder *enc = [[AGXProxyRenderCommandEncoder alloc] init];
    enc->_cb = sub;
    enc->_ended = NO;
    return (id<MTLRenderCommandEncoder>)enc;
}
- (void)setColorStoreAction:(MTLStoreAction)a atIndex:(NSUInteger)i { _rpd.colorAttachments[i].storeAction = a; }
- (void)setColorStoreActionOptions:(MTLStoreActionOptions)o atIndex:(NSUInteger)i { _rpd.colorAttachments[i].storeActionOptions = o; }
- (void)setDepthStoreAction:(MTLStoreAction)a { _rpd.depthAttachment.storeAction = a; }
- (void)setDepthStoreActionOptions:(MTLStoreActionOptions)o { _rpd.depthAttachment.storeActionOptions = o; }
- (void)setStencilStoreAction:(MTLStoreAction)a { _rpd.stencilAttachment.storeAction = a; }
- (void)setStencilStoreActionOptions:(MTLStoreActionOptions)o { _rpd.stencilAttachment.storeActionOptions = o; }
- (void)endEncoding {
    if (_ended) return;
    _ended = YES;
    id<MTLRenderCommandEncoder> real = [_cb renderCommandEncoderWithDescriptor:_rpd];
    (void)real;
    os_unfair_lock_lock(&_lock);
    for (AGXProxyCommandBuffer *sub in _subCBs) {
        for (id obj in sub->_retained) [_cb retainObject:obj];
        /* Append child commands without their trailing AGX_CMD_END_ENCODING */
        NSUInteger slen = sub->_stream.length;
        const uint8_t *sb = (const uint8_t *)sub->_stream.bytes;
        if (slen > 0 && sb[slen - 1] == AGX_CMD_END_ENCODING) slen--;
        if (slen > 0) [_cb->_stream appendBytes:sb length:slen];
    }
    [_subCBs removeAllObjects];
    os_unfair_lock_unlock(&_lock);
    wr_u8(_cb->_stream, AGX_CMD_END_ENCODING);
}
@end

@interface AGXProxyComputeCommandEncoder : _MTLCommandEncoder {
@public
    AGXProxyCommandBuffer *_cb;
    MTLDispatchType _dispatchType;
    BOOL _ended;
}
@end

@implementation AGXProxyComputeCommandEncoder
+ (void)load { addProto(self, "MTLComputeCommandEncoder"); addProto(self, "MTLComputeCommandEncoderSPI"); }
- (id<MTLDevice>)device { return (id<MTLDevice>)_cb->_device; }
- (MTLDispatchType)dispatchType { return _dispatchType; }
- (void)endEncoding {
    if (!_ended) {
        _ended = YES;
        wr_u8(_cb->_stream, AGX_CMD_END_ENCODING);
    }
}
- (void)insertDebugSignpost:(NSString *)s { (void)s; }
- (void)pushDebugGroup:(NSString *)s { (void)s; }
- (void)popDebugGroup {}

- (void)setComputePipelineState:(id<MTLComputePipelineState>)pso {
    [_cb retainObject:pso];
    wr_u8(_cb->_stream, AGX_CMD_C_SET_PSO); wr_u64(_cb->_stream, remoteIdOf(pso));
}
- (void)setBuffer:(id<MTLBuffer>)buf offset:(NSUInteger)off atIndex:(NSUInteger)idx {
    [_cb retainObject:buf];
    wr_u8(_cb->_stream, AGX_CMD_C_SET_BUF); wr_u32(_cb->_stream, (uint32_t)idx);
    wr_u64(_cb->_stream, remoteIdOf(buf)); wr_u64(_cb->_stream, off);
}
- (void)setBuffers:(const id<MTLBuffer> *)bufs offsets:(const NSUInteger *)offs withRange:(NSRange)range {
    for (NSUInteger i = 0; i < range.length; i++) [self setBuffer:bufs[i] offset:offs[i] atIndex:range.location + i];
}
- (void)setBufferOffset:(NSUInteger)off atIndex:(NSUInteger)idx {
    wr_u8(_cb->_stream, AGX_CMD_C_SET_BUF_OFF); wr_u32(_cb->_stream, (uint32_t)idx); wr_u64(_cb->_stream, off);
}
- (void)setBytes:(const void *)bytes length:(NSUInteger)len atIndex:(NSUInteger)idx {
    if (!bytes || len == 0) return;
    wr_u8(_cb->_stream, AGX_CMD_C_SET_BYTES); wr_u32(_cb->_stream, (uint32_t)idx); wr_u32(_cb->_stream, (uint32_t)len);
    wr_bytes(_cb->_stream, bytes, len);
}
- (void)setTexture:(id<MTLTexture>)tex atIndex:(NSUInteger)idx {
    [_cb retainObject:tex];
    wr_u8(_cb->_stream, AGX_CMD_C_SET_TEX); wr_u32(_cb->_stream, (uint32_t)idx); wr_u64(_cb->_stream, remoteIdOf(tex));
}
- (void)setTextures:(const id<MTLTexture> *)texs withRange:(NSRange)range {
    for (NSUInteger i = 0; i < range.length; i++) [self setTexture:texs[i] atIndex:range.location + i];
}
- (void)setSamplerState:(id<MTLSamplerState>)s atIndex:(NSUInteger)idx {
    [_cb retainObject:s];
    wr_u8(_cb->_stream, AGX_CMD_C_SET_SAMP); wr_u32(_cb->_stream, (uint32_t)idx); wr_u64(_cb->_stream, remoteIdOf(s));
}
- (void)setSamplerStates:(const id<MTLSamplerState> *)ss withRange:(NSRange)range {
    for (NSUInteger i = 0; i < range.length; i++) [self setSamplerState:ss[i] atIndex:range.location + i];
}
- (void)setSamplerState:(id<MTLSamplerState>)s lodMinClamp:(float)lmin lodMaxClamp:(float)lmax atIndex:(NSUInteger)idx {
    [_cb retainObject:s];
    wr_u8(_cb->_stream, AGX_CMD_C_SET_SAMP_LOD); wr_u32(_cb->_stream, (uint32_t)idx);
    wr_u64(_cb->_stream, remoteIdOf(s)); wr_f32(_cb->_stream, lmin); wr_f32(_cb->_stream, lmax);
}
- (void)setSamplerStates:(const id<MTLSamplerState> *)ss lodMinClamps:(const float *)lmins lodMaxClamps:(const float *)lmaxs withRange:(NSRange)r {
    for (NSUInteger i = 0; i < r.length; i++) [self setSamplerState:ss[i] lodMinClamp:lmins[i] lodMaxClamp:lmaxs[i] atIndex:r.location + i];
}
- (void)useHeap:(id<MTLHeap>)h {
    [_cb retainObject:h];
    wr_u8(_cb->_stream, AGX_CMD_C_USE_HEAP); wr_u64(_cb->_stream, remoteIdOf(h));
}
- (void)useHeaps:(const id<MTLHeap> *)hs count:(NSUInteger)c { for (NSUInteger i = 0; i < c; i++) [self useHeap:hs[i]]; }
- (void)setThreadgroupMemoryLength:(NSUInteger)len atIndex:(NSUInteger)idx {
    wr_u8(_cb->_stream, AGX_CMD_C_SET_TG_MEM); wr_u32(_cb->_stream, (uint32_t)idx); wr_u32(_cb->_stream, (uint32_t)len);
}
- (void)dispatchThreadgroups:(MTLSize)tg threadsPerThreadgroup:(MTLSize)tptg {
    wr_u8(_cb->_stream, AGX_CMD_C_DISPATCH_TG);
    wr_u64(_cb->_stream, tg.width); wr_u64(_cb->_stream, tg.height); wr_u64(_cb->_stream, tg.depth);
    wr_u64(_cb->_stream, tptg.width); wr_u64(_cb->_stream, tptg.height); wr_u64(_cb->_stream, tptg.depth);
}
- (void)dispatchThreads:(MTLSize)threads threadsPerThreadgroup:(MTLSize)tptg {
    wr_u8(_cb->_stream, AGX_CMD_C_DISPATCH_THREADS);
    wr_u64(_cb->_stream, threads.width); wr_u64(_cb->_stream, threads.height); wr_u64(_cb->_stream, threads.depth);
    wr_u64(_cb->_stream, tptg.width); wr_u64(_cb->_stream, tptg.height); wr_u64(_cb->_stream, tptg.depth);
}
- (void)dispatchThreadgroupsWithIndirectBuffer:(id<MTLBuffer>)buf indirectBufferOffset:(NSUInteger)off
                         threadsPerThreadgroup:(MTLSize)tptg {
    [_cb retainObject:buf];
    wr_u8(_cb->_stream, AGX_CMD_C_DISPATCH_INDIRECT);
    wr_u64(_cb->_stream, remoteIdOf(buf)); wr_u64(_cb->_stream, off);
    wr_u64(_cb->_stream, tptg.width); wr_u64(_cb->_stream, tptg.height); wr_u64(_cb->_stream, tptg.depth);
}
- (void)memoryBarrierWithScope:(MTLBarrierScope)sc {
    wr_u8(_cb->_stream, AGX_CMD_C_MEMORY_BARRIER); wr_u32(_cb->_stream, (uint32_t)sc);
}
- (void)memoryBarrierWithResources:(const id<MTLResource> *)rs count:(NSUInteger)c {
    (void)rs; (void)c;
    [self memoryBarrierWithScope:MTLBarrierScopeBuffers | MTLBarrierScopeTextures];
}
- (void)updateFence:(id<MTLFence>)f { [_cb retainObject:f]; wr_u8(_cb->_stream, AGX_CMD_C_UPDATE_FENCE); wr_u64(_cb->_stream, remoteIdOf(f)); }
- (void)waitForFence:(id<MTLFence>)f { [_cb retainObject:f]; wr_u8(_cb->_stream, AGX_CMD_C_WAIT_FENCE); wr_u64(_cb->_stream, remoteIdOf(f)); }
- (void)useResource:(id<MTLResource>)r usage:(MTLResourceUsage)u {
    [_cb retainObject:r];
    wr_u8(_cb->_stream, AGX_CMD_C_USE_RESOURCE); wr_u64(_cb->_stream, remoteIdOf(r)); wr_u32(_cb->_stream, (uint32_t)u);
}
- (void)useResources:(const id<MTLResource> *)rs count:(NSUInteger)c usage:(MTLResourceUsage)u {
    for (NSUInteger i = 0; i < c; i++) [self useResource:rs[i] usage:u];
}
- (void)setStageInRegion:(MTLRegion)reg {
    wr_u8(_cb->_stream, AGX_CMD_C_SET_STAGE_IN_REGION);
    wr_u64(_cb->_stream, reg.origin.x); wr_u64(_cb->_stream, reg.origin.y); wr_u64(_cb->_stream, reg.origin.z);
    wr_u64(_cb->_stream, reg.size.width); wr_u64(_cb->_stream, reg.size.height); wr_u64(_cb->_stream, reg.size.depth);
}
@end

@interface AGXProxyBlitCommandEncoder : _MTLCommandEncoder {
@public
    AGXProxyCommandBuffer *_cb;
    BOOL _ended;
}
@end

@implementation AGXProxyBlitCommandEncoder
+ (void)load { addProto(self, "MTLBlitCommandEncoder"); addProto(self, "MTLBlitCommandEncoderSPI"); }
- (id<MTLDevice>)device { return (id<MTLDevice>)_cb->_device; }
- (void)endEncoding {
    if (!_ended) {
        _ended = YES;
        wr_u8(_cb->_stream, AGX_CMD_END_ENCODING);
    }
}
- (void)insertDebugSignpost:(NSString *)s { (void)s; }
- (void)pushDebugGroup:(NSString *)s { (void)s; }
- (void)popDebugGroup {}

- (void)copyFromBuffer:(id<MTLBuffer>)sb sourceOffset:(NSUInteger)so
              toBuffer:(id<MTLBuffer>)db destinationOffset:(NSUInteger)d_o size:(NSUInteger)sz {
    [_cb retainObject:sb]; [_cb retainObject:db];
    wr_u8(_cb->_stream, AGX_CMD_B_COPY_BUF_TO_BUF);
    wr_u64(_cb->_stream, remoteIdOf(sb)); wr_u64(_cb->_stream, so);
    wr_u64(_cb->_stream, remoteIdOf(db)); wr_u64(_cb->_stream, d_o); wr_u64(_cb->_stream, sz);
}
- (void)fillBuffer:(id<MTLBuffer>)buf range:(NSRange)r value:(uint8_t)val {
    [_cb retainObject:buf];
    wr_u8(_cb->_stream, AGX_CMD_B_FILL_BUF);
    wr_u64(_cb->_stream, remoteIdOf(buf)); wr_u64(_cb->_stream, r.location); wr_u64(_cb->_stream, r.length); wr_u8(_cb->_stream, val);
}
- (void)copyFromTexture:(id<MTLTexture>)st sourceSlice:(NSUInteger)ss sourceLevel:(NSUInteger)sl
           sourceOrigin:(MTLOrigin)so sourceSize:(MTLSize)sz
              toTexture:(id<MTLTexture>)dt destinationSlice:(NSUInteger)ds destinationLevel:(NSUInteger)dl
      destinationOrigin:(MTLOrigin)d_o {
    [_cb retainObject:st]; [_cb retainObject:dt];
    AgxCopyTexToTexWire w = { remoteIdOf(st), ss, sl, so.x, so.y, so.z, sz.width, sz.height, sz.depth,
                              remoteIdOf(dt), ds, dl, d_o.x, d_o.y, d_o.z };
    wr_u8(_cb->_stream, AGX_CMD_B_COPY_TEX_TO_TEX); wr_bytes(_cb->_stream, &w, sizeof(w));
}
- (void)copyFromTexture:(id<MTLTexture>)st toTexture:(id<MTLTexture>)dt {
    NSUInteger lvls = MIN(st.mipmapLevelCount, dt.mipmapLevelCount);
    NSUInteger slcs = MIN(st.arrayLength, dt.arrayLength);
    [self copyFromTexture:st sourceSlice:0 sourceLevel:0 toTexture:dt destinationSlice:0 destinationLevel:0 sliceCount:slcs levelCount:lvls];
}
- (void)copyFromTexture:(id<MTLTexture>)st sourceSlice:(NSUInteger)ss sourceLevel:(NSUInteger)sl
              toTexture:(id<MTLTexture>)dt destinationSlice:(NSUInteger)ds destinationLevel:(NSUInteger)dl
             sliceCount:(NSUInteger)sc levelCount:(NSUInteger)lc {
    [_cb retainObject:st]; [_cb retainObject:dt];
    wr_u8(_cb->_stream, AGX_CMD_B_COPY_TEX_RANGE);
    wr_u64(_cb->_stream, remoteIdOf(st)); wr_u64(_cb->_stream, ss); wr_u64(_cb->_stream, sl);
    wr_u64(_cb->_stream, remoteIdOf(dt)); wr_u64(_cb->_stream, ds); wr_u64(_cb->_stream, dl);
    wr_u64(_cb->_stream, sc); wr_u64(_cb->_stream, lc);
}
- (void)copyFromBuffer:(id<MTLBuffer>)b sourceOffset:(NSUInteger)bo sourceBytesPerRow:(NSUInteger)bpr
   sourceBytesPerImage:(NSUInteger)bpi sourceSize:(MTLSize)sz
             toTexture:(id<MTLTexture>)t destinationSlice:(NSUInteger)ts destinationLevel:(NSUInteger)tl
     destinationOrigin:(MTLOrigin)to options:(MTLBlitOption)opts {
    [_cb retainObject:b]; [_cb retainObject:t];
    AgxCopyBufTexWire w = { remoteIdOf(b), bo, bpr, bpi, sz.width, sz.height, sz.depth,
                            remoteIdOf(t), ts, tl, to.x, to.y, to.z, (uint64_t)opts };
    wr_u8(_cb->_stream, AGX_CMD_B_COPY_BUF_TO_TEX); wr_bytes(_cb->_stream, &w, sizeof(w));
}
- (void)copyFromBuffer:(id<MTLBuffer>)b sourceOffset:(NSUInteger)bo sourceBytesPerRow:(NSUInteger)bpr
   sourceBytesPerImage:(NSUInteger)bpi sourceSize:(MTLSize)sz
             toTexture:(id<MTLTexture>)t destinationSlice:(NSUInteger)ts destinationLevel:(NSUInteger)tl
     destinationOrigin:(MTLOrigin)to {
    [self copyFromBuffer:b sourceOffset:bo sourceBytesPerRow:bpr sourceBytesPerImage:bpi sourceSize:sz
               toTexture:t destinationSlice:ts destinationLevel:tl destinationOrigin:to options:MTLBlitOptionNone];
}
- (void)copyFromTexture:(id<MTLTexture>)t sourceSlice:(NSUInteger)ts sourceLevel:(NSUInteger)tl
           sourceOrigin:(MTLOrigin)to sourceSize:(MTLSize)sz
               toBuffer:(id<MTLBuffer>)b destinationOffset:(NSUInteger)bo
 destinationBytesPerRow:(NSUInteger)bpr destinationBytesPerImage:(NSUInteger)bpi options:(MTLBlitOption)opts {
    [_cb retainObject:b]; [_cb retainObject:t];
    AgxCopyBufTexWire w = { remoteIdOf(b), bo, bpr, bpi, sz.width, sz.height, sz.depth,
                            remoteIdOf(t), ts, tl, to.x, to.y, to.z, (uint64_t)opts };
    wr_u8(_cb->_stream, AGX_CMD_B_COPY_TEX_TO_BUF); wr_bytes(_cb->_stream, &w, sizeof(w));
}
- (void)copyFromTexture:(id<MTLTexture>)t sourceSlice:(NSUInteger)ts sourceLevel:(NSUInteger)tl
           sourceOrigin:(MTLOrigin)to sourceSize:(MTLSize)sz
               toBuffer:(id<MTLBuffer>)b destinationOffset:(NSUInteger)bo
 destinationBytesPerRow:(NSUInteger)bpr destinationBytesPerImage:(NSUInteger)bpi {
    [self copyFromTexture:t sourceSlice:ts sourceLevel:tl sourceOrigin:to sourceSize:sz
                 toBuffer:b destinationOffset:bo destinationBytesPerRow:bpr destinationBytesPerImage:bpi options:MTLBlitOptionNone];
}
- (void)generateMipmapsForTexture:(id<MTLTexture>)t {
    [_cb retainObject:t];
    wr_u8(_cb->_stream, AGX_CMD_B_GEN_MIPMAPS); wr_u64(_cb->_stream, remoteIdOf(t));
}
- (void)synchronizeResource:(id<MTLResource>)r {
    wr_u8(_cb->_stream, AGX_CMD_B_SYNC_RESOURCE); wr_u64(_cb->_stream, remoteIdOf(r));
}
- (void)synchronizeTexture:(id<MTLTexture>)t slice:(NSUInteger)s level:(NSUInteger)l {
    (void)s; (void)l; [self synchronizeResource:t];
}
- (void)updateFence:(id<MTLFence>)f { [_cb retainObject:f]; wr_u8(_cb->_stream, AGX_CMD_B_UPDATE_FENCE); wr_u64(_cb->_stream, remoteIdOf(f)); }
- (void)waitForFence:(id<MTLFence>)f { [_cb retainObject:f]; wr_u8(_cb->_stream, AGX_CMD_B_WAIT_FENCE); wr_u64(_cb->_stream, remoteIdOf(f)); }
- (void)optimizeContentsForGPUAccess:(id<MTLTexture>)t { [_cb retainObject:t]; wr_u8(_cb->_stream, AGX_CMD_B_OPTIMIZE_TEX); wr_u64(_cb->_stream, remoteIdOf(t)); wr_u32(_cb->_stream, 0); }
- (void)optimizeContentsForGPUAccess:(id<MTLTexture>)t slice:(NSUInteger)s level:(NSUInteger)l { (void)s; (void)l; [self optimizeContentsForGPUAccess:t]; }
- (void)optimizeContentsForCPUAccess:(id<MTLTexture>)t { [_cb retainObject:t]; wr_u8(_cb->_stream, AGX_CMD_B_OPTIMIZE_TEX); wr_u64(_cb->_stream, remoteIdOf(t)); wr_u32(_cb->_stream, 1); }
- (void)optimizeContentsForCPUAccess:(id<MTLTexture>)t slice:(NSUInteger)s level:(NSUInteger)l { (void)s; (void)l; [self optimizeContentsForCPUAccess:t]; }
@end

@interface AGXProxyCommandQueue : _MTLCommandQueue <AGXProxyObject> {
@public
    AGXProxyDevice *_device;
    uint64_t _remoteId;
    dispatch_queue_t _userCompletionQueue;
    dispatch_queue_t _userSubmissionQueue;
    NSUInteger _gpuPriority;
    NSUInteger _bgGpuPriority;
}
@end

@implementation AGXProxyCommandBuffer
+ (void)load { addProto(self, "MTLCommandBuffer"); addProto(self, "MTLCommandBufferSPI"); }

- (instancetype)initWithProxyQueue:(AGXProxyCommandQueue *)q {
    self = [super init];
    if (self) {
        _queue = q;
        _device = q->_device;
        _stream = [[NSMutableData alloc] initWithCapacity:1024];
        _retained = [[NSMutableArray alloc] initWithCapacity:16];
        _drawables = [[NSMutableArray alloc] init];
        _scheduledHandlers = [[NSMutableArray alloc] init];
        _completedHandlers = [[NSMutableArray alloc] init];
        _doneSem = dispatch_semaphore_create(0);
        _lock = OS_UNFAIR_LOCK_INIT;
        _status = MTLCommandBufferStatusNotEnqueued;
    }
    return self;
}

- (void)retainObject:(id)obj { if (obj) [_retained addObject:obj]; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (id<MTLCommandQueue>)commandQueue { return (id<MTLCommandQueue>)_queue; }
- (BOOL)retainedReferences { return YES; }
- (MTLCommandBufferErrorOption)errorOptions { return MTLCommandBufferErrorOptionNone; }
- (NSUInteger)protectionOptions { return 0; }
- (void)setProtectionOptions:(NSUInteger)opts { (void)opts; }
- (BOOL)isProfilingEnabled { return NO; }
- (void)setProfilingEnabled:(BOOL)e { (void)e; }
- (uint64_t)globalTraceObjectID { return (uint64_t)(uintptr_t)self; }
- (NSUInteger)listIndex { return 0; }
- (void)setListIndex:(NSUInteger)idx { (void)idx; }
- (void)addPurgedResource:(id<MTLResource>)r { (void)r; }
- (void)addPurgedHeap:(id<MTLHeap>)h { (void)h; }
- (MTLCommandBufferStatus)status {
    os_unfair_lock_lock(&_lock);
    MTLCommandBufferStatus s = _status;
    os_unfair_lock_unlock(&_lock);
    return s;
}
- (NSError *)error { return _error; }
- (CFTimeInterval)GPUStartTime { return _gpuStart; }
- (CFTimeInterval)GPUEndTime { return _gpuEnd; }
- (CFTimeInterval)kernelStartTime { return _kernStart; }
- (CFTimeInterval)kernelEndTime { return _kernEnd; }

- (void)enqueue {
    os_unfair_lock_lock(&_lock);
    if (_status == MTLCommandBufferStatusNotEnqueued) _status = MTLCommandBufferStatusEnqueued;
    os_unfair_lock_unlock(&_lock);
}

- (void)addScheduledHandler:(MTLCommandBufferHandler)block {
    if (!block) return;
    BOOL callNow = NO;
    os_unfair_lock_lock(&_lock);
    if (_completed) callNow = YES;
    else [_scheduledHandlers addObject:[block copy]];
    os_unfair_lock_unlock(&_lock);
    if (callNow) block((id<MTLCommandBuffer>)self);
}

- (void)addCompletedHandler:(MTLCommandBufferHandler)block {
    if (!block) return;
    BOOL callNow = NO;
    os_unfair_lock_lock(&_lock);
    if (_completed) callNow = YES;
    else [_completedHandlers addObject:[block copy]];
    os_unfair_lock_unlock(&_lock);
    if (callNow) block((id<MTLCommandBuffer>)self);
}

- (void)presentDrawable:(id<MTLDrawable>)drawable {
    if (drawable) [_drawables addObject:drawable];
}
- (void)presentDrawable:(id<MTLDrawable>)drawable atTime:(CFTimeInterval)t {
    (void)t; [self presentDrawable:drawable];
}
- (void)presentDrawable:(id<MTLDrawable>)drawable afterMinimumDuration:(CFTimeInterval)d {
    (void)d; [self presentDrawable:drawable];
}

- (void)encodeSignalEvent:(id<MTLEvent>)ev value:(uint64_t)val {
    [self retainObject:ev];
    wr_u8(_stream, AGX_CMD_ENCODE_SIGNAL_EVENT); wr_u64(_stream, remoteIdOf(ev)); wr_u64(_stream, val);
}
- (void)encodeSignalEventScheduled:(id<MTLEvent>)ev value:(uint64_t)val {
    [self encodeSignalEvent:ev value:val];
}
- (void)encodeWaitForEvent:(id<MTLEvent>)ev value:(uint64_t)val {
    [self retainObject:ev];
    wr_u8(_stream, AGX_CMD_ENCODE_WAIT_EVENT); wr_u64(_stream, remoteIdOf(ev)); wr_u64(_stream, val);
}
- (void)encodeWaitForEvent:(id<MTLEvent>)ev value:(uint64_t)val timeout:(uint32_t)timeout {
    (void)timeout;
    [self encodeWaitForEvent:ev value:val];
}
- (void)pushDebugGroup:(NSString *)s { (void)s; }
- (void)popDebugGroup {}

- (id<MTLRenderCommandEncoder>)renderCommandEncoderWithDescriptor:(MTLRenderPassDescriptor *)rpd {
    AgxRenderPassWire w;
    memset(&w, 0, sizeof(w));
    for (int i = 0; i < 8; i++) {
        MTLRenderPassColorAttachmentDescriptor *ca = rpd.colorAttachments[i];
        if (ca && ca.texture) {
            [self retainObject:ca.texture];
            w.color[i].tex_id = remoteIdOf(ca.texture);
            w.color[i].level = ca.level;
            w.color[i].slice = ca.slice;
            w.color[i].depth_plane = ca.depthPlane;
            if (ca.resolveTexture) {
                [self retainObject:ca.resolveTexture];
                w.color[i].resolve_tex_id = remoteIdOf(ca.resolveTexture);
                w.color[i].resolve_level = ca.resolveLevel;
                w.color[i].resolve_slice = ca.resolveSlice;
                w.color[i].resolve_depth_plane = ca.resolveDepthPlane;
            }
            w.color[i].load_action = (uint32_t)ca.loadAction;
            w.color[i].store_action = (uint32_t)ca.storeAction;
            w.color[i].store_action_opts = (uint32_t)ca.storeActionOptions;
            w.color[i].clear_r = ca.clearColor.red;
            w.color[i].clear_g = ca.clearColor.green;
            w.color[i].clear_b = ca.clearColor.blue;
            w.color[i].clear_a = ca.clearColor.alpha;
        }
    }
    MTLRenderPassDepthAttachmentDescriptor *da = rpd.depthAttachment;
    if (da && da.texture) {
        [self retainObject:da.texture];
        w.depth.tex_id = remoteIdOf(da.texture);
        w.depth.level = da.level; w.depth.slice = da.slice; w.depth.depth_plane = da.depthPlane;
        if (da.resolveTexture) {
            [self retainObject:da.resolveTexture];
            w.depth.resolve_tex_id = remoteIdOf(da.resolveTexture);
            w.depth.resolve_level = da.resolveLevel; w.depth.resolve_slice = da.resolveSlice;
            w.depth.resolve_depth_plane = da.resolveDepthPlane;
            w.depth.resolve_filter = (uint32_t)da.depthResolveFilter;
        }
        w.depth.load_action = (uint32_t)da.loadAction;
        w.depth.store_action = (uint32_t)da.storeAction;
        w.depth.store_action_opts = (uint32_t)da.storeActionOptions;
        w.depth.clear_depth = da.clearDepth;
    }
    MTLRenderPassStencilAttachmentDescriptor *sa = rpd.stencilAttachment;
    if (sa && sa.texture) {
        [self retainObject:sa.texture];
        w.stencil.tex_id = remoteIdOf(sa.texture);
        w.stencil.level = sa.level; w.stencil.slice = sa.slice; w.stencil.depth_plane = sa.depthPlane;
        if (sa.resolveTexture) {
            [self retainObject:sa.resolveTexture];
            w.stencil.resolve_tex_id = remoteIdOf(sa.resolveTexture);
            w.stencil.resolve_level = sa.resolveLevel; w.stencil.resolve_slice = sa.resolveSlice;
            w.stencil.resolve_depth_plane = sa.resolveDepthPlane;
            w.stencil.resolve_filter = (uint32_t)sa.stencilResolveFilter;
        }
        w.stencil.load_action = (uint32_t)sa.loadAction;
        w.stencil.store_action = (uint32_t)sa.storeAction;
        w.stencil.store_action_opts = (uint32_t)sa.storeActionOptions;
        w.stencil.clear_stencil = sa.clearStencil;
    }
    if (rpd.visibilityResultBuffer) {
        [self retainObject:rpd.visibilityResultBuffer];
        w.visibility_buf_id = remoteIdOf(rpd.visibilityResultBuffer);
    }
    w.render_target_array_length = rpd.renderTargetArrayLength;
    w.render_target_width = rpd.renderTargetWidth;
    w.render_target_height = rpd.renderTargetHeight;
    w.default_raster_sample_count = rpd.defaultRasterSampleCount;

    wr_u8(_stream, AGX_CMD_BEGIN_RENDER);
    wr_bytes(_stream, &w, sizeof(w));
    AGXProxyRenderCommandEncoder *enc = [[AGXProxyRenderCommandEncoder alloc] init];
    enc->_cb = self;
    return (id<MTLRenderCommandEncoder>)enc;
}

- (id<MTLParallelRenderCommandEncoder>)parallelRenderCommandEncoderWithDescriptor:(MTLRenderPassDescriptor *)rpd {
    AGXProxyParallelRenderCommandEncoder *p = [[AGXProxyParallelRenderCommandEncoder alloc] init];
    p->_cb = self;
    p->_rpd = [rpd copy];
    p->_subCBs = [[NSMutableArray alloc] init];
    p->_lock = OS_UNFAIR_LOCK_INIT;
    return (id<MTLParallelRenderCommandEncoder>)p;
}

- (id<MTLComputeCommandEncoder>)computeCommandEncoder {
    return [self computeCommandEncoderWithDispatchType:MTLDispatchTypeSerial];
}
- (id<MTLComputeCommandEncoder>)computeCommandEncoderWithDispatchType:(MTLDispatchType)dt {
    wr_u8(_stream, AGX_CMD_BEGIN_COMPUTE);
    wr_u32(_stream, (uint32_t)dt);
    AGXProxyComputeCommandEncoder *enc = [[AGXProxyComputeCommandEncoder alloc] init];
    enc->_cb = self;
    enc->_dispatchType = dt;
    return (id<MTLComputeCommandEncoder>)enc;
}
- (id<MTLComputeCommandEncoder>)computeCommandEncoderWithDescriptor:(MTLComputePassDescriptor *)d {
    return [self computeCommandEncoderWithDispatchType:d ? d.dispatchType : MTLDispatchTypeSerial];
}
- (id<MTLBlitCommandEncoder>)blitCommandEncoder {
    wr_u8(_stream, AGX_CMD_BEGIN_BLIT);
    AGXProxyBlitCommandEncoder *enc = [[AGXProxyBlitCommandEncoder alloc] init];
    enc->_cb = self;
    return (id<MTLBlitCommandEncoder>)enc;
}
- (id<MTLBlitCommandEncoder>)blitCommandEncoderWithDescriptor:(MTLBlitPassDescriptor *)d {
    (void)d; return [self blitCommandEncoder];
}

- (void)commit {
    os_unfair_lock_lock(&_lock);
    if (_committed) { os_unfair_lock_unlock(&_lock); return; }
    _committed = YES;
    _status = MTLCommandBufferStatusCommitted;
    os_unfair_lock_unlock(&_lock);

    /* Flush any non-16K-aligned noCopy shadow buffers into shared shmem before GPU runs */
    for (id obj in _retained) {
        if ([obj isKindOfClass:[AGXProxyBuffer class]]) {
            AGXProxyBuffer *pb = (AGXProxyBuffer *)obj;
            if (pb->_shadowUserPtr && pb->_ptr && pb->_length > 0) {
                memcpy(pb->_ptr, pb->_shadowUserPtr, pb->_length);
            }
        }
    }

    wr_u8(_stream, AGX_CMD_END);
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_COMMIT_CMD_BUF);
    xpc_dictionary_set_uint64(req, "queue", _queue->_remoteId);
    xpc_dictionary_set_bool(req, "wait", true);
    if (_stream.length > 0) {
        xpc_dictionary_set_data(req, "cmds", _stream.bytes, _stream.length);
    }

    BOOL syncPresent = NO;
    for (id<MTLDrawable> d in _drawables) {
        if ([d respondsToSelector:@selector(layer)]) {
            id layer = ((id (*)(id, SEL))objc_msgSend)(d, @selector(layer));
            if (layer && [layer respondsToSelector:@selector(presentsWithTransaction)]) {
                if (((BOOL (*)(id, SEL))objc_msgSend)(layer, @selector(presentsWithTransaction))) {
                    syncPresent = YES;
                    break;
                }
            }
        }
    }

    AGXProxyCommandBuffer *strongSelf = self;
    void (^finishBlock)(xpc_object_t) = ^(xpc_object_t rep) {
        MTLCommandBufferStatus st = MTLCommandBufferStatusCompleted;
        if (rep && xpc_get_type(rep) == XPC_TYPE_DICTIONARY) {
            st = (MTLCommandBufferStatus)xpc_dictionary_get_uint64(rep, "status");
            strongSelf->_gpuStart  = xpc_dictionary_get_double(rep, "gpu_start");
            strongSelf->_gpuEnd    = xpc_dictionary_get_double(rep, "gpu_end");
            strongSelf->_kernStart = xpc_dictionary_get_double(rep, "kern_start");
            strongSelf->_kernEnd   = xpc_dictionary_get_double(rep, "kern_end");
            const char *es = xpc_dictionary_get_string(rep, "err");
            if (es) strongSelf->_error = proxyError(MTLCommandBufferErrorInternal, es);
        } else {
            st = MTLCommandBufferStatusError;
        }
        /* Copy GPU writes back to any shadow noCopy user pointers that are writable */
        for (id obj in strongSelf->_retained) {
            if ([obj isKindOfClass:[AGXProxyBuffer class]]) {
                AGXProxyBuffer *pb = (AGXProxyBuffer *)obj;
                if (pb->_shadowUserPtr && pb->_shadowWritable && pb->_ptr && pb->_length > 0) {
                    memcpy(pb->_shadowUserPtr, pb->_ptr, pb->_length);
                }
            }
        }
        /* Present queued CAMetalDrawables now that GPU finished writing their IOSurfaces.
         * When presentsWithTransaction=YES, finishBlock runs synchronously on the caller's
         * thread inside the active CATransaction. */
        for (id<MTLDrawable> d in strongSelf->_drawables) {
            [d present];
        }
        [strongSelf->_drawables removeAllObjects];

        NSArray<MTLCommandBufferHandler> *sched = nil;
        NSArray<MTLCommandBufferHandler> *comp = nil;
        os_unfair_lock_lock(&strongSelf->_lock);
        strongSelf->_status = st;
        strongSelf->_completed = YES;
        sched = [strongSelf->_scheduledHandlers copy];
        comp = [strongSelf->_completedHandlers copy];
        [strongSelf->_scheduledHandlers removeAllObjects];
        [strongSelf->_completedHandlers removeAllObjects];
        os_unfair_lock_unlock(&strongSelf->_lock);

        for (MTLCommandBufferHandler h in sched) h((id<MTLCommandBuffer>)strongSelf);
        for (MTLCommandBufferHandler h in comp) h((id<MTLCommandBuffer>)strongSelf);
        [strongSelf->_retained removeAllObjects];
        dispatch_semaphore_signal(strongSelf->_doneSem);
    };

    if (syncPresent) {
        xpc_object_t rep = xpc_connection_send_message_with_reply_sync(_device->_conn, req);
        finishBlock(rep);
    } else {
        dispatch_queue_t cq = _queue->_userCompletionQueue ?: _device->_completionQueue;
        xpc_connection_send_message_with_reply(_device->_conn, req, cq, finishBlock);
    }
}

- (void)waitUntilScheduled {
    [self waitUntilCompleted];
}

- (void)waitUntilCompleted {
    os_unfair_lock_lock(&_lock);
    BOOL done = _completed;
    BOOL comm = _committed;
    os_unfair_lock_unlock(&_lock);
    if (!done && comm) {
        dispatch_semaphore_wait(_doneSem, DISPATCH_TIME_FOREVER);
        /* Re-signal so multiple waitUntilCompleted calls never block */
        dispatch_semaphore_signal(_doneSem);
    }
}
@end

@implementation AGXProxyCommandQueue
+ (void)load { addProto(self, "MTLCommandQueue"); addProto(self, "MTLCommandQueueSPI"); }
- (uint64_t)remoteId { return _remoteId; }
- (id<MTLDevice>)device { return (id<MTLDevice>)_device; }
- (id<MTLCommandBuffer>)commandBuffer {
    return (id<MTLCommandBuffer>)[[AGXProxyCommandBuffer alloc] initWithProxyQueue:self];
}
- (id<MTLCommandBuffer>)commandBufferWithUnretainedReferences {
    return [self commandBuffer];
}
- (id<MTLCommandBuffer>)commandBufferWithDescriptor:(MTLCommandBufferDescriptor *)d {
    (void)d; return [self commandBuffer];
}
- (void)insertDebugCaptureBoundary {}
- (void)finish {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_QUEUE_CONTROL);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "sub", 3);
    [_device sendSync:req];
}
- (NSUInteger)maxCommandBufferCount { return 64; }
- (NSUInteger)qosLevel { return 2; }
- (BOOL)setGPUPriority:(NSUInteger)p { return [self setGPUPriority:p offset:0]; }
- (BOOL)setGPUPriority:(NSUInteger)p offset:(uint16_t)o {
    _gpuPriority = p;
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_QUEUE_CONTROL);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "sub", 1);
    xpc_dictionary_set_uint64(req, "prio", p);
    xpc_dictionary_set_uint64(req, "off", o);
    xpc_object_t rep = [_device sendSync:req];
    return rep ? xpc_dictionary_get_bool(rep, "ok") : YES;
}
- (NSUInteger)getGPUPriority { return _gpuPriority ? _gpuPriority : 2; }
- (BOOL)setBackgroundGPUPriority:(NSUInteger)p { return [self setBackgroundGPUPriority:p offset:0]; }
- (BOOL)setBackgroundGPUPriority:(NSUInteger)p offset:(uint16_t)o {
    _bgGpuPriority = p;
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_QUEUE_CONTROL);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "sub", 2);
    xpc_dictionary_set_uint64(req, "prio", p);
    xpc_dictionary_set_uint64(req, "off", o);
    xpc_object_t rep = [_device sendSync:req];
    return rep ? xpc_dictionary_get_bool(rep, "ok") : YES;
}
- (NSUInteger)getBackgroundGPUPriority { return _bgGpuPriority; }
- (BOOL)_setGPUPriority:(NSUInteger)p backgroundPriority:(NSUInteger)bg {
    BOOL ok1 = [self setGPUPriority:p offset:0];
    BOOL ok2 = [self setBackgroundGPUPriority:bg offset:0];
    return ok1 && ok2;
}
- (void)setSubmissionQueue:(dispatch_queue_t)q { _userSubmissionQueue = q; }
- (dispatch_queue_t)commitQueue { return _userSubmissionQueue; }
- (void)setCompletionQueue:(dispatch_queue_t)q { _userCompletionQueue = q; }
- (dispatch_queue_t)completionQueue { return _userCompletionQueue ?: _device->_completionQueue; }
- (BOOL)isProfilingEnabled { return NO; }
- (void)setProfilingEnabled:(BOOL)e { (void)e; }
- (int)backgroundTrackingPID { return 0; }
- (void)setBackgroundTrackingPID:(int)pid { (void)pid; }
- (BOOL)executionEnabled { return YES; }
- (void)setExecutionEnabled:(BOOL)e { (void)e; }
- (BOOL)skipRender { return NO; }
- (void)setSkipRender:(BOOL)s { (void)s; }
- (BOOL)isOpenGLQueue { return NO; }
- (void)setIsOpenGLQueue:(BOOL)isGL {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_QUEUE_CONTROL);
    xpc_dictionary_set_uint64(req, "id", _remoteId);
    xpc_dictionary_set_uint64(req, "sub", 4);
    xpc_dictionary_set_bool(req, "val", isGL ? true : false);
    [_device sendSync:req];
}
- (void)dealloc { [_device sendRelease:_remoteId]; }
@end

/* ============================================================================
 * AGXProxyDevice implementation
 * ============================================================================ */

@implementation AGXProxyDevice

+ (void)load {
    addProto(self, "MTLDevice");
    addProto(self, "MTLDeviceSPI");
}

- (BOOL)_connectProxy {
    const char *svc = getenv("AGX_METAL_PROXY_SERVICE");
    if (!svc || !*svc) svc = AGX_PROXY_DEFAULT_SERVICE;
    _xpcQueue = dispatch_queue_create("com.macosonipad.agx_metal_x86.xpc", DISPATCH_QUEUE_SERIAL);
    _completionQueue = dispatch_queue_create("com.macosonipad.agx_metal_x86.comp", DISPATCH_QUEUE_CONCURRENT);
    uint64_t flags = getenv("AGX_METAL_PROXY_USER_SESSION") ? 0 : XPC_CONNECTION_MACH_SERVICE_PRIVILEGED;
    _conn = xpc_connection_create_mach_service(svc, _xpcQueue, flags);
    xpc_connection_set_event_handler(_conn, ^(xpc_object_t ev) { (void)ev; });
    xpc_connection_resume(_conn);

    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_GET_DEVICE_INFO);
    xpc_object_t rep = [self sendSync:req];
    if (!rep) return NO;
    size_t ilen = 0;
    const void *ib = xpc_dictionary_get_data(rep, "info", &ilen);
    if (!ib || ilen != sizeof(_info)) return NO;
    memcpy(&_info, ib, sizeof(_info));
    _cachedName = _info.name[0] ? @(_info.name) : @"Apple GPU (Proxy)";
    Class archCls = objc_getClass("MTLArchitecture");
    if (archCls && _info.arch_cpu_type) {
        NSString *rev = _info.arch_rev[0] ? @(_info.arch_rev) : nil;
        if (rev && [archCls instancesRespondToSelector:@selector(initWithCPUType:cpuSubtype:revision:)]) {
            _cachedArch = ((id (*)(id, SEL, int, int, id))objc_msgSend)(
                [archCls alloc], @selector(initWithCPUType:cpuSubtype:revision:),
                (int)_info.arch_cpu_type, (int)_info.arch_cpu_subtype, rev);
        } else if ([archCls instancesRespondToSelector:@selector(initWithCPUType:cpuSubtype:)]) {
            _cachedArch = ((id (*)(id, SEL, int, int))objc_msgSend)(
                [archCls alloc], @selector(initWithCPUType:cpuSubtype:),
                (int)_info.arch_cpu_type, (int)_info.arch_cpu_subtype);
        }
    }
    Class tdaCls = objc_getClass("MTLTargetDeviceArchitecture");
    if (tdaCls) {
        id tda = [[tdaCls alloc] init];
        if (tda) {
            if ([tda respondsToSelector:@selector(setCpuType:)])
                ((void (*)(id, SEL, uint32_t))objc_msgSend)(tda, @selector(setCpuType:), _info.arch_cpu_type);
            if ([tda respondsToSelector:@selector(setSubType:)])
                ((void (*)(id, SEL, uint32_t))objc_msgSend)(tda, @selector(setSubType:), _info.arch_cpu_subtype);
            if ([tda respondsToSelector:@selector(setDriverVersion:)])
                ((void (*)(id, SEL, uint64_t))objc_msgSend)(tda, @selector(setDriverVersion:), _info.arch_driver_ver);
            _cachedTargetArch = tda;
        }
    }
    return YES;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        if (![self _connectProxy]) return nil;
    }
    return self;
}

- (instancetype)initWithAcceleratorPort:(io_service_t)port {
    self = [super init];
    if (self) {
        _accelPort = port;
        if (port) IOObjectRetain(port);
        if (![self _connectProxy]) return nil;
    }
    return self;
}

- (instancetype)initWithAcceleratorPort:(io_service_t)port simultaneousInstances:(unsigned long)instances {
    (void)instances;
    return [self initWithAcceleratorPort:port];
}

- (void)dealloc {
    if (_conn) xpc_connection_cancel(_conn);
    if (_accelPort) IOObjectRelease(_accelPort);
}

- (xpc_object_t)sendSync:(xpc_object_t)req {
    if (!_conn) return NULL;
    xpc_object_t rep = xpc_connection_send_message_with_reply_sync(_conn, req);
    if (!rep || xpc_get_type(rep) != XPC_TYPE_DICTIONARY) return NULL;
    return rep;
}

- (void)sendRelease:(uint64_t)oid {
    if (!_conn || !oid) return;
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_RELEASE_OBJ);
    xpc_dictionary_set_uint64(req, "id", oid);
    xpc_connection_send_message(_conn, req);
}

/* ---- Device Identity & Capabilities ---- */
- (NSString *)name { return _cachedName ?: @"Apple GPU"; }
- (NSString *)productName { return [self name]; }
- (NSString *)vendorName { return @"Apple"; }
- (NSString *)familyName { return @"Apple"; }
- (id)architecture { return _cachedArch; }
- (id)targetDeviceArchitecture { return _cachedTargetArch; }
- (uint64_t)registryID { return _info.registry_id ? _info.registry_id : 0x100000100ULL; }
- (io_service_t)acceleratorPort { return _accelPort; }
- (void)_setAcceleratorService:(id)svc { _accelService = svc; }
- (id)_acceleratorService { return _accelService; }
- (BOOL)hasUnifiedMemory { return (_info.flags & (1u << 0)) != 0; }
- (BOOL)isLowPower { return (_info.flags & (1u << 1)) != 0; }
- (BOOL)isHeadless { return (_info.flags & (1u << 2)) != 0; }
- (BOOL)isRemovable { return (_info.flags & (1u << 3)) != 0; }
- (BOOL)supportsBCTextureCompression { return (_info.flags & (1u << 4)) != 0; }
- (BOOL)supports32BitFloatFiltering { return (_info.flags & (1u << 5)) != 0; }
- (BOOL)supports32BitMSAA { return (_info.flags & (1u << 6)) != 0; }
- (BOOL)supportsQueryTextureLOD { return (_info.flags & (1u << 7)) != 0; }
- (BOOL)supportsFunctionPointers { return (_info.flags & (1u << 8)) != 0; }
- (BOOL)supportsDynamicLibraries { return (_info.flags & (1u << 9)) != 0; }
- (BOOL)supportsPullModelInterpolation { return (_info.flags & (1u << 10)) != 0; }
- (BOOL)supportsShaderBarycentricCoordinates { return (_info.flags & (1u << 11)) != 0; }
- (BOOL)supportsRaytracing { return (_info.flags & (1u << 12)) != 0; }
- (BOOL)isDepth24Stencil8PixelFormatSupported { return (_info.flags & (1u << 13)) != 0; }
- (uint64_t)recommendedMaxWorkingSetSize { return _info.recommended_max_working_set_size ?: (2ULL << 30); }
- (NSUInteger)maxBufferLength { return (NSUInteger)(_info.max_buffer_length ?: (256ULL << 20)); }
- (NSUInteger)maxThreadgroupMemoryLength { return (NSUInteger)(_info.max_threadgroup_memory_length ?: 32768); }
- (MTLSize)maxThreadsPerThreadgroup {
    return MTLSizeMake((NSUInteger)(_info.max_threads_per_tg_w ?: 1024),
                       (NSUInteger)(_info.max_threads_per_tg_h ?: 1024),
                       (NSUInteger)(_info.max_threads_per_tg_d ?: 64));
}
- (NSUInteger)maxArgumentBufferSamplerCount { return (NSUInteger)(_info.max_arg_buf_sampler_count ?: 96); }
- (MTLArgumentBuffersTier)argumentBuffersSupport { return (MTLArgumentBuffersTier)_info.arg_buffers_support; }
- (MTLReadWriteTextureTier)readWriteTextureSupport { return (MTLReadWriteTextureTier)_info.rw_texture_support; }
- (NSUInteger)currentAllocatedSize { return 0; }
- (uint64_t)maxTransferRate { return _info.max_transfer_rate; }
- (MTLDeviceLocation)location { return MTLDeviceLocationBuiltIn; }
- (NSUInteger)locationNumber { return 0; }
- (BOOL)areProgrammableSamplePositionsSupported { return YES; }
- (BOOL)areRasterOrderGroupsSupported { return YES; }
- (BOOL)areBarycentricCoordsSupported { return [self supportsShaderBarycentricCoordinates]; }
- (NSUInteger)sharedMemorySize { return [self recommendedMaxWorkingSetSize]; }
- (NSUInteger)dedicatedMemorySize { return 0; }
- (NSUInteger)featureProfile { return (NSUInteger)(_info.feature_profile ?: 10002); }
- (NSUInteger)linearTextureAlignmentBytes { return 16; }
- (NSUInteger)deviceLinearTextureAlignmentBytes { return 16; }
- (NSUInteger)deviceLinearReadOnlyTextureAlignmentBytes { return 16; }
- (NSUInteger)iosurfaceTextureAlignmentBytes { return 16; }
- (NSUInteger)iosurfaceReadOnlyTextureAlignmentBytes { return 16; }
- (NSUInteger)linearTextureArrayAlignmentBytes { return 64; }
- (NSUInteger)linearTextureArrayAlignmentSlice { return 64; }
- (BOOL)isMagicMipmapSupported { return YES; }
- (BOOL)isLargeMRTSupported { return YES; }
- (BOOL)isQuadDataSharingSupported { return YES; }
- (BOOL)isFloat32FilteringSupported { return [self supports32BitFloatFiltering]; }
- (BOOL)isMsaa32bSupported { return [self supports32BitMSAA]; }
- (BOOL)isBCTextureCompressionSupported { return [self supportsBCTextureCompression]; }
- (BOOL)isPlacementHeapSupported { return YES; }
- (BOOL)supportsTextureSwizzle { return YES; }
- (BOOL)supportsNonUniformThreadgroupSize { return YES; }
- (BOOL)supportsRenderTextureWrites { return YES; }
- (BOOL)isFramebufferReadSupported { return YES; }
- (BOOL)supportsProgrammableBlending { return YES; }
- (BOOL)supportsRasterOrderGroups { return YES; }
- (BOOL)supportsTileShaders { return YES; }
- (BOOL)supportsLayeredRendering { return YES; }
- (BOOL)supportsMemorylessRenderTargets { return YES; }
- (BOOL)supportsCombinedMSAAStoreAndResolveAction { return YES; }
- (BOOL)supportsLossyCompression { return NO; }
- (BOOL)supportsSampleCount:(NSUInteger)sampleCount { return [self supportsTextureSampleCount:sampleCount]; }
- (BOOL)supportPriorityBand { return NO; }
- (BOOL)metalAssertionsEnabled { return NO; }
- (void)setMetalAssertionsEnabled:(BOOL)enabled { (void)enabled; }
- (NSUInteger)halfFPConfig { return 0x3f; }
- (NSUInteger)singleFPConfig { return 0x3f; }
- (NSUInteger)doubleFPConfig { return 0; }
- (BOOL)supportsTextureWriteRoundingMode:(NSInteger)m { (void)m; return YES; }
- (BOOL)supportsTextureWriteFPRoundingMode:(NSInteger)m { (void)m; return YES; }
- (BOOL)supportsVertexAmplificationCount:(NSUInteger)c { return c <= 2; }
- (BOOL)supportsCounterSampling:(NSUInteger)p { (void)p; return NO; }
- (BOOL)isIntegrated { return YES; }
- (uint64_t)peerGroupID { return 0; }
- (uint32_t)peerIndex { return 0; }
- (uint32_t)peerCount { return 0; }

/* ---- Hardware Limit Queries (_MTLDevice SPI, required by CAMetalLayer/CoreImage/OpenGL) ---- */
- (NSUInteger)maxTextureWidth1D { return 16384; }
- (NSUInteger)maxTextureWidth2D { return 16384; }
- (NSUInteger)maxTextureHeight2D { return 16384; }
- (NSUInteger)maxTextureDimensionCube { return 16384; }
- (NSUInteger)maxTextureWidth3D { return 2048; }
- (NSUInteger)maxTextureHeight3D { return 2048; }
- (NSUInteger)maxTextureDepth3D { return 2048; }
- (NSUInteger)maxTextureLayers { return 2048; }
- (NSUInteger)maxColorAttachments { return 8; }
- (NSUInteger)maxVertexBuffers { return 31; }
- (NSUInteger)maxFragmentBuffers { return 31; }
- (NSUInteger)maxComputeBuffers { return 31; }
- (NSUInteger)maxTileBuffers { return 31; }
- (NSUInteger)maxVertexTextures { return 96; }
- (NSUInteger)maxFragmentTextures { return 96; }
- (NSUInteger)maxComputeTextures { return 96; }
- (NSUInteger)maxTileTextures { return 96; }
- (NSUInteger)maxVertexSamplers { return 16; }
- (NSUInteger)maxFragmentSamplers { return 16; }
- (NSUInteger)maxComputeSamplers { return 16; }
- (NSUInteger)maxTileSamplers { return 16; }
- (NSUInteger)maxVertexAttributes { return 31; }
- (NSUInteger)maxComputeAttributes { return 31; }
- (NSUInteger)maxConstantBufferArguments { return 31; }
- (NSUInteger)maxViewportCount { return 16; }
- (NSUInteger)maxInterpolants { return 60; }
- (NSUInteger)maxInterpolatedComponents { return 60; }
- (NSUInteger)maxFramebufferStorageBits { return 256; }
- (NSUInteger)maxVertexInlineDataSize { return 4096; }
- (NSUInteger)maxFragmentInlineDataSize { return 4096; }
- (NSUInteger)maxComputeInlineDataSize { return 4096; }
- (NSUInteger)maxTileInlineDataSize { return 4096; }
- (NSUInteger)maxComputeThreadgroupMemory { return [self maxThreadgroupMemoryLength]; }
- (NSUInteger)maxComputeThreadgroupMemoryAlignmentBytes { return 16; }
- (NSUInteger)maxTotalComputeThreadsPerThreadgroup { return 1024; }
- (NSUInteger)maxVisibilityQueryOffset { return 262136; }
- (NSUInteger)maxTessellationFactor { return 64; }
- (NSUInteger)maxFunctionConstantIndices { return 65536; }
- (NSUInteger)maxTextureBufferWidth { return 268435456; }
- (NSUInteger)maxFenceInstances { return 32768; }
- (NSUInteger)maxCustomSamplePositions { return 8; }
- (NSUInteger)maxVertexAmplificationCount { return 2; }
- (NSUInteger)maxVertexAmplificationFactor { return 8; }
- (id)newResidencySetWithDescriptor:(id)desc error:(NSError **)err {
    (void)desc; (void)err; return nil;
}

- (BOOL)supportsTextureSampleCount:(NSUInteger)sampleCount {
    for (unsigned s = 0; s < 8; s++) {
        if (sampleCount == (1u << s)) return (_info.sample_count_mask & (1u << s)) != 0;
    }
    return NO;
}

- (BOOL)supportsFamily:(MTLGPUFamily)f {
    int fi = (int)f;
    if (fi >= 1001 && fi <= 1010) return (_info.apple_family_mask & (1ULL << (fi - 1001))) != 0;
    if (fi >= 3001 && fi <= 3003) return (_info.common_family_mask & (1ULL << (fi - 3001))) != 0;
    if (fi >= 2001 && fi <= 2002) return (_info.mac_family_mask & (1ULL << (fi - 2001))) != 0;
    if (fi >= 5001 && fi <= 5002) return (_info.metal_family_mask & (1ULL << (fi - 5001))) != 0;
    return NO;
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
- (BOOL)supportsFeatureSet:(MTLFeatureSet)fs {
    if ((uint64_t)fs < 64) return (_info.feature_set_mask & (1ULL << (uint64_t)fs)) != 0;
    return NO;
}
#pragma clang diagnostic pop

- (NSUInteger)minimumLinearTextureAlignmentForPixelFormat:(MTLPixelFormat)pf { (void)pf; return 16; }
- (NSUInteger)minimumTextureBufferAlignmentForPixelFormat:(MTLPixelFormat)pf { (void)pf; return 16; }
- (MTLSizeAndAlign)heapBufferSizeAndAlignWithLength:(NSUInteger)length options:(MTLResourceOptions)opts {
    (void)opts; return (MTLSizeAndAlign){ (length + 255) & ~(NSUInteger)255, 256 };
}
- (MTLSizeAndAlign)heapTextureSizeAndAlignWithDescriptor:(MTLTextureDescriptor *)desc {
    NSUInteger sz = MAX((NSUInteger)1, desc.width) * MAX((NSUInteger)1, desc.height) * MAX((NSUInteger)1, desc.depth) * 4;
    return (MTLSizeAndAlign){ (sz + 4095) & ~(NSUInteger)4095, 4096 };
}

/* ---- Command Queue ---- */
- (id<MTLCommandQueue>)newCommandQueue { return [self newCommandQueueWithMaxCommandBufferCount:0]; }
- (id<MTLCommandQueue>)newCommandQueueWithMaxCommandBufferCount:(NSUInteger)maxCount {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_COMMAND_QUEUE);
    xpc_dictionary_set_uint64(req, "max_cb", maxCount);
    xpc_object_t rep = [self sendSync:req];
    uint64_t qid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!qid) return nil;
    AGXProxyCommandQueue *q = [[AGXProxyCommandQueue alloc] initWithDevice:(id<MTLDevice>)self
                                                     maxCommandBufferCount:maxCount ? maxCount : 64];
    q->_device = self;
    q->_remoteId = qid;
    return (id<MTLCommandQueue>)q;
}
- (id<MTLCommandQueue>)newCommandQueueWithDescriptor:(MTLCommandQueueDescriptor *)d {
    return [self newCommandQueueWithMaxCommandBufferCount:d ? d.maxCommandBufferCount : 0];
}

/* ---- Buffers (Zero-Copy xpc_shmem for Shared/Managed!) ---- */
- (id<MTLBuffer>)_createBufferLength:(NSUInteger)length
                           initBytes:(const void *)initBytes
                              noCopy:(void *)noCopyPtr
                         deallocator:(void (^)(void *, NSUInteger))deallocBlk
                             options:(MTLResourceOptions)options {
    MTLStorageMode sm = (MTLStorageMode)((options & MTLResourceStorageModeMask) >> MTLResourceStorageModeShift);
    BOOL isPrivate = (sm == MTLStorageModePrivate || sm == MTLStorageModeMemoryless);
    size_t reqLen = length ? length : 16;

    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_BUFFER);
    xpc_dictionary_set_uint64(req, "len", length);
    xpc_dictionary_set_uint64(req, "opts", options);

    void *ptr = NULL;
    size_t allocLen = 0;
    BOOL ownsVm = NO;
    BOOL shadowWritable = NO;

    if (!isPrivate) {
        BOOL canZeroCopy = NO;
        if (noCopyPtr && length > 0) {
            /* Probe writable status & whether mach_make_memory_entry_64(RW) succeeds over the
             * entire range; xpc_shmem_create aborts via _xpc_api_misuse on RO/split mappings
             * (e.g. QuartzCore CGImage backing passed to newBufferWithBytesNoCopy). */
            vm_address_t raddr = (vm_address_t)noCopyPtr;
            vm_size_t rsize = 0;
            vm_region_basic_info_data_64_t rinfo;
            mach_msg_type_number_t rcnt = VM_REGION_BASIC_INFO_COUNT_64;
            mach_port_t robj = MACH_PORT_NULL;
            if (vm_region_64(mach_task_self(), &raddr, &rsize, VM_REGION_BASIC_INFO_64,
                             (vm_region_info_t)&rinfo, &rcnt, &robj) == KERN_SUCCESS) {
                if (robj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), robj);
                if (raddr <= (vm_address_t)noCopyPtr && (rinfo.protection & VM_PROT_WRITE)) {
                    shadowWritable = YES;
                }
            }
            if (shadowWritable && malloc_size(noCopyPtr) == 0 &&
                (((uintptr_t)noCopyPtr & 0x3fff) == 0) && ((length & 0x3fff) == 0)) {
                memory_object_size_t msz = (memory_object_size_t)length;
                mach_port_t mport = MACH_PORT_NULL;
                kern_return_t mkr = mach_make_memory_entry_64(
                    mach_task_self(), &msz, (memory_object_offset_t)(uintptr_t)noCopyPtr,
                    VM_PROT_READ | VM_PROT_WRITE, &mport, MACH_PORT_NULL);
                if (mkr == KERN_SUCCESS && mport != MACH_PORT_NULL) {
                    if (msz >= length) canZeroCopy = YES;
                    mach_port_deallocate(mach_task_self(), mport);
                }
            }
        }
        xpc_object_t sh = NULL;
        if (canZeroCopy) {
            sh = xpc_shmem_create(noCopyPtr, length);
            if (sh) {
                ptr = noCopyPtr;
                allocLen = length;
            }
        }
        if (!sh) {
            allocLen = (reqLen + 16383) & ~(size_t)16383;
            vm_address_t va = 0;
            if (vm_allocate(mach_task_self(), &va, allocLen, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) return nil;
            ptr = (void *)va;
            ownsVm = YES;
            if (initBytes && length > 0) memcpy(ptr, initBytes, length);
            else if (noCopyPtr && length > 0) memcpy(ptr, noCopyPtr, length);
            sh = xpc_shmem_create(ptr, allocLen);
            if (!sh) {
                vm_deallocate(mach_task_self(), (vm_address_t)ptr, allocLen);
                return nil;
            }
        }
        xpc_dictionary_set_value(req, "shmem", sh);
    } else if (initBytes && length > 0) {
        xpc_dictionary_set_data(req, "bytes", initBytes, length);
    }

    xpc_object_t rep = [self sendSync:req];
    uint64_t bid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!bid) {
        if (ownsVm && ptr) vm_deallocate(mach_task_self(), (vm_address_t)ptr, allocLen);
        return nil;
    }
    AGXProxyBuffer *b = [[AGXProxyBuffer alloc] init];
    b->_device = self;
    b->_remoteId = bid;
    b->_gpuAddress = xpc_dictionary_get_uint64(rep, "gpu_addr");
    b->_length = length;
    b->_options = options;
    b->_ptr = ptr;
    b->_shadowUserPtr = (ownsVm && noCopyPtr) ? noCopyPtr : NULL;
    b->_shadowWritable = shadowWritable;
    b->_allocLen = allocLen;
    b->_ownsVm = ownsVm;
    if (noCopyPtr && deallocBlk) b->_userDeallocator = [deallocBlk copy];
    return (id<MTLBuffer>)b;
}

- (id<MTLBuffer>)newBufferWithLength:(NSUInteger)length options:(MTLResourceOptions)options {
    return [self _createBufferLength:length initBytes:NULL noCopy:NULL deallocator:nil options:options];
}
- (id<MTLBuffer>)newBufferWithBytes:(const void *)pointer length:(NSUInteger)length options:(MTLResourceOptions)options {
    return [self _createBufferLength:length initBytes:pointer noCopy:NULL deallocator:nil options:options];
}
- (id<MTLBuffer>)newBufferWithBytesNoCopy:(void *)pointer length:(NSUInteger)length
                                  options:(MTLResourceOptions)options
                              deallocator:(void (^)(void *, NSUInteger))deallocator {
    return [self _createBufferLength:length initBytes:NULL noCopy:pointer deallocator:deallocator options:options];
}

/* ---- Textures (Zero-Copy IOSurface + Standalone) ---- */
- (id<MTLTexture>)newTextureWithDescriptor:(MTLTextureDescriptor *)desc {
    AgxTexDescWire w;
    fillTexDescWire(desc, &w);
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_TEXTURE);
    xpc_dictionary_set_data(req, "desc", &w, sizeof(w));
    xpc_object_t rep = [self sendSync:req];
    uint64_t tid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!tid) return nil;
    AGXProxyTexture *t = [[AGXProxyTexture alloc] init];
    t->_device = self;
    t->_remoteId = tid;
    t->_textureType = desc.textureType;
    t->_pixelFormat = desc.pixelFormat;
    t->_width = desc.width; t->_height = desc.height; t->_depth = desc.depth;
    t->_mipmapLevelCount = desc.mipmapLevelCount;
    t->_sampleCount = desc.sampleCount;
    t->_arrayLength = desc.arrayLength;
    t->_usage = desc.usage;
    t->_options = desc.resourceOptions;
    t->_allowGPUOptimized = desc.allowGPUOptimizedContents;
    t->_swizzle = desc.swizzle;
    return (id<MTLTexture>)t;
}

- (id<MTLTexture>)newTextureWithDescriptor:(MTLTextureDescriptor *)desc
                                 iosurface:(IOSurfaceRef)iosurface
                                     plane:(NSUInteger)plane
                                     slice:(NSUInteger)slice {
    (void)slice;
    return [self newTextureWithDescriptor:desc iosurface:iosurface plane:plane];
}

- (id<MTLTexture>)newTextureWithDescriptor:(MTLTextureDescriptor *)desc
                                 iosurface:(IOSurfaceRef)iosurface
                                     plane:(NSUInteger)plane {
    if (!iosurface) return nil;
    AgxTexDescWire w;
    fillTexDescWire(desc, &w);
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_TEXTURE_IOSURFACE);
    xpc_dictionary_set_data(req, "desc", &w, sizeof(w));
    xpc_object_t surfXpc = IOSurfaceCreateXPCObject(iosurface);
    if (surfXpc) {
        xpc_dictionary_set_value(req, "iosurface_xpc", surfXpc);
    } else {
        xpc_dictionary_set_uint64(req, "iosurface_id", IOSurfaceGetID(iosurface));
    }
    xpc_dictionary_set_uint64(req, "plane", plane);
    xpc_object_t rep = [self sendSync:req];
    uint64_t tid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!tid) return nil;
    AGXProxyTexture *t = [[AGXProxyTexture alloc] init];
    t->_device = self;
    t->_remoteId = tid;
    t->_textureType = desc.textureType;
    t->_pixelFormat = desc.pixelFormat;
    t->_width = desc.width; t->_height = desc.height; t->_depth = desc.depth;
    t->_mipmapLevelCount = desc.mipmapLevelCount;
    t->_sampleCount = desc.sampleCount;
    t->_arrayLength = desc.arrayLength;
    t->_usage = desc.usage;
    t->_options = desc.resourceOptions;
    t->_iosurface = (IOSurfaceRef)CFRetain(iosurface);
    t->_iosurfacePlane = plane;
    t->_swizzle = desc.swizzle;
    return (id<MTLTexture>)t;
}

/* ---- Sampler / DepthStencil / Fence / Event / Heap ---- */
- (id<MTLSamplerState>)newSamplerStateWithDescriptor:(MTLSamplerDescriptor *)d {
    AgxSamplerDescWire w;
    memset(&w, 0, sizeof(w));
    w.min_filter = (uint32_t)d.minFilter; w.mag_filter = (uint32_t)d.magFilter; w.mip_filter = (uint32_t)d.mipFilter;
    w.max_anisotropy = (uint32_t)d.maxAnisotropy;
    w.s_addr = (uint32_t)d.sAddressMode; w.t_addr = (uint32_t)d.tAddressMode; w.r_addr = (uint32_t)d.rAddressMode;
    w.border_color = (uint32_t)d.borderColor;
    w.normalized_coords = d.normalizedCoordinates ? 1 : 0;
    w.support_arg_buffers = d.supportArgumentBuffers ? 1 : 0;
    w.lod_min = d.lodMinClamp; w.lod_max = d.lodMaxClamp;
    w.compare_func = (uint32_t)d.compareFunction;
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_SAMPLER);
    xpc_dictionary_set_data(req, "desc", &w, sizeof(w));
    xpc_object_t rep = [self sendSync:req];
    uint64_t sid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!sid) return nil;
    AGXProxySamplerState *s = [[AGXProxySamplerState alloc] init];
    s->_device = self; s->_remoteId = sid; s->_label = [d.label copy];
    return (id<MTLSamplerState>)s;
}

- (id<MTLDepthStencilState>)newDepthStencilStateWithDescriptor:(MTLDepthStencilDescriptor *)d {
    AgxDepthStencilDescWire w;
    memset(&w, 0, sizeof(w));
    w.depth_compare = (uint32_t)d.depthCompareFunction;
    w.depth_write = d.isDepthWriteEnabled ? 1 : 0;
    if (d.frontFaceStencil) {
        w.has_front_stencil = 1;
        w.front_stencil.stencil_compare = (uint32_t)d.frontFaceStencil.stencilCompareFunction;
        w.front_stencil.stencil_fail = (uint32_t)d.frontFaceStencil.stencilFailureOperation;
        w.front_stencil.depth_fail = (uint32_t)d.frontFaceStencil.depthFailureOperation;
        w.front_stencil.depth_stencil_pass = (uint32_t)d.frontFaceStencil.depthStencilPassOperation;
        w.front_stencil.read_mask = d.frontFaceStencil.readMask;
        w.front_stencil.write_mask = d.frontFaceStencil.writeMask;
    }
    if (d.backFaceStencil) {
        w.has_back_stencil = 1;
        w.back_stencil.stencil_compare = (uint32_t)d.backFaceStencil.stencilCompareFunction;
        w.back_stencil.stencil_fail = (uint32_t)d.backFaceStencil.stencilFailureOperation;
        w.back_stencil.depth_fail = (uint32_t)d.backFaceStencil.depthFailureOperation;
        w.back_stencil.depth_stencil_pass = (uint32_t)d.backFaceStencil.depthStencilPassOperation;
        w.back_stencil.read_mask = d.backFaceStencil.readMask;
        w.back_stencil.write_mask = d.backFaceStencil.writeMask;
    }
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_DEPTH_STENCIL);
    xpc_dictionary_set_data(req, "desc", &w, sizeof(w));
    xpc_object_t rep = [self sendSync:req];
    uint64_t dsid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!dsid) return nil;
    AGXProxyDepthStencilState *ds = [[AGXProxyDepthStencilState alloc] init];
    ds->_device = self; ds->_remoteId = dsid; ds->_label = [d.label copy];
    return (id<MTLDepthStencilState>)ds;
}

- (id<MTLFence>)newFence {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_FENCE);
    xpc_object_t rep = [self sendSync:req];
    uint64_t fid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!fid) return nil;
    AGXProxyFence *f = [[AGXProxyFence alloc] init];
    f->_device = self; f->_remoteId = fid;
    return (id<MTLFence>)f;
}

- (id<MTLEvent>)newEvent {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_EVENT);
    xpc_object_t rep = [self sendSync:req];
    uint64_t eid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!eid) return nil;
    AGXProxyEvent *e = [[AGXProxyEvent alloc] init];
    e->_device = self; e->_remoteId = eid;
    return (id<MTLEvent>)e;
}

- (id<MTLSharedEvent>)newSharedEvent {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_SHARED_EVENT);
    xpc_object_t rep = [self sendSync:req];
    uint64_t eid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!eid) return nil;
    AGXProxySharedEvent *e = [[AGXProxySharedEvent alloc] init];
    e->_device = self; e->_remoteId = eid;
    return (id<MTLSharedEvent>)e;
}

- (id<MTLHeap>)newHeapWithDescriptor:(MTLHeapDescriptor *)d {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_HEAP);
    xpc_dictionary_set_uint64(req, "size", d.size);
    xpc_dictionary_set_uint64(req, "storage", (uint64_t)d.storageMode);
    xpc_dictionary_set_uint64(req, "cache", (uint64_t)d.cpuCacheMode);
    xpc_dictionary_set_uint64(req, "hazard", (uint64_t)d.hazardTrackingMode);
    xpc_dictionary_set_uint64(req, "type", (uint64_t)d.type);
    xpc_object_t rep = [self sendSync:req];
    uint64_t hid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!hid) return nil;
    AGXProxyHeap *h = [[AGXProxyHeap alloc] init];
    h->_device = self; h->_remoteId = hid;
    h->_size = d.size; h->_storageMode = d.storageMode;
    h->_cpuCacheMode = d.cpuCacheMode; h->_hazardMode = d.hazardTrackingMode; h->_type = d.type;
    return (id<MTLHeap>)h;
}

/* ---- Libraries (Compiled on Real arm64e AGXCompiler!) ---- */
- (id<MTLLibrary>)_wrapLibraryReply:(xpc_object_t)rep error:(NSError **)error {
    uint64_t lid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!lid) {
        if (error) {
            const char *es = rep ? xpc_dictionary_get_string(rep, "err") : NULL;
            NSInteger ec = rep ? (NSInteger)xpc_dictionary_get_int64(rep, "err_code") : MTLLibraryErrorCompileFailure;
            *error = proxyError(ec, es ?: "Library creation failed");
        }
        return nil;
    }
    AGXProxyLibrary *lib = [[AGXProxyLibrary alloc] init];
    lib->_device = self;
    lib->_remoteId = lid;
    size_t flen = 0;
    const void *fb = xpc_dictionary_get_data(rep, "fn_names", &flen);
    if (fb && flen > 0) {
        NSData *fd = [NSData dataWithBytes:fb length:flen];
        NSArray *arr = [NSPropertyListSerialization propertyListWithData:fd options:0 format:NULL error:nil];
        if ([arr isKindOfClass:[NSArray class]]) lib->_functionNames = arr;
    }
    return (id<MTLLibrary>)lib;
}

- (id<MTLLibrary>)newLibraryWithSource:(NSString *)source options:(MTLCompileOptions *)options error:(NSError **)error {
    if (!source) return nil;
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_LIBRARY_SOURCE);
    xpc_dictionary_set_string(req, "source", [source UTF8String]);
    if (options) {
        xpc_dictionary_set_bool(req, "has_opts", true);
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        xpc_dictionary_set_bool(req, "fast_math", options.fastMathEnabled);
#pragma clang diagnostic pop
        xpc_dictionary_set_uint64(req, "lang_ver", (uint64_t)options.languageVersion);
        if (options.preprocessorMacros.count > 0) {
            NSData *md = [NSPropertyListSerialization dataWithPropertyList:options.preprocessorMacros
                                                                    format:NSPropertyListBinaryFormat_v1_0
                                                                   options:0 error:nil];
            if (md) xpc_dictionary_set_data(req, "macros", md.bytes, md.length);
        }
    }
    return [self _wrapLibraryReply:[self sendSync:req] error:error];
}

- (void)newLibraryWithSource:(NSString *)source options:(MTLCompileOptions *)options
           completionHandler:(MTLNewLibraryCompletionHandler)completionHandler {
    dispatch_async(_completionQueue, ^{
        NSError *err = nil;
        id<MTLLibrary> lib = [self newLibraryWithSource:source options:options error:&err];
        if (completionHandler) completionHandler(lib, err);
    });
}

- (id<MTLLibrary>)newLibraryWithData:(dispatch_data_t)data error:(NSError **)error {
    if (!data) return nil;
    const void *buf = NULL;
    size_t sz = 0;
    dispatch_data_t contig = dispatch_data_create_map(data, &buf, &sz);
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_LIBRARY_DATA);
    if (buf && sz > 0) xpc_dictionary_set_data(req, "data", buf, sz);
    (void)contig;
    return [self _wrapLibraryReply:[self sendSync:req] error:error];
}

- (id<MTLLibrary>)newLibraryWithURL:(NSURL *)url error:(NSError **)error {
    NSData *d = [NSData dataWithContentsOfURL:url options:0 error:error];
    if (!d) return nil;
    dispatch_data_t dd = dispatch_data_create(d.bytes, d.length, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
    return [self newLibraryWithData:dd error:error];
}

- (id<MTLLibrary>)newLibraryWithFile:(NSString *)filepath error:(NSError **)error {
    return [self newLibraryWithURL:[NSURL fileURLWithPath:filepath] error:error];
}

- (id<MTLLibrary>)newBinaryLibraryWithOptions:(NSUInteger)options url:(NSURL *)url error:(NSError **)error {
    (void)options;
    return [self newLibraryWithURL:url error:error];
}

- (id<MTLDynamicLibrary>)newDynamicLibrary:(id<MTLLibrary>)library error:(NSError **)error {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_DYNAMIC_LIBRARY);
    xpc_dictionary_set_uint64(req, "lib", remoteIdOf(library));
    xpc_object_t rep = [self sendSync:req];
    uint64_t did = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!did) {
        if (error) *error = proxyError(MTLDynamicLibraryErrorCompilationFailure, rep ? xpc_dictionary_get_string(rep, "err") : NULL);
        return nil;
    }
    AGXProxyDynamicLibrary *dl = [[AGXProxyDynamicLibrary alloc] init];
    dl->_device = self; dl->_remoteId = did;
    const char *inm = xpc_dictionary_get_string(rep, "install_name");
    if (inm) dl->_installName = @(inm);
    return dl;
}

- (id<MTLDynamicLibrary>)newDynamicLibraryWithURL:(NSURL *)url error:(NSError **)error {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_DYNAMIC_LIBRARY);
    xpc_dictionary_set_string(req, "path", [url.path UTF8String] ?: "");
    xpc_object_t rep = [self sendSync:req];
    uint64_t did = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!did) {
        if (error) *error = proxyError(MTLDynamicLibraryErrorInvalidFile, rep ? xpc_dictionary_get_string(rep, "err") : NULL);
        return nil;
    }
    AGXProxyDynamicLibrary *dl = [[AGXProxyDynamicLibrary alloc] init];
    dl->_device = self; dl->_remoteId = did;
    const char *inm = xpc_dictionary_get_string(rep, "install_name");
    if (inm) dl->_installName = @(inm);
    return dl;
}

- (id<MTLDynamicLibrary>)newDynamicLibraryWithURL:(NSURL *)url options:(NSUInteger)options error:(NSError **)error {
    (void)options;
    return [self newDynamicLibraryWithURL:url error:error];
}

- (id<MTLBinaryArchive>)newBinaryArchiveWithDescriptor:(MTLBinaryArchiveDescriptor *)descriptor error:(NSError **)error {
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_BINARY_ARCHIVE);
    if (descriptor.url.path) xpc_dictionary_set_string(req, "path", [descriptor.url.path UTF8String]);
    xpc_object_t rep = [self sendSync:req];
    uint64_t aid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!aid) {
        if (error) *error = proxyError(MTLBinaryArchiveErrorInvalidFile, rep ? xpc_dictionary_get_string(rep, "err") : NULL);
        return nil;
    }
    AGXProxyBinaryArchive *ba = [[AGXProxyBinaryArchive alloc] init];
    ba->_device = self; ba->_remoteId = aid;
    return ba;
}

- (id<MTLArgumentEncoder>)newArgumentEncoderWithArguments:(NSArray<MTLArgumentDescriptor *> *)arguments {
    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:arguments.count];
    for (MTLArgumentDescriptor *ad in arguments) {
        [arr addObject:@{
            @"dtype": @(ad.dataType), @"idx": @(ad.index), @"alen": @(ad.arrayLength),
            @"acc": @(ad.access), @"ttype": @(ad.textureType), @"align": @(ad.constantBlockAlignment)
        }];
    }
    NSData *pd = [NSPropertyListSerialization dataWithPropertyList:arr format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_ARG_ENCODER);
    if (pd) xpc_dictionary_set_data(req, "args", pd.bytes, pd.length);
    xpc_object_t rep = [self sendSync:req];
    uint64_t eid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!eid) return nil;
    AGXProxyArgumentEncoder *enc = [[AGXProxyArgumentEncoder alloc] init];
    enc->_device = self; enc->_remoteId = eid;
    enc->_encodedLength = (NSUInteger)xpc_dictionary_get_uint64(rep, "enc_len");
    enc->_alignment = (NSUInteger)xpc_dictionary_get_uint64(rep, "align");
    return enc;
}

- (id)newPipelineLibraryWithFilePath:(NSString *)filepath error:(NSError **)error {
    (void)filepath;
    if (error) *error = proxyError(MTLLibraryErrorUnsupported, "Pipeline libraries unsupported in proxy");
    return nil;
}

static NSDictionary *encodeStitchNode(id<MTLFunctionStitchingNode> node, NSArray *knownNodes) {
    if (!node) return nil;
    NSUInteger kidx = [knownNodes indexOfObjectIdenticalTo:node];
    if (kidx != NSNotFound) {
        return @{ @"kind": @"ref", @"idx": @(kidx) };
    }
    const char *cname = class_getName([node class]);
    if ([node isKindOfClass:[MTLFunctionStitchingInputNode class]]) {
        MTLFunctionStitchingInputNode *inNode = (MTLFunctionStitchingInputNode *)node;
        return @{ @"kind": @"input", @"arg_idx": @(inNode.argumentIndex) };
    }
    if (strcmp(cname, "MTLFunctionStitchingBuiltinThreadPositionInGrid") == 0) {
        return @{ @"kind": @"builtin_grid" };
    }
    if (strcmp(cname, "MTLFunctionStitchingBuiltinThreadPositionInThreadgroup") == 0) {
        return @{ @"kind": @"builtin_tg" };
    }
    if (strcmp(cname, "MTLFunctionStitchingInputBufferAddress") == 0) {
        NSUInteger bi = ((NSUInteger (*)(id, SEL))objc_msgSend)(node, @selector(bindIndex));
        NSUInteger bo = ((NSUInteger (*)(id, SEL))objc_msgSend)(node, @selector(byteOffset));
        BOOL dr = ((BOOL (*)(id, SEL))objc_msgSend)(node, @selector(dereference));
        return @{ @"kind": @"in_buf_addr", @"bind_idx": @(bi), @"byte_off": @(bo), @"deref": @(dr) };
    }
    if (strcmp(cname, "MTLFunctionStitchingInputBuffer") == 0 ||
        strcmp(cname, "MTLFunctionStitchingInputTexture") == 0 ||
        strcmp(cname, "MTLFunctionStitchingInputSampler") == 0 ||
        strcmp(cname, "MTLFunctionStitchingInputThreadgroup") == 0 ||
        strcmp(cname, "MTLFunctionStitchingInputImageblock") == 0) {
        NSUInteger bi = ((NSUInteger (*)(id, SEL))objc_msgSend)(node, @selector(bindIndex));
        return @{ @"kind": @(cname), @"bind_idx": @(bi) };
    }
    if (strcmp(cname, "MTLFunctionStitchingEarlyReturnNode") == 0) {
        id cond = ((id (*)(id, SEL))objc_msgSend)(node, @selector(condition));
        NSArray *cdeps = ((id (*)(id, SEL))objc_msgSend)(node, @selector(controlDependencies));
        NSMutableArray *deps = [NSMutableArray arrayWithCapacity:cdeps.count];
        for (id d in cdeps) {
            NSDictionary *ed = encodeStitchNode(d, knownNodes);
            if (ed) [deps addObject:ed];
        }
        NSMutableDictionary *res = [NSMutableDictionary dictionaryWithDictionary:@{
            @"kind": @"early_ret", @"deps": deps
        }];
        NSDictionary *ec = encodeStitchNode(cond, knownNodes);
        if (ec) res[@"cond"] = ec;
        return res;
    }
    if ([node isKindOfClass:[MTLFunctionStitchingFunctionNode class]]) {
        MTLFunctionStitchingFunctionNode *fnNode = (MTLFunctionStitchingFunctionNode *)node;
        NSMutableArray *args = [NSMutableArray arrayWithCapacity:fnNode.arguments.count];
        for (id<MTLFunctionStitchingNode> a in fnNode.arguments) {
            NSDictionary *ed = encodeStitchNode(a, knownNodes);
            if (ed) [args addObject:ed];
        }
        NSMutableArray *deps = [NSMutableArray arrayWithCapacity:fnNode.controlDependencies.count];
        for (id<MTLFunctionStitchingNode> d in fnNode.controlDependencies) {
            NSDictionary *ed = encodeStitchNode(d, knownNodes);
            if (ed) [deps addObject:ed];
        }
        BOOL isEarly = NO;
        if (strcmp(cname, "MTLFunctionStitchingFunctionNodeSPI") == 0 &&
            [node respondsToSelector:@selector(isEarlyReturn)]) {
            isEarly = ((BOOL (*)(id, SEL))objc_msgSend)(node, @selector(isEarlyReturn));
        }
        return @{
            @"kind": (strcmp(cname, "MTLFunctionStitchingFunctionNodeSPI") == 0) ? @"fn_spi" : @"fn",
            @"name": fnNode.name ?: @"",
            @"args": args,
            @"deps": deps,
            @"is_early": @(isEarly),
        };
    }
    return nil;
}

- (id<MTLLibrary>)newLibraryWithStitchedDescriptor:(MTLStitchedLibraryDescriptor *)desc error:(NSError **)error {
    if (!desc) return nil;
    NSMutableArray *fnIds = [NSMutableArray arrayWithCapacity:desc.functions.count];
    for (id<MTLFunction> f in desc.functions) [fnIds addObject:@(remoteIdOf(f))];
    NSMutableArray *archIds = [NSMutableArray array];
    if ([desc respondsToSelector:@selector(binaryArchives)]) {
        NSArray *bas = ((id (*)(id, SEL))objc_msgSend)(desc, @selector(binaryArchives));
        for (id ba in bas) [archIds addObject:@(remoteIdOf(ba))];
    }
    NSUInteger opts = 0;
    if ([desc respondsToSelector:@selector(options)]) {
        opts = ((NSUInteger (*)(id, SEL))objc_msgSend)(desc, @selector(options));
    }
    NSMutableArray *graphs = [NSMutableArray arrayWithCapacity:desc.functionGraphs.count];
    for (MTLFunctionStitchingGraph *g in desc.functionGraphs) {
        NSMutableDictionary *gd = [NSMutableDictionary dictionary];
        gd[@"name"] = g.functionName ?: @"";
        gd[@"is_spi"] = @(strcmp(class_getName([g class]), "MTLFunctionStitchingGraphSPI") == 0);
        NSMutableArray *encodedNodes = [NSMutableArray arrayWithCapacity:g.nodes.count];
        NSMutableArray *seenNodes = [NSMutableArray arrayWithCapacity:g.nodes.count];
        for (id<MTLFunctionStitchingNode> n in g.nodes) {
            NSDictionary *nd = encodeStitchNode(n, seenNodes);
            if (nd) [encodedNodes addObject:nd];
            [seenNodes addObject:n];
        }
        gd[@"nodes"] = encodedNodes;
        if (g.outputNode) {
            NSDictionary *od = encodeStitchNode(g.outputNode, seenNodes);
            if (od) gd[@"out"] = od;
        }
        NSMutableArray *attrNames = [NSMutableArray arrayWithCapacity:g.attributes.count];
        for (id a in g.attributes) {
            [attrNames addObject:@(class_getName([a class]))];
        }
        gd[@"attrs"] = attrNames;
        [graphs addObject:gd];
    }
    NSData *pd = [NSPropertyListSerialization dataWithPropertyList:@{
        @"fn_ids": fnIds, @"arch_ids": archIds, @"opts": @(opts), @"graphs": graphs
    } format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_STITCHED_LIBRARY);
    if (pd) xpc_dictionary_set_data(req, "plist", pd.bytes, pd.length);
    return [self _wrapLibraryReply:[self sendSync:req] error:error];
}

- (id<MTLLibrary>)newLibraryWithStitchedDescriptorSPI:(id)desc error:(NSError **)error {
    if ([desc isKindOfClass:[MTLStitchedLibraryDescriptor class]]) {
        return [self newLibraryWithStitchedDescriptor:desc error:error];
    }
    if (error) *error = proxyError(MTLLibraryErrorUnsupported, "Unsupported stitched descriptor");
    return nil;
}

- (id<MTLLibrary>)newLibraryWithDAG:(id)dag functions:(id)fns error:(NSError **)error {
    (void)dag; (void)fns;
    if (error) *error = proxyError(MTLLibraryErrorUnsupported, "Legacy DAG library unsupported");
    return nil;
}

- (id<MTLLibrary>)newDefaultLibraryWithBundle:(NSBundle *)bundle error:(NSError **)error {
    NSURL *url = [bundle URLForResource:@"default" withExtension:@"metallib"];
    if (!url) {
        if (error) *error = proxyError(MTLLibraryErrorFileNotFound, "default.metallib not found");
        return nil;
    }
    return [self newLibraryWithURL:url error:error];
}

- (id<MTLLibrary>)newDefaultLibrary {
    return [self newDefaultLibraryWithBundle:[NSBundle mainBundle] error:nil];
}

/* ---- OpenGL / GLCoreIR / GLIR / GLESIR Function Creation (_MTLDevice SPI) ---- */
- (id<MTLFunction>)_newFunctionWithGLIRKind:(uint32_t)kind
                                         ir:(const void *)ir
                          inputsDescription:(id)inputsDesc
                               functionType:(MTLFunctionType)ft {
    if (!ir) return nil;
    uint32_t payloadLen = *(const uint32_t *)ir;
    size_t totalLen = (size_t)payloadLen + 4u;
    if (payloadLen > (64u << 20)) return nil;
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_FUNCTION_GLIR);
    xpc_dictionary_set_uint64(req, "kind", kind);
    xpc_dictionary_set_uint64(req, "ft", (uint64_t)ft);
    xpc_dictionary_set_data(req, "ir", ir, totalLen);
    if (inputsDesc) {
        if ([inputsDesc isKindOfClass:[NSData class]]) {
            NSData *nd = (NSData *)inputsDesc;
            if (nd.length > 0) xpc_dictionary_set_data(req, "inputs", nd.bytes, nd.length);
        } else {
            const void *ibuf = NULL;
            size_t isz = 0;
            dispatch_data_t contig = dispatch_data_create_map((dispatch_data_t)inputsDesc, &ibuf, &isz);
            if (ibuf && isz > 0) xpc_dictionary_set_data(req, "inputs", ibuf, isz);
            (void)contig;
        }
    }
    xpc_object_t rep = [self sendSync:req];
    uint64_t fid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!fid) return nil;
    AGXProxyFunction *fn = [[AGXProxyFunction alloc] init];
    fn->_device = self;
    fn->_remoteId = fid;
    const char *nm = xpc_dictionary_get_string(rep, "name");
    fn->_name = nm ? @(nm) : @"__main";
    fn->_functionType = (MTLFunctionType)xpc_dictionary_get_uint64(rep, "fn_type");
    fn->_patchType = (MTLPatchType)xpc_dictionary_get_uint64(rep, "patch_type");
    fn->_patchControlPointCount = (NSInteger)xpc_dictionary_get_int64(rep, "patch_cp");
    fn->_bitcodeType = (uint8_t)xpc_dictionary_get_uint64(rep, "bt");
    return (id<MTLFunction>)fn;
}
- (id<MTLFunction>)newFunctionWithGLCoreIR:(void *)ir inputsDescription:(id)inputsDesc functionType:(MTLFunctionType)ft {
    return [self _newFunctionWithGLIRKind:0 ir:ir inputsDescription:inputsDesc functionType:ft];
}
- (id<MTLFunction>)newFunctionWithGLCoreIR:(void *)ir functionType:(MTLFunctionType)ft {
    return [self _newFunctionWithGLIRKind:0 ir:ir inputsDescription:nil functionType:ft];
}
- (id<MTLFunction>)newFunctionWithGLIR:(void *)ir inputsDescription:(id)inputsDesc functionType:(MTLFunctionType)ft {
    return [self _newFunctionWithGLIRKind:1 ir:ir inputsDescription:inputsDesc functionType:ft];
}
- (id<MTLFunction>)newFunctionWithGLIR:(void *)ir functionType:(MTLFunctionType)ft {
    return [self _newFunctionWithGLIRKind:1 ir:ir inputsDescription:nil functionType:ft];
}
- (id<MTLFunction>)newFunctionWithGLESIR:(void *)ir inputsDescription:(id)inputsDesc functionType:(MTLFunctionType)ft {
    return [self _newFunctionWithGLIRKind:2 ir:ir inputsDescription:inputsDesc functionType:ft];
}
- (id<MTLFunction>)newFunctionWithGLESIR:(void *)ir functionType:(MTLFunctionType)ft {
    return [self _newFunctionWithGLIRKind:2 ir:ir inputsDescription:nil functionType:ft];
}

/* ---- Compute & Render Pipeline States ---- */
- (id<MTLComputePipelineState>)newComputePipelineStateWithDescriptor:(MTLComputePipelineDescriptor *)descriptor
                                                             options:(MTLPipelineOption)options
                                                          reflection:(MTLAutoreleasedComputePipelineReflection *)reflection
                                                               error:(NSError **)error {
    (void)options;
    if (reflection) *reflection = nil;
    uint64_t fid = remoteIdOf(descriptor.computeFunction);
    if (!fid) {
        if (error) *error = proxyError(MTLLibraryErrorCompileFailure, "Missing compute function");
        return nil;
    }
    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_COMPUTE_PSO);
    xpc_dictionary_set_uint64(req, "fn", fid);
    xpc_dictionary_set_uint64(req, "opts", (uint64_t)options);
    xpc_dictionary_set_bool(req, "tg_even", descriptor.threadGroupSizeIsMultipleOfThreadExecutionWidth);
    xpc_dictionary_set_uint64(req, "max_tg", descriptor.maxTotalThreadsPerThreadgroup);
    if (reflection) xpc_dictionary_set_bool(req, "want_refl", true);
    xpc_object_t rep = [self sendSync:req];
    uint64_t pid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!pid) {
        if (error) {
            const char *es = rep ? xpc_dictionary_get_string(rep, "err") : NULL;
            *error = proxyError(MTLLibraryErrorCompileFailure, es ?: "Compute PSO creation failed");
        }
        return nil;
    }
    if (reflection) {
        size_t rlen = 0;
        const void *rb = xpc_dictionary_get_data(rep, "refl", &rlen);
        AGXProxyComputeReflection *cr = [[AGXProxyComputeReflection alloc] init];
        if (rb && rlen > 0) {
            NSDictionary *rd = [NSPropertyListSerialization propertyListWithData:[NSData dataWithBytes:rb length:rlen]
                                                                         options:0 format:NULL error:nil];
            if ([rd isKindOfClass:[NSDictionary class]]) {
                cr->_bindings = decodeBindingsArray(rd[@"bindings"]);
                if ([rd[@"perf"] isKindOfClass:[NSDictionary class]]) cr->_perfStats = rd[@"perf"];
                if ([rd[@"pr"] isKindOfClass:[NSData class]]) cr->_pluginReturnData = rd[@"pr"];
                cr->_usageFlags = [rd[@"uf"] unsignedLongLongValue];
            }
        }
        *reflection = cr;
    }
    AGXProxyComputePipelineState *pso = [[AGXProxyComputePipelineState alloc] init];
    pso->_device = self;
    pso->_remoteId = pid;
    pso->_maxTPTG = (NSUInteger)xpc_dictionary_get_uint64(rep, "max_tptg");
    pso->_tew = (NSUInteger)xpc_dictionary_get_uint64(rep, "tew");
    pso->_staticTGMem = (NSUInteger)xpc_dictionary_get_uint64(rep, "static_tgmem");
    return (id<MTLComputePipelineState>)pso;
}

- (id<MTLComputePipelineState>)newComputePipelineStateWithFunction:(id<MTLFunction>)fn error:(NSError **)error {
    MTLComputePipelineDescriptor *d = [[MTLComputePipelineDescriptor alloc] init];
    d.computeFunction = fn;
    return [self newComputePipelineStateWithDescriptor:d options:MTLPipelineOptionNone reflection:nil error:error];
}

- (id<MTLComputePipelineState>)newComputePipelineStateWithFunction:(id<MTLFunction>)fn
                                                           options:(MTLPipelineOption)options
                                                        reflection:(MTLAutoreleasedComputePipelineReflection *)reflection
                                                             error:(NSError **)error {
    MTLComputePipelineDescriptor *d = [[MTLComputePipelineDescriptor alloc] init];
    d.computeFunction = fn;
    return [self newComputePipelineStateWithDescriptor:d options:options reflection:reflection error:error];
}

- (void)newComputePipelineStateWithFunction:(id<MTLFunction>)fn completionHandler:(MTLNewComputePipelineStateCompletionHandler)h {
    dispatch_async(_completionQueue, ^{
        NSError *err = nil;
        id<MTLComputePipelineState> pso = [self newComputePipelineStateWithFunction:fn error:&err];
        if (h) h(pso, err);
    });
}

- (void)newComputePipelineStateWithDescriptor:(MTLComputePipelineDescriptor *)d
                                      options:(MTLPipelineOption)o
                            completionHandler:(MTLNewComputePipelineStateWithReflectionCompletionHandler)h {
    dispatch_async(_completionQueue, ^{
        NSError *err = nil;
        MTLComputePipelineReflection *refl = nil;
        id<MTLComputePipelineState> pso = [self newComputePipelineStateWithDescriptor:d options:o reflection:&refl error:&err];
        if (h) h(pso, refl, err);
    });
}

- (id<MTLRenderPipelineState>)newRenderPipelineStateWithDescriptor:(MTLRenderPipelineDescriptor *)d
                                                           options:(MTLPipelineOption)options
                                                        reflection:(MTLAutoreleasedRenderPipelineReflection *)reflection
                                                             error:(NSError **)error {
    (void)options;
    if (reflection) *reflection = nil;
    AgxRenderPSODescWire w;
    memset(&w, 0, sizeof(w));
    w.vertex_fn_id = remoteIdOf(d.vertexFunction);
    w.fragment_fn_id = remoteIdOf(d.fragmentFunction);
    w.depth_format = (uint64_t)d.depthAttachmentPixelFormat;
    w.stencil_format = (uint64_t)d.stencilAttachmentPixelFormat;
    w.raster_sample_count = (uint64_t)d.rasterSampleCount;
    w.input_primitive_topology = (uint32_t)d.inputPrimitiveTopology;
    w.alpha_to_coverage = d.isAlphaToCoverageEnabled ? 1 : 0;
    w.alpha_to_one = d.isAlphaToOneEnabled ? 1 : 0;
    w.rasterization_enabled = d.isRasterizationEnabled ? 1 : 0;
    w.support_icb = d.supportIndirectCommandBuffers ? 1 : 0;
    for (int i = 0; i < 8; i++) {
        MTLRenderPipelineColorAttachmentDescriptor *ca = d.colorAttachments[i];
        if (ca && ca.pixelFormat != MTLPixelFormatInvalid) {
            w.color[i].pixel_format = (uint64_t)ca.pixelFormat;
            w.color[i].blending_enabled = ca.isBlendingEnabled ? 1 : 0;
            w.color[i].write_mask = (uint8_t)ca.writeMask;
            w.color[i].src_rgb = (uint32_t)ca.sourceRGBBlendFactor;
            w.color[i].dst_rgb = (uint32_t)ca.destinationRGBBlendFactor;
            w.color[i].op_rgb = (uint32_t)ca.rgbBlendOperation;
            w.color[i].src_alpha = (uint32_t)ca.sourceAlphaBlendFactor;
            w.color[i].dst_alpha = (uint32_t)ca.destinationAlphaBlendFactor;
            w.color[i].op_alpha = (uint32_t)ca.alphaBlendOperation;
        }
    }
    if (d.vertexDescriptor) {
        BOOL usedBuf[31];
        memset(usedBuf, 0, sizeof(usedBuf));
        for (uint32_t i = 0; i < 31; i++) {
            MTLVertexAttributeDescriptor *a = d.vertexDescriptor.attributes[i];
            if (a && a.format != MTLVertexFormatInvalid && w.num_attrs < 31) {
                AgxVertexAttrWire *aw = &w.attrs[w.num_attrs++];
                aw->attr_index = i;
                aw->format = (uint32_t)a.format;
                aw->offset = (uint32_t)a.offset;
                aw->buffer_index = (uint32_t)a.bufferIndex;
                if (a.bufferIndex < 31) usedBuf[a.bufferIndex] = YES;
            }
        }
        for (uint32_t i = 0; i < 31; i++) {
            MTLVertexBufferLayoutDescriptor *l = d.vertexDescriptor.layouts[i];
            if (l && (usedBuf[i] || l.stride != 0 ||
                      l.stepFunction != MTLVertexStepFunctionPerVertex || l.stepRate != 1) &&
                w.num_layouts < 31) {
                AgxVertexLayoutWire *lw = &w.layouts[w.num_layouts++];
                lw->layout_index = i;
                lw->stride = (uint32_t)l.stride;
                lw->step_function = (uint32_t)l.stepFunction;
                lw->step_rate = (uint32_t)l.stepRate;
            }
        }
    }

    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(req, "op", AGX_OP_NEW_RENDER_PSO);
    xpc_dictionary_set_data(req, "desc", &w, sizeof(w));
    xpc_dictionary_set_uint64(req, "opts", (uint64_t)options);
    if (d.label.length > 0) xpc_dictionary_set_string(req, "label", [d.label UTF8String]);
    if ([d respondsToSelector:@selector(openGLModeEnabled)] &&
        ((BOOL (*)(id, SEL))objc_msgSend)(d, @selector(openGLModeEnabled))) {
        xpc_dictionary_set_bool(req, "gl_mode", true);
        if ([d respondsToSelector:@selector(isPointCoordLowerLeft)])
            xpc_dictionary_set_bool(req, "gl_pll", ((BOOL (*)(id, SEL))objc_msgSend)(d, @selector(isPointCoordLowerLeft)));
        if ([d respondsToSelector:@selector(isPointSmoothEnabled)])
            xpc_dictionary_set_bool(req, "gl_psm", ((BOOL (*)(id, SEL))objc_msgSend)(d, @selector(isPointSmoothEnabled)));
        if ([d respondsToSelector:@selector(isPointSizeOutputVS)])
            xpc_dictionary_set_bool(req, "gl_psz", ((BOOL (*)(id, SEL))objc_msgSend)(d, @selector(isPointSizeOutputVS)));
        if ([d respondsToSelector:@selector(isLogicOperationEnabled)])
            xpc_dictionary_set_bool(req, "gl_log_en", ((BOOL (*)(id, SEL))objc_msgSend)(d, @selector(isLogicOperationEnabled)));
        if ([d respondsToSelector:@selector(logicOperation)])
            xpc_dictionary_set_uint64(req, "gl_log_op", ((NSUInteger (*)(id, SEL))objc_msgSend)(d, @selector(logicOperation)));
        if ([d respondsToSelector:@selector(sampleMask)])
            xpc_dictionary_set_uint64(req, "gl_smask", ((NSUInteger (*)(id, SEL))objc_msgSend)(d, @selector(sampleMask)));
        if ([d respondsToSelector:@selector(sampleCoverage)])
            xpc_dictionary_set_double(req, "gl_scov", ((float (*)(id, SEL))objc_msgSend)(d, @selector(sampleCoverage)));
    }
    if (reflection) xpc_dictionary_set_bool(req, "want_refl", true);
    xpc_object_t rep = [self sendSync:req];
    uint64_t pid = rep ? xpc_dictionary_get_uint64(rep, "id") : 0;
    if (!pid) {
        if (error) {
            const char *es = rep ? xpc_dictionary_get_string(rep, "err") : NULL;
            *error = proxyError(MTLLibraryErrorCompileFailure, es ?: "Render PSO creation failed");
        }
        return nil;
    }
    if (reflection) {
        size_t rlen = 0;
        const void *rb = xpc_dictionary_get_data(rep, "refl", &rlen);
        AGXProxyRenderReflection *rr = [[AGXProxyRenderReflection alloc] init];
        if (rb && rlen > 0) {
            NSDictionary *rd = [NSPropertyListSerialization propertyListWithData:[NSData dataWithBytes:rb length:rlen]
                                                                         options:0 format:NULL error:nil];
            if ([rd isKindOfClass:[NSDictionary class]]) {
                rr->_vBindings = decodeBindingsArray(rd[@"v"]);
                rr->_fBindings = decodeBindingsArray(rd[@"f"]);
                if ([rd[@"perf"] isKindOfClass:[NSDictionary class]]) rr->_perfStats = rd[@"perf"];
                if ([rd[@"vpr"] isKindOfClass:[NSData class]]) rr->_vPluginRet = rd[@"vpr"];
                if ([rd[@"fpr"] isKindOfClass:[NSData class]]) rr->_fPluginRet = rd[@"fpr"];
                rr->_usageFlags = [rd[@"uf"] unsignedLongLongValue];
            }
        }
        *reflection = rr;
    }
    AGXProxyRenderPipelineState *pso = [[AGXProxyRenderPipelineState alloc] init];
    pso->_device = self;
    pso->_remoteId = pid;
    pso->_maxTPTG = (NSUInteger)xpc_dictionary_get_uint64(rep, "max_tptg");
    return (id<MTLRenderPipelineState>)pso;
}

- (id<MTLRenderPipelineState>)newRenderPipelineStateWithDescriptor:(MTLRenderPipelineDescriptor *)d error:(NSError **)error {
    return [self newRenderPipelineStateWithDescriptor:d options:MTLPipelineOptionNone reflection:nil error:error];
}

- (void)newRenderPipelineStateWithDescriptor:(MTLRenderPipelineDescriptor *)d
                           completionHandler:(MTLNewRenderPipelineStateCompletionHandler)h {
    dispatch_async(_completionQueue, ^{
        NSError *err = nil;
        id<MTLRenderPipelineState> pso = [self newRenderPipelineStateWithDescriptor:d error:&err];
        if (h) h(pso, err);
    });
}

- (void)newRenderPipelineStateWithDescriptor:(MTLRenderPipelineDescriptor *)d
                                     options:(MTLPipelineOption)o
                           completionHandler:(MTLNewRenderPipelineStateWithReflectionCompletionHandler)h {
    dispatch_async(_completionQueue, ^{
        NSError *err = nil;
        MTLRenderPipelineReflection *refl = nil;
        id<MTLRenderPipelineState> pso = [self newRenderPipelineStateWithDescriptor:d options:o reflection:&refl error:&err];
        if (h) h(pso, refl, err);
    });
}

@end

/* ============================================================================
 * Exported IORegistry MetalPluginClassName / NSPrincipalClass aliases
 * ============================================================================ */

@interface AGXA12XDevice : AGXProxyDevice
@end
@implementation AGXA12XDevice
@end

@interface AGXA12Device : AGXProxyDevice
@end
@implementation AGXA12Device
@end

@interface AGXA12FamilyDevice : AGXProxyDevice
@end
@implementation AGXA12FamilyDevice
@end

@interface AGXA13Device : AGXProxyDevice
@end
@implementation AGXA13Device
@end

@interface AGXPrincipalDevice : AGXProxyDevice
@end
@implementation AGXPrincipalDevice
@end
