/*
 * au_rotation_shading.c — Native macOS AudioUnit ('aufx'/'rosh'/'appl')
 * implementing iPad Pro quad-speaker dynamic stereo rotation shading.
 *
 * iPadOS j417_speaker_general.dspg routes 2-ch stereo through AURotationShading
 * into 4 speaker-pair buses:
 *   ch 0 = BL_SPEAKER (Portrait Bottom-Left, near USB-C)
 *   ch 1 = BR_SPEAKER (Portrait Bottom-Right, near USB-C)
 *   ch 2 = TL_SPEAKER (Portrait Top-Left, near FaceID)
 *   ch 3 = TR_SPEAKER (Portrait Top-Right, near FaceID)
 *
 * Orientation enum (oren, param 0, matching iPadOS AURotationShading):
 *   0 = Portrait           (FaceID Top):    L -> {BL, TL}, R -> {BR, TR}
 *   1 = PortraitUpsideDown (FaceID Bottom): L -> {BR, TR}, R -> {BL, TL}
 *   2 = LandscapeLeft      (FaceID Right):  L -> {BL, BR}, R -> {TL, TR}
 *   3 = LandscapeRight     (FaceID Left):   L -> {TL, TR}, R -> {BL, BR}
 *
 * Live orientation updates arrive lock-free in the render path via Darwin
 * notification "com.macosonipad.orientation" with state = (0x100 | oren),
 * smoothly crossfading the 4x2 routing matrix over 50 ms with zero clicks.
 */
#include <AudioToolbox/AudioComponent.h>
#include <AudioToolbox/AudioUnit.h>
#include <CoreFoundation/CoreFoundation.h>
#include <math.h>
#include <notify.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define kNotifyNameOrientation "com.macosonipad.orientation"
#define kNotifyStateValidBit   0x100ULL
#define kDefaultSampleRate     48000.0
#define kDefaultMaxFrames      4096u
#define kCrossfadeSeconds      0.050

enum {
    kParam_Orientation = 0,
    kParam_Mode        = 1,
    kParam_Freq2       = 2,
    kParam_Freq3       = 3,
    kNumParams         = 4,
};

typedef struct AURotationShadingInstance {
    AudioComponentPlugInInterface iface;
    AudioComponentInstance        comp;
    Boolean                       initialized;
    Boolean                       should_alloc_buf;
    UInt32                        bypass;
    UInt32                        max_frames;
    AudioStreamBasicDescription   in_fmt;
    AudioStreamBasicDescription   out_fmt;
    AURenderCallbackStruct        render_cb;
    AudioUnitConnection           connection;
    Boolean                       has_connection;

    float                         params[kNumParams];
    int                           notify_token;
    Boolean                       notify_valid;

    /* 4x2 gain matrix: [out_ch][in_ch] */
    float                         cur_gain[4][2];
    float                         tgt_gain[4][2];
    int                           cur_oren;

    /* Pre-allocated scratch buffers (no malloc in render path) */
    float                        *in_scratch[2];
    float                        *out_scratch[4];
    UInt32                        scratch_cap;
} AURotationShadingInstance;

static void make_default_asbd(AudioStreamBasicDescription *asbd, UInt32 channels, Float64 sr) {
    memset(asbd, 0, sizeof(*asbd));
    asbd->mSampleRate       = sr;
    asbd->mFormatID         = kAudioFormatLinearPCM;
    asbd->mFormatFlags      = kAudioFormatFlagsNativeFloatPacked | kAudioFormatFlagIsNonInterleaved;
    asbd->mBytesPerPacket   = sizeof(float);
    asbd->mFramesPerPacket  = 1;
    asbd->mBytesPerFrame    = sizeof(float);
    asbd->mChannelsPerFrame = channels;
    asbd->mBitsPerChannel   = 32;
}

static void target_matrix_for_oren(int oren, float mat[4][2]) {
    memset(mat, 0, sizeof(float) * 8);
    switch (oren & 3) {
        case 0: /* Portrait (FaceID Top): L={BL(0),TL(2)}, R={BR(1),TR(3)} */
            mat[0][0] = 1.0f;
            mat[1][1] = 1.0f;
            mat[2][0] = 1.0f;
            mat[3][1] = 1.0f;
            break;
        case 1: /* Portrait Upside Down (FaceID Bottom): L={BR(1),TR(3)}, R={BL(0),TL(2)} */
            mat[0][1] = 1.0f;
            mat[1][0] = 1.0f;
            mat[2][1] = 1.0f;
            mat[3][0] = 1.0f;
            break;
        case 2: /* Landscape Left (FaceID Right): L={BL(0),BR(1)}, R={TL(2),TR(3)} */
            mat[0][0] = 1.0f;
            mat[1][0] = 1.0f;
            mat[2][1] = 1.0f;
            mat[3][1] = 1.0f;
            break;
        case 3: /* Landscape Right (FaceID Left, default): L={TL(2),TR(3)}, R={BL(0),BR(1)} */
        default:
            mat[0][1] = 1.0f;
            mat[1][1] = 1.0f;
            mat[2][0] = 1.0f;
            mat[3][0] = 1.0f;
            break;
    }
}

static void set_target_oren(AURotationShadingInstance *self, int oren, Boolean immediate) {
    oren &= 3;
    self->cur_oren = oren;
    self->params[kParam_Orientation] = (float)oren;
    target_matrix_for_oren(oren, self->tgt_gain);
    if (immediate) {
        memcpy(self->cur_gain, self->tgt_gain, sizeof(self->cur_gain));
    }
}

static void poll_notify_orientation(AURotationShadingInstance *self, Boolean force_read, Boolean immediate) {
    if (!self->notify_valid) return;
    int check = 0;
    if (!force_read) {
        if (notify_check(self->notify_token, &check) != NOTIFY_STATUS_OK || !check) {
            return;
        }
    }
    uint64_t state = 0;
    if (notify_get_state(self->notify_token, &state) == NOTIFY_STATUS_OK &&
        (state & kNotifyStateValidBit) != 0) {
        int oren = (int)(state & 3ULL);
        if (oren != self->cur_oren || immediate) {
            set_target_oren(self, oren, immediate);
        }
    }
}

static void free_scratch(AURotationShadingInstance *self) {
    for (int i = 0; i < 2; i++) {
        free(self->in_scratch[i]);
        self->in_scratch[i] = NULL;
    }
    for (int i = 0; i < 4; i++) {
        free(self->out_scratch[i]);
        self->out_scratch[i] = NULL;
    }
    self->scratch_cap = 0;
}

static OSStatus alloc_scratch(AURotationShadingInstance *self, UInt32 frames) {
    if (frames < 512) frames = 512;
    if (self->scratch_cap >= frames && self->in_scratch[0] && self->out_scratch[0]) {
        return noErr;
    }
    free_scratch(self);
    for (int i = 0; i < 2; i++) {
        self->in_scratch[i] = (float *)calloc(frames, sizeof(float));
        if (!self->in_scratch[i]) { free_scratch(self); return kAudio_MemFullError; }
    }
    for (int i = 0; i < 4; i++) {
        self->out_scratch[i] = (float *)calloc(frames, sizeof(float));
        if (!self->out_scratch[i]) { free_scratch(self); return kAudio_MemFullError; }
    }
    self->scratch_cap = frames;
    return noErr;
}

/* ---- AudioUnit methods ---- */

static OSStatus rosh_Initialize(void *inSelf) {
    AURotationShadingInstance *self = (AURotationShadingInstance *)inSelf;
    if (self->in_fmt.mChannelsPerFrame != 2 || self->out_fmt.mChannelsPerFrame != 4) {
        return kAudioUnitErr_FormatNotSupported;
    }
    OSStatus st = alloc_scratch(self, self->max_frames);
    if (st != noErr) return st;
    poll_notify_orientation(self, true, true);
    memcpy(self->cur_gain, self->tgt_gain, sizeof(self->cur_gain));
    self->initialized = true;
    return noErr;
}

static OSStatus rosh_Uninitialize(void *inSelf) {
    AURotationShadingInstance *self = (AURotationShadingInstance *)inSelf;
    self->initialized = false;
    return noErr;
}

static OSStatus rosh_Reset(void *inSelf, AudioUnitScope inScope, AudioUnitElement inElem) {
    (void)inScope; (void)inElem;
    AURotationShadingInstance *self = (AURotationShadingInstance *)inSelf;
    poll_notify_orientation(self, true, true);
    memcpy(self->cur_gain, self->tgt_gain, sizeof(self->cur_gain));
    return noErr;
}

static OSStatus rosh_GetPropertyInfo(void *inSelf, AudioUnitPropertyID inID,
                                     AudioUnitScope inScope, AudioUnitElement inElem,
                                     UInt32 *outDataSize, Boolean *outWritable) {
    (void)inSelf;
    UInt32 sz = 0;
    Boolean wr = false;
    switch (inID) {
        case kAudioUnitProperty_StreamFormat:
            if ((inScope == kAudioUnitScope_Input || inScope == kAudioUnitScope_Output) && inElem == 0) {
                sz = sizeof(AudioStreamBasicDescription);
                wr = true;
                break;
            }
            return kAudioUnitErr_InvalidScope;
        case kAudioUnitProperty_ElementCount:
            sz = sizeof(UInt32);
            wr = false;
            break;
        case kAudioUnitProperty_SupportedNumChannels:
            if (inScope != kAudioUnitScope_Global) return kAudioUnitErr_InvalidScope;
            sz = sizeof(AUChannelInfo);
            wr = false;
            break;
        case kAudioUnitProperty_MaximumFramesPerSlice:
            if (inScope != kAudioUnitScope_Global) return kAudioUnitErr_InvalidScope;
            sz = sizeof(UInt32);
            wr = true;
            break;
        case kAudioUnitProperty_BypassEffect:
            if (inScope != kAudioUnitScope_Global) return kAudioUnitErr_InvalidScope;
            sz = sizeof(UInt32);
            wr = true;
            break;
        case kAudioUnitProperty_InPlaceProcessing:
            if (inScope != kAudioUnitScope_Global) return kAudioUnitErr_InvalidScope;
            sz = sizeof(UInt32);
            wr = false;
            break;
        case kAudioUnitProperty_ShouldAllocateBuffer:
            sz = sizeof(UInt32);
            wr = true;
            break;
        case kAudioUnitProperty_Latency:
        case kAudioUnitProperty_TailTime:
            if (inScope != kAudioUnitScope_Global) return kAudioUnitErr_InvalidScope;
            sz = sizeof(Float64);
            wr = false;
            break;
        case kAudioUnitProperty_ClassInfo:
            if (inScope != kAudioUnitScope_Global) return kAudioUnitErr_InvalidScope;
            sz = sizeof(CFPropertyListRef);
            wr = true;
            break;
        case kAudioUnitProperty_ParameterList:
            if (inScope != kAudioUnitScope_Global) {
                sz = 0;
                wr = false;
            } else {
                sz = sizeof(AudioUnitParameterID) * kNumParams;
                wr = false;
            }
            break;
        case kAudioUnitProperty_ParameterInfo:
            if (inScope != kAudioUnitScope_Global || inElem >= kNumParams) return kAudioUnitErr_InvalidParameter;
            sz = sizeof(AudioUnitParameterInfo);
            wr = false;
            break;
        case kAudioUnitProperty_SetRenderCallback:
            if (inScope != kAudioUnitScope_Input || inElem != 0) return kAudioUnitErr_InvalidScope;
            sz = sizeof(AURenderCallbackStruct);
            wr = true;
            break;
        case kAudioUnitProperty_MakeConnection:
            if (inScope != kAudioUnitScope_Input || inElem != 0) return kAudioUnitErr_InvalidScope;
            sz = sizeof(AudioUnitConnection);
            wr = true;
            break;
        default:
            return kAudioUnitErr_InvalidProperty;
    }
    if (outDataSize) *outDataSize = sz;
    if (outWritable) *outWritable = wr;
    return noErr;
}

static OSStatus rosh_GetProperty(void *inSelf, AudioUnitPropertyID inID,
                                 AudioUnitScope inScope, AudioUnitElement inElem,
                                 void *outData, UInt32 *ioDataSize) {
    AURotationShadingInstance *self = (AURotationShadingInstance *)inSelf;
    if (!outData || !ioDataSize) return kAudio_ParamError;
    switch (inID) {
        case kAudioUnitProperty_StreamFormat:
            if (*ioDataSize < sizeof(AudioStreamBasicDescription)) return kAudio_ParamError;
            if (inScope == kAudioUnitScope_Input && inElem == 0) {
                memcpy(outData, &self->in_fmt, sizeof(AudioStreamBasicDescription));
                *ioDataSize = sizeof(AudioStreamBasicDescription);
                return noErr;
            }
            if (inScope == kAudioUnitScope_Output && inElem == 0) {
                memcpy(outData, &self->out_fmt, sizeof(AudioStreamBasicDescription));
                *ioDataSize = sizeof(AudioStreamBasicDescription);
                return noErr;
            }
            return kAudioUnitErr_InvalidScope;
        case kAudioUnitProperty_ElementCount: {
            if (*ioDataSize < sizeof(UInt32)) return kAudio_ParamError;
            UInt32 cnt = 1;
            memcpy(outData, &cnt, sizeof(cnt));
            *ioDataSize = sizeof(cnt);
            return noErr;
        }
        case kAudioUnitProperty_SupportedNumChannels: {
            if (*ioDataSize < sizeof(AUChannelInfo)) return kAudio_ParamError;
            AUChannelInfo info = { .inChannels = 2, .outChannels = 4 };
            memcpy(outData, &info, sizeof(info));
            *ioDataSize = sizeof(info);
            return noErr;
        }
        case kAudioUnitProperty_MaximumFramesPerSlice:
            if (*ioDataSize < sizeof(UInt32)) return kAudio_ParamError;
            memcpy(outData, &self->max_frames, sizeof(UInt32));
            *ioDataSize = sizeof(UInt32);
            return noErr;
        case kAudioUnitProperty_BypassEffect:
            if (*ioDataSize < sizeof(UInt32)) return kAudio_ParamError;
            memcpy(outData, &self->bypass, sizeof(UInt32));
            *ioDataSize = sizeof(UInt32);
            return noErr;
        case kAudioUnitProperty_InPlaceProcessing: {
            if (*ioDataSize < sizeof(UInt32)) return kAudio_ParamError;
            UInt32 v = 0;
            memcpy(outData, &v, sizeof(v));
            *ioDataSize = sizeof(v);
            return noErr;
        }
        case kAudioUnitProperty_ShouldAllocateBuffer: {
            if (*ioDataSize < sizeof(UInt32)) return kAudio_ParamError;
            UInt32 v = self->should_alloc_buf ? 1u : 0u;
            memcpy(outData, &v, sizeof(v));
            *ioDataSize = sizeof(v);
            return noErr;
        }
        case kAudioUnitProperty_Latency:
        case kAudioUnitProperty_TailTime: {
            if (*ioDataSize < sizeof(Float64)) return kAudio_ParamError;
            Float64 z = 0.0;
            memcpy(outData, &z, sizeof(z));
            *ioDataSize = sizeof(z);
            return noErr;
        }
        case kAudioUnitProperty_ClassInfo: {
            if (*ioDataSize < sizeof(CFPropertyListRef)) return kAudio_ParamError;
            CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
                kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
            int32_t v_type = 'aufx', v_sub = 'rosh', v_mfr = 'appl', v_ver = 0;
            CFNumberRef n_type = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &v_type);
            CFNumberRef n_sub  = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &v_sub);
            CFNumberRef n_mfr  = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &v_mfr);
            CFNumberRef n_ver  = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &v_ver);
            CFDictionarySetValue(dict, CFSTR("type"), n_type);
            CFDictionarySetValue(dict, CFSTR("subtype"), n_sub);
            CFDictionarySetValue(dict, CFSTR("manufacturer"), n_mfr);
            CFDictionarySetValue(dict, CFSTR("version"), n_ver);
            CFDictionarySetValue(dict, CFSTR("name"), CFSTR("AURotationShading"));
            CFRelease(n_type); CFRelease(n_sub); CFRelease(n_mfr); CFRelease(n_ver);
            *(CFPropertyListRef *)outData = dict;
            *ioDataSize = sizeof(CFPropertyListRef);
            return noErr;
        }
        case kAudioUnitProperty_ParameterList: {
            if (inScope != kAudioUnitScope_Global) {
                *ioDataSize = 0;
                return noErr;
            }
            UInt32 need = sizeof(AudioUnitParameterID) * kNumParams;
            if (*ioDataSize < need) return kAudio_ParamError;
            AudioUnitParameterID ids[kNumParams] = { 0, 1, 2, 3 };
            memcpy(outData, ids, need);
            *ioDataSize = need;
            return noErr;
        }
        case kAudioUnitProperty_ParameterInfo: {
            if (inScope != kAudioUnitScope_Global || inElem >= kNumParams) return kAudioUnitErr_InvalidParameter;
            if (*ioDataSize < sizeof(AudioUnitParameterInfo)) return kAudio_ParamError;
            AudioUnitParameterInfo pi;
            memset(&pi, 0, sizeof(pi));
            pi.flags = kAudioUnitParameterFlag_IsWritable | kAudioUnitParameterFlag_IsReadable;
            if (inElem == kParam_Orientation) {
                strncpy(pi.name, "Orientation", sizeof(pi.name) - 1);
                pi.unit = kAudioUnitParameterUnit_Indexed;
                pi.minValue = 0.0f; pi.maxValue = 3.0f; pi.defaultValue = 3.0f;
            } else if (inElem == kParam_Mode) {
                strncpy(pi.name, "Mode", sizeof(pi.name) - 1);
                pi.unit = kAudioUnitParameterUnit_Generic;
                pi.minValue = 0.0f; pi.maxValue = 4.0f; pi.defaultValue = 1.0f;
            } else {
                strncpy(pi.name, inElem == 2 ? "FreqA" : "FreqB", sizeof(pi.name) - 1);
                pi.unit = kAudioUnitParameterUnit_Hertz;
                pi.minValue = 20.0f; pi.maxValue = 24000.0f; pi.defaultValue = 4000.0f;
            }
            memcpy(outData, &pi, sizeof(pi));
            *ioDataSize = sizeof(pi);
            return noErr;
        }
        default:
            return kAudioUnitErr_InvalidProperty;
    }
}

static OSStatus rosh_SetProperty(void *inSelf, AudioUnitPropertyID inID,
                                 AudioUnitScope inScope, AudioUnitElement inElem,
                                 const void *inData, UInt32 inDataSize) {
    AURotationShadingInstance *self = (AURotationShadingInstance *)inSelf;
    switch (inID) {
        case kAudioUnitProperty_StreamFormat: {
            if (!inData || inDataSize < sizeof(AudioStreamBasicDescription)) return kAudio_ParamError;
            const AudioStreamBasicDescription *asbd = (const AudioStreamBasicDescription *)inData;
            if (asbd->mFormatID != kAudioFormatLinearPCM || !(asbd->mFormatFlags & kAudioFormatFlagIsFloat)) {
                return kAudioUnitErr_FormatNotSupported;
            }
            if (inScope == kAudioUnitScope_Input && inElem == 0) {
                if (asbd->mChannelsPerFrame != 2) return kAudioUnitErr_FormatNotSupported;
                self->in_fmt = *asbd;
                return noErr;
            }
            if (inScope == kAudioUnitScope_Output && inElem == 0) {
                if (asbd->mChannelsPerFrame != 4) return kAudioUnitErr_FormatNotSupported;
                self->out_fmt = *asbd;
                return noErr;
            }
            return kAudioUnitErr_InvalidScope;
        }
        case kAudioUnitProperty_MaximumFramesPerSlice:
            if (!inData || inDataSize < sizeof(UInt32)) return kAudio_ParamError;
            self->max_frames = *(const UInt32 *)inData;
            if (self->max_frames == 0) self->max_frames = kDefaultMaxFrames;
            if (self->initialized) return alloc_scratch(self, self->max_frames);
            return noErr;
        case kAudioUnitProperty_BypassEffect:
            if (!inData || inDataSize < sizeof(UInt32)) return kAudio_ParamError;
            self->bypass = *(const UInt32 *)inData;
            return noErr;
        case kAudioUnitProperty_ShouldAllocateBuffer:
            if (!inData || inDataSize < sizeof(UInt32)) return kAudio_ParamError;
            self->should_alloc_buf = (*(const UInt32 *)inData) != 0;
            return noErr;
        case kAudioUnitProperty_SetRenderCallback:
            if (inScope != kAudioUnitScope_Input || inElem != 0) return kAudioUnitErr_InvalidScope;
            if (!inData || inDataSize < sizeof(AURenderCallbackStruct)) return kAudio_ParamError;
            self->render_cb = *(const AURenderCallbackStruct *)inData;
            self->has_connection = false;
            return noErr;
        case kAudioUnitProperty_MakeConnection:
            if (inScope != kAudioUnitScope_Input || inElem != 0) return kAudioUnitErr_InvalidScope;
            if (!inData || inDataSize < sizeof(AudioUnitConnection)) return kAudio_ParamError;
            self->connection = *(const AudioUnitConnection *)inData;
            self->has_connection = (self->connection.sourceAudioUnit != NULL);
            if (self->has_connection) {
                self->render_cb.inputProc = NULL;
                self->render_cb.inputProcRefCon = NULL;
            }
            return noErr;
        case kAudioUnitProperty_ClassInfo:
            /* Accept austrip presets cleanly; keep notify-driven orientation if active. */
            if (inData && inDataSize >= sizeof(CFPropertyListRef)) {
                CFPropertyListRef pl = *(const CFPropertyListRef *)inData;
                if (pl && CFGetTypeID(pl) == CFDictionaryGetTypeID()) {
                    CFDataRef data = (CFDataRef)CFDictionaryGetValue((CFDictionaryRef)pl, CFSTR("data"));
                    if (data && CFGetTypeID(data) == CFDataGetTypeID() && CFDataGetLength(data) >= 20) {
                        const uint8_t *b = CFDataGetBytePtr(data);
                        uint32_t cnt = ((uint32_t)b[8] << 24) | ((uint32_t)b[9] << 16) | ((uint32_t)b[10] << 8) | b[11];
                        for (uint32_t i = 0; i < cnt && (12 + (i + 1) * 8) <= (uint32_t)CFDataGetLength(data); i++) {
                            size_t off = 12 + i * 8;
                            uint32_t pid = ((uint32_t)b[off] << 24) | ((uint32_t)b[off+1] << 16) | ((uint32_t)b[off+2] << 8) | b[off+3];
                            uint32_t raw = ((uint32_t)b[off+4] << 24) | ((uint32_t)b[off+5] << 16) | ((uint32_t)b[off+6] << 8) | b[off+7];
                            float fv = 0.0f;
                            memcpy(&fv, &raw, sizeof(fv));
                            if (pid < kNumParams) {
                                self->params[pid] = fv;
                                if (pid == kParam_Orientation) {
                                    set_target_oren(self, (int)lroundf(fv), false);
                                }
                            }
                        }
                    }
                }
            }
            poll_notify_orientation(self, true, true);
            return noErr;
        default:
            /* Tolerate optional host/DSPGraph metadata properties cleanly. */
            return noErr;
    }
}

static OSStatus rosh_AddPropertyListener(void *inSelf, AudioUnitPropertyID inID,
                                         AudioUnitPropertyListenerProc inProc, void *inUserData) {
    (void)inSelf; (void)inID; (void)inProc; (void)inUserData;
    return noErr;
}

static OSStatus rosh_RemovePropertyListener(void *inSelf, AudioUnitPropertyID inID,
                                            AudioUnitPropertyListenerProc inProc, void *inUserData) {
    (void)inSelf; (void)inID; (void)inProc; (void)inUserData;
    return noErr;
}

static OSStatus rosh_GetParameter(void *inSelf, AudioUnitParameterID inID,
                                  AudioUnitScope inScope, AudioUnitElement inElem,
                                  AudioUnitParameterValue *outValue) {
    AURotationShadingInstance *self = (AURotationShadingInstance *)inSelf;
    (void)inElem;
    if (inScope != kAudioUnitScope_Global || inID >= kNumParams || !outValue) {
        return kAudioUnitErr_InvalidParameter;
    }
    *outValue = self->params[inID];
    return noErr;
}

static OSStatus rosh_SetParameter(void *inSelf, AudioUnitParameterID inID,
                                  AudioUnitScope inScope, AudioUnitElement inElem,
                                  AudioUnitParameterValue inValue, UInt32 inBufferOffset) {
    AURotationShadingInstance *self = (AURotationShadingInstance *)inSelf;
    (void)inElem; (void)inBufferOffset;
    if (inScope != kAudioUnitScope_Global || inID >= kNumParams) {
        return kAudioUnitErr_InvalidParameter;
    }
    self->params[inID] = inValue;
    if (inID == kParam_Orientation) {
        set_target_oren(self, (int)lroundf(inValue), false);
    }
    return noErr;
}

static OSStatus rosh_ScheduleParameters(void *inSelf, const AudioUnitParameterEvent *inEvents,
                                        UInt32 inNumEvents) {
    for (UInt32 i = 0; i < inNumEvents; i++) {
        if (inEvents[i].eventType == kParameterEvent_Immediate) {
            rosh_SetParameter(inSelf, inEvents[i].parameter, inEvents[i].scope,
                              inEvents[i].element, inEvents[i].eventValues.immediate.value,
                              inEvents[i].eventValues.immediate.bufferOffset);
        }
    }
    return noErr;
}

static OSStatus rosh_process_buffers(AURotationShadingInstance *self,
                                     AudioUnitRenderActionFlags *ioActionFlags,
                                     UInt32 inNumberFrames,
                                     const AudioBufferList *inABL,
                                     AudioBufferList *outABL) {
    if (!inABL || !outABL) return kAudio_ParamError;
    if (inNumberFrames == 0) return noErr;
    if (inNumberFrames > self->scratch_cap) {
        return kAudioUnitErr_TooManyFramesToProcess;
    }

    /* Resolve 2-channel input pointers (non-interleaved 2-bus or interleaved 1-bus). */
    const float *inL = NULL;
    const float *inR = NULL;
    Boolean in_interleaved = (inABL->mNumberBuffers == 1 && inABL->mBuffers[0].mNumberChannels == 2);
    if (in_interleaved) {
        const float *src = (const float *)inABL->mBuffers[0].mData;
        if (!src) return kAudio_ParamError;
        float *sL = self->in_scratch[0];
        float *sR = self->in_scratch[1];
        for (UInt32 n = 0; n < inNumberFrames; n++) {
            sL[n] = src[n * 2 + 0];
            sR[n] = src[n * 2 + 1];
        }
        inL = sL;
        inR = sR;
    } else {
        if (inABL->mNumberBuffers < 2) return kAudio_ParamError;
        inL = (const float *)inABL->mBuffers[0].mData;
        inR = (const float *)inABL->mBuffers[1].mData;
    }
    if (!inL || !inR) return kAudio_ParamError;

    /* Lock-free check for live orientation change from ipad_rotated. */
    poll_notify_orientation(self, false, false);

    /* Resolve output buffer pointers (non-interleaved 4-bus or interleaved 1-bus). */
    Boolean out_interleaved = (outABL->mNumberBuffers == 1 && outABL->mBuffers[0].mNumberChannels == 4);
    float *out_ptrs[4] = { NULL, NULL, NULL, NULL };
    if (!out_interleaved) {
        if (outABL->mNumberBuffers < 4) return kAudio_ParamError;
        for (int o = 0; o < 4; o++) {
            if (!outABL->mBuffers[o].mData) {
                outABL->mBuffers[o].mData = self->out_scratch[o];
            }
            outABL->mBuffers[o].mDataByteSize = inNumberFrames * sizeof(float);
            out_ptrs[o] = (float *)outABL->mBuffers[o].mData;
        }
    }

    /* Check whether any gain element needs crossfade ramping. */
    Boolean need_ramp = false;
    for (int o = 0; o < 4; o++) {
        for (int c = 0; c < 2; c++) {
            if (fabsf(self->cur_gain[o][c] - self->tgt_gain[o][c]) > 1e-6f) {
                need_ramp = true;
            }
        }
    }

    if (out_interleaved) {
        float *dst = (float *)outABL->mBuffers[0].mData;
        if (!dst) return kAudio_ParamError;
        outABL->mBuffers[0].mDataByteSize = inNumberFrames * 4 * sizeof(float);
        float sr = (float)(self->out_fmt.mSampleRate > 0.0 ? self->out_fmt.mSampleRate : kDefaultSampleRate);
        float step = 1.0f / (sr * (float)kCrossfadeSeconds);
        for (UInt32 n = 0; n < inNumberFrames; n++) {
            float l = inL[n], r = inR[n];
            for (int o = 0; o < 4; o++) {
                if (need_ramp) {
                    for (int c = 0; c < 2; c++) {
                        float d = self->tgt_gain[o][c] - self->cur_gain[o][c];
                        if (fabsf(d) <= step) self->cur_gain[o][c] = self->tgt_gain[o][c];
                        else self->cur_gain[o][c] += (d > 0.0f ? step : -step);
                    }
                }
                dst[n * 4 + o] = self->cur_gain[o][0] * l + self->cur_gain[o][1] * r;
            }
        }
    } else if (!need_ramp) {
        /* Fast steady-state path: zero branching inside inner loop. */
        for (int o = 0; o < 4; o++) {
            float gL = self->cur_gain[o][0];
            float gR = self->cur_gain[o][1];
            float *dst = out_ptrs[o];
            if (gL == 1.0f && gR == 0.0f) {
                memcpy(dst, inL, inNumberFrames * sizeof(float));
            } else if (gL == 0.0f && gR == 1.0f) {
                memcpy(dst, inR, inNumberFrames * sizeof(float));
            } else {
                for (UInt32 n = 0; n < inNumberFrames; n++) {
                    dst[n] = gL * inL[n] + gR * inR[n];
                }
            }
        }
    } else {
        /* Smooth 50 ms linear crossfade across all 4 speakers. */
        float sr = (float)(self->out_fmt.mSampleRate > 0.0 ? self->out_fmt.mSampleRate : kDefaultSampleRate);
        float step = 1.0f / (sr * (float)kCrossfadeSeconds);
        for (int o = 0; o < 4; o++) {
            float gL = self->cur_gain[o][0];
            float gR = self->cur_gain[o][1];
            float tL = self->tgt_gain[o][0];
            float tR = self->tgt_gain[o][1];
            float *dst = out_ptrs[o];
            for (UInt32 n = 0; n < inNumberFrames; n++) {
                float dL = tL - gL;
                if (fabsf(dL) <= step) gL = tL; else gL += (dL > 0.0f ? step : -step);
                float dR = tR - gR;
                if (fabsf(dR) <= step) gR = tR; else gR += (dR > 0.0f ? step : -step);
                dst[n] = gL * inL[n] + gR * inR[n];
            }
            self->cur_gain[o][0] = gL;
            self->cur_gain[o][1] = gR;
        }
    }

    (void)ioActionFlags;
    return noErr;
}

static OSStatus rosh_ProcessMultiple(void *inSelf,
                                     AudioUnitRenderActionFlags *ioActionFlags,
                                     const AudioTimeStamp *inTimeStamp,
                                     UInt32 inNumberFrames,
                                     UInt32 inNumberInputBufferLists,
                                     const AudioBufferList **inInputBufferLists,
                                     UInt32 inNumberOutputBufferLists,
                                     AudioBufferList **ioOutputBufferLists) {
    (void)inTimeStamp;
    AURotationShadingInstance *self = (AURotationShadingInstance *)inSelf;
    if (inNumberInputBufferLists < 1 || !inInputBufferLists || !inInputBufferLists[0] ||
        inNumberOutputBufferLists < 1 || !ioOutputBufferLists || !ioOutputBufferLists[0]) {
        return kAudio_ParamError;
    }
    return rosh_process_buffers(self, ioActionFlags, inNumberFrames,
                                inInputBufferLists[0], ioOutputBufferLists[0]);
}

static OSStatus rosh_Render(void *inSelf, AudioUnitRenderActionFlags *ioActionFlags,
                            const AudioTimeStamp *inTimeStamp, UInt32 inOutputBusNumber,
                            UInt32 inNumberFrames, AudioBufferList *ioData) {
    AURotationShadingInstance *self = (AURotationShadingInstance *)inSelf;
    if (inOutputBusNumber != 0 || !ioData) return kAudio_ParamError;
    if (inNumberFrames == 0) return noErr;
    if (inNumberFrames > self->scratch_cap) {
        return kAudioUnitErr_TooManyFramesToProcess;
    }

    /* Pull 2-channel stereo input into scratch buffers. */
    struct {
        UInt32 mNumberBuffers;
        AudioBuffer mBuffers[2];
    } in_abl;
    in_abl.mNumberBuffers = 2;
    in_abl.mBuffers[0].mNumberChannels = 1;
    in_abl.mBuffers[0].mDataByteSize = inNumberFrames * sizeof(float);
    in_abl.mBuffers[0].mData = self->in_scratch[0];
    in_abl.mBuffers[1].mNumberChannels = 1;
    in_abl.mBuffers[1].mDataByteSize = inNumberFrames * sizeof(float);
    in_abl.mBuffers[1].mData = self->in_scratch[1];

    AudioUnitRenderActionFlags pull_flags = 0;
    OSStatus st = kAudioUnitErr_NoConnection;
    if (self->has_connection && self->connection.sourceAudioUnit) {
        st = AudioUnitRender(self->connection.sourceAudioUnit, &pull_flags, inTimeStamp,
                             self->connection.sourceOutputNumber, inNumberFrames,
                             (AudioBufferList *)&in_abl);
    } else if (self->render_cb.inputProc) {
        st = self->render_cb.inputProc(self->render_cb.inputProcRefCon, &pull_flags, inTimeStamp,
                                       0, inNumberFrames, (AudioBufferList *)&in_abl);
    }
    if (st != noErr) {
        return st;
    }

    st = rosh_process_buffers(self, ioActionFlags, inNumberFrames,
                              (const AudioBufferList *)&in_abl, ioData);
    if (st == noErr && ioActionFlags && (pull_flags & kAudioUnitRenderAction_OutputIsSilence)) {
        *ioActionFlags |= kAudioUnitRenderAction_OutputIsSilence;
    }
    return st;
}

/* ---- AudioComponentPlugInInterface ---- */

static OSStatus rosh_Open(void *inSelf, AudioComponentInstance inInstance) {
    AURotationShadingInstance *self = (AURotationShadingInstance *)inSelf;
    self->comp = inInstance;
    return noErr;
}

static OSStatus rosh_Close(void *inSelf) {
    AURotationShadingInstance *self = (AURotationShadingInstance *)inSelf;
    if (self->notify_valid) {
        notify_cancel(self->notify_token);
        self->notify_valid = false;
    }
    free_scratch(self);
    free(self);
    return noErr;
}

static AudioComponentMethod rosh_Lookup(SInt16 selector) {
    switch (selector) {
        case kAudioUnitInitializeSelect:                   return (AudioComponentMethod)rosh_Initialize;
        case kAudioUnitUninitializeSelect:                 return (AudioComponentMethod)rosh_Uninitialize;
        case kAudioUnitGetPropertyInfoSelect:              return (AudioComponentMethod)rosh_GetPropertyInfo;
        case kAudioUnitGetPropertySelect:                  return (AudioComponentMethod)rosh_GetProperty;
        case kAudioUnitSetPropertySelect:                  return (AudioComponentMethod)rosh_SetProperty;
        case kAudioUnitAddPropertyListenerSelect:          return (AudioComponentMethod)rosh_AddPropertyListener;
        case kAudioUnitRemovePropertyListenerWithUserDataSelect:
                                                           return (AudioComponentMethod)rosh_RemovePropertyListener;
        case kAudioUnitGetParameterSelect:                 return (AudioComponentMethod)rosh_GetParameter;
        case kAudioUnitSetParameterSelect:                 return (AudioComponentMethod)rosh_SetParameter;
        case kAudioUnitScheduleParametersSelect:           return (AudioComponentMethod)rosh_ScheduleParameters;
        case kAudioUnitRenderSelect:                       return (AudioComponentMethod)rosh_Render;
        case kAudioUnitProcessMultipleSelect:              return (AudioComponentMethod)rosh_ProcessMultiple;
        case kAudioUnitResetSelect:                        return (AudioComponentMethod)rosh_Reset;
        default:                                           return NULL;
    }
}

__attribute__((visibility("default")))
AudioComponentPlugInInterface *AURotationShadingFactory(const AudioComponentDescription *inDesc) {
    (void)inDesc;
    AURotationShadingInstance *self = (AURotationShadingInstance *)calloc(1, sizeof(*self));
    if (!self) return NULL;
    self->iface.Open     = rosh_Open;
    self->iface.Close    = rosh_Close;
    self->iface.Lookup   = rosh_Lookup;
    self->iface.reserved = NULL;
    self->max_frames     = kDefaultMaxFrames;
    self->should_alloc_buf = true;
    make_default_asbd(&self->in_fmt, 2, kDefaultSampleRate);
    make_default_asbd(&self->out_fmt, 4, kDefaultSampleRate);
    self->params[kParam_Orientation] = 3.0f;
    self->params[kParam_Mode]        = 1.0f;
    self->params[kParam_Freq2]       = 4000.0f;
    self->params[kParam_Freq3]       = 4000.0f;
    set_target_oren(self, 3, true);
    if (notify_register_check(kNotifyNameOrientation, &self->notify_token) == NOTIFY_STATUS_OK) {
        self->notify_valid = true;
        poll_notify_orientation(self, true, true);
    }
    return &self->iface;
}
