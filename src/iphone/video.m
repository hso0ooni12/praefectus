#import <Foundation/Foundation.h>
#import <CoreImage/CoreImage.h>
#import <VideoToolbox/VideoToolbox.h>

bool pf_jpeg_size(const uint8_t *bytes, size_t len, uint32_t *width, uint32_t *height) {
    @autoreleasepool {
        NSData *data = [NSData dataWithBytes:bytes length:len];
        CIImage *image = [CIImage imageWithData:data];
        if (!image) return false;
        CGSize size = image.extent.size;
        if (!(size.width > 0 && size.width <= 16384 && size.height > 0 && size.height <= 16384)) return false;
        *width = (uint32_t)size.width;
        *height = (uint32_t)size.height;
        return true;
    }
}

@interface PFVideo : NSObject {
    NSData *sets[3]; // VPS, SPS, PPS
    CMVideoFormatDescriptionRef format;
    VTDecompressionSessionRef session;
    CVPixelBufferRef frame;
    CIContext *context;
}
@end

@implementation PFVideo
- (void)reset {
    if (session) {
        VTDecompressionSessionInvalidate(session);
        CFRelease(session);
        session = NULL;
    }
    if (format) CFRelease(format);
    format = NULL;
}

- (void)dealloc {
    [self reset];
    CVPixelBufferRelease(frame);
}

- (BOOL)prepare {
    if (session) return YES;
    const uint8_t *bytes[3];
    size_t sizes[3];
    for (int i = 0; i < 3; ++i) {
        if (!sets[i]) return NO;
        bytes[i] = sets[i].bytes;
        sizes[i] = sets[i].length;
    }
    if (CMVideoFormatDescriptionCreateFromHEVCParameterSets(NULL, 3, bytes, sizes, 4,
                                                           NULL, &format)) return NO;
    CMVideoDimensions d = CMVideoFormatDescriptionGetDimensions(format);
    if (d.width <= 0 || d.height <= 0 || d.width > 4096 || d.height > 4096 ||
        d.width * d.height > 4096 * 2304 ||
        VTDecompressionSessionCreate(NULL, format, NULL, NULL, NULL, &session)) {
        [self reset];
        return NO;
    }
    return YES;
}

- (void)push:(const uint8_t *)p length:(size_t)n {
    CVPixelBufferRelease(frame);
    frame = NULL;
    if (!p || n < 6 || n > 8 * 1024 * 1024) return;
    const uint8_t *end = p + n;
    // The block buffer borrows these bytes through synchronous decode.
    __attribute__((objc_precise_lifetime)) NSMutableData *slices = [NSMutableData data];
    unsigned count = 0;
    while (p < end) {
        const uint8_t *prefix = p;
        while (p < end && !*p) ++p;
        if (p == end || p - prefix < 2 || *p++ != 1 || ++count > 1024) return;
        const uint8_t *nal = p;
        while (end - p >= 3 && (p[0] || p[1] || p[2] != 1)) ++p;
        if (end - p < 3) p = end;
        size_t size = p - nal;
        while (size && !nal[size - 1]) --size;
        if (size < 3 || (nal[0] & 0x80) || !(nal[1] & 7)) return;
        unsigned type = (nal[0] >> 1) & 63;
        if (type >= 32 && type <= 34) {
            if (size > UINT16_MAX || slices.length) return;
            NSData *set = [NSData dataWithBytes:nal length:size];
            if (![sets[type - 32] isEqualToData:set]) {
                [self reset];
                sets[type - 32] = set;
            }
        } else if (type < 32) {
            // Only the first slice in this access unit may start a picture.
            if (!!(nal[2] & 0x80) != (slices.length == 0)) return;
            uint32_t length = CFSwapInt32HostToBig((uint32_t)size);
            [slices appendBytes:&length length:4];
            [slices appendBytes:nal length:size];
        }
    }
    if (!slices.length || ![self prepare]) return;

    // No asynchronous or temporal processing: the callback finishes before return.
    size_t size = slices.length;
    CMBlockBufferRef block = NULL;
    CMSampleBufferRef sample = NULL;
    if (CMBlockBufferCreateWithMemoryBlock(NULL, slices.mutableBytes, size, kCFAllocatorNull,
                                           NULL, 0, size, 0, &block)) return;
    OSStatus status = CMSampleBufferCreateReady(NULL, block, format, 1, 0, NULL, 1, &size, &sample);
    CFRelease(block);
    if (status) return;
    status = VTDecompressionSessionDecodeFrameWithOutputHandler(session, sample, 0, NULL,
        ^(OSStatus error, VTDecodeInfoFlags flags, CVImageBufferRef image, CMTime pts, CMTime duration) {
            if (!error && image && !(flags & (kVTDecodeInfo_FrameDropped | kVTDecodeInfo_FrameInterrupted)))
                self->frame = CVPixelBufferRetain(image);
        });
    CFRelease(sample);
    if (status || !frame) [self reset];
}

- (NSData *)jpeg:(uint32_t)width height:(uint32_t)height {
    if (!frame || CVPixelBufferGetWidth(frame) != width || CVPixelBufferGetHeight(frame) != height)
        return nil;
    if (!context) context = [CIContext contextWithOptions:nil];
    CGColorSpaceRef space = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    NSData *data = [context JPEGRepresentationOfImage:[CIImage imageWithCVPixelBuffer:frame]
                                          colorSpace:space options:@{}];
    CGColorSpaceRelease(space);
    return data;
}
@end

void *pf_video_new(void) {
    return (__bridge_retained void *)[PFVideo new];
}

void pf_video_free(void *video) {
    @autoreleasepool { (void)(__bridge_transfer PFVideo *)video; }
}

void pf_video_push(void *video, const uint8_t *bytes, size_t length) {
    @autoreleasepool { [(__bridge PFVideo *)video push:bytes length:length]; }
}

uint8_t *pf_video_jpeg(void *video, size_t *len, uint32_t width, uint32_t height) {
    if (!len) return NULL;
    *len = 0;
    @autoreleasepool {
        NSData *data = [(__bridge PFVideo *)video jpeg:width height:height];
        if (!data.length || data.length > 16 * 1024 * 1024) return NULL;
        uint8_t *copy = malloc(data.length);
        if (copy) {
            memcpy(copy, data.bytes, data.length);
            *len = data.length;
        }
        return copy;
    }
}
