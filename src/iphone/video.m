#import <Foundation/Foundation.h>
#import <CoreImage/CoreImage.h>
#import <ImageIO/ImageIO.h>
#import <VideoToolbox/VideoToolbox.h>

bool pf_jpeg_geometry(const uint8_t *bytes, size_t length, int64_t *width, int64_t *height) {
    @autoreleasepool {
        if (length < 4 || bytes[0] != 0xff || bytes[1] != 0xd8 ||
            bytes[length - 2] != 0xff || bytes[length - 1] != 0xd9) return false;
        NSData *data = [NSData dataWithBytesNoCopy:(void *)bytes length:length freeWhenDone:NO];
        CGImageSourceRef source = CGImageSourceCreateWithData((__bridge CFDataRef)data, NULL);
        if (!source) return false;
        bool valid = false;
        if (CGImageSourceGetStatus(source) == kCGImageStatusComplete &&
            CGImageSourceGetCount(source) == 1 && CGImageSourceGetType(source) &&
            CFEqual(CGImageSourceGetType(source), CFSTR("public.jpeg"))) {
            NSDictionary *info = CFBridgingRelease(CGImageSourceCopyPropertiesAtIndex(source, 0, NULL));
            NSUInteger w = [info[(__bridge NSString *)kCGImagePropertyPixelWidth] unsignedIntegerValue];
            NSUInteger h = [info[(__bridge NSString *)kCGImagePropertyPixelHeight] unsignedIntegerValue];
            NSNumber *orientation = info[(__bridge NSString *)kCGImagePropertyOrientation];
            if (w && h && w <= 16384 && h <= 16384 && w * h <= 16 * 1024 * 1024 &&
                (!orientation || orientation.integerValue == 1)) {
                NSDictionary *options = @{(__bridge NSString *)kCGImageSourceShouldCacheImmediately: @YES};
                CGImageRef image = CGImageSourceCreateImageAtIndex(source, 0, (__bridge CFDictionaryRef)options);
                valid = image && CGImageGetWidth(image) == w && CGImageGetHeight(image) == h &&
                        CGImageSourceGetStatusAtIndex(source, 0) == kCGImageStatusComplete;
                if (image) CGImageRelease(image);
                if (valid) {
                    *width = w;
                    *height = h;
                }
            }
        }
        CFRelease(source);
        return valid;
    }
}

@interface PFVideo : NSObject {
    NSData *sets[3]; // VPS, SPS, PPS
    CMVideoFormatDescriptionRef format;
    VTDecompressionSessionRef session;
    CVPixelBufferRef frame;
    CIContext *context;
    int orientation;
    CGSize referenceSize;
}
@end

@implementation PFVideo
- (void)reset {
    orientation = 0;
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

static CIImage *resize(CIImage *image, CGSize size) {
    CGSize source = image.extent.size;
    return [image imageByApplyingTransform:CGAffineTransformMakeScale(size.width / source.width, size.height / source.height)];
}

// The stream follows the panel, while screenshots follow the current UI orientation.
// Compare all plausible rotations against a fresh screenshot, never guess from aspect alone.
- (int)align:(NSData *)png {
    orientation = 0;
    if (!frame) return 0;
    CIImage *reference = [CIImage imageWithData:png];
    if (!reference) return 0;
    referenceSize = reference.extent.size;
    CIImage *raw = [CIImage imageWithCVPixelBuffer:frame];
    if (!context) context = [CIContext contextWithOptions:@{kCIContextUseSoftwareRenderer:@YES}];
    CGRect square = CGRectMake(0, 0, 32, 32);
    uint8_t expected[1024] = {}, actual[1024] = {};
    [context render:resize(reference, square.size) toBitmap:expected rowBytes:32 bounds:square format:kCIFormatL8 colorSpace:nil];
    int best = INT_MAX, second = INT_MAX, match = 0;
    for (int i = 1; i <= 8; ++i) {
        if (i != 1 && i != 3 && i != 6 && i != 8) continue;
        CIImage *candidate = [raw imageByApplyingOrientation:i];
        CGSize s = candidate.extent.size;
        if (fabs(s.width * referenceSize.height / (s.height * referenceSize.width) - 1) > 0.02) continue;
        [context render:resize(candidate, square.size) toBitmap:actual rowBytes:32 bounds:square format:kCIFormatL8 colorSpace:nil];
        int error = 0;
        for (int k = 0; k < 1024; ++k) error += abs(actual[k] - expected[k]);
        if (error < best) { second = best; best = error; match = i; }
        else if (error < second) second = error;
    }
    if (best < 18 * 1024 && second - best > 5 * 1024) orientation = match;
    return orientation;
}

- (NSData *)jpeg:(uint32_t)width height:(uint32_t)height {
    CGSize size = CGSizeMake(width, height);
    if (!frame || !orientation || !CGSizeEqualToSize(referenceSize, size)) return nil;
    CIImage *raw = [CIImage imageWithCVPixelBuffer:frame];
    CIImage *image = resize([raw imageByApplyingOrientation:orientation], size);
    CGColorSpaceRef space = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    NSData *data = [context JPEGRepresentationOfImage:image
                                          colorSpace:space options:@{}];
    CGColorSpaceRelease(space);
    return data;
}
@end

void *pf_video_new(void) {
    return (__bridge_retained void *)[PFVideo new];
}

int pf_video_align(void *video, const uint8_t *bytes, size_t length) {
    @autoreleasepool {
        return [(__bridge PFVideo *)video align:[NSData dataWithBytes:bytes length:length]];
    }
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
