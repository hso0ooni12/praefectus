// Standalone macOS test. Inject pixels in place of the HEVC decoder only.
#import "../../../src/iphone/video.m"
#include <assert.h>

// Four gray levels in top-left, top-right, bottom-left, bottom-right order.
static CVPixelBufferRef pixels(int width, int height, const uint8_t levels[4]) {
    CVPixelBufferRef buffer = NULL;
    assert(CVPixelBufferCreate(NULL, width, height, kCVPixelFormatType_32BGRA,
                               NULL, &buffer) == kCVReturnSuccess);
    assert(CVPixelBufferLockBaseAddress(buffer, 0) == kCVReturnSuccess);
    uint8_t *row = CVPixelBufferGetBaseAddress(buffer);
    for (int y = 0; y < height; ++y) {
        for (int x = 0; x < width; ++x) {
            memset(row + 4 * x, levels[2 * (y >= height / 2) + (x >= width / 2)], 3);
            row[4 * x + 3] = 255;
        }
        row += CVPixelBufferGetBytesPerRow(buffer);
    }
    assert(CVPixelBufferUnlockBaseAddress(buffer, 0) == kCVReturnSuccess);
    return buffer;
}

@interface SyntheticVideo : PFVideo
@end

@implementation SyntheticVideo
- (void)setLevels:(const uint8_t *)levels {
    CVPixelBufferRelease(frame);
    frame = pixels(80, 120, levels);
}
@end

static void check(SyntheticVideo *video, CIContext *renderer, CGColorSpaceRef space,
                  int width, int height, int expected, const uint8_t levels[4]) {
    CVPixelBufferRef reference = pixels(width, height, levels);
    NSData *png = [renderer PNGRepresentationOfImage:[CIImage imageWithCVPixelBuffer:reference]
                                             format:kCIFormatRGBA8 colorSpace:space options:@{}];
    CVPixelBufferRelease(reference);
    assert(png.length);
    assert([video align:png] == expected);
    NSData *jpeg = [video jpeg:width height:height];
    if (!expected) {
        assert(!jpeg);
        return;
    }
    assert(jpeg.length > 2 && !memcmp(jpeg.bytes, "\xff\xd8", 2));
    CIImage *decoded = [CIImage imageWithData:jpeg];
    assert(CGRectEqualToRect(decoded.extent, CGRectMake(0, 0, width, height)));
    for (int i = 0; i < 4; ++i) {
        // Core Image coordinates start at the bottom left.
        int x = (i % 2 ? 3 : 1) * width / 4;
        int y = (i < 2 ? 3 : 1) * height / 4;
        uint8_t rgba[4];
        [renderer render:decoded toBitmap:rgba rowBytes:4 bounds:CGRectMake(x, y, 1, 1)
                  format:kCIFormatRGBA8 colorSpace:space];
        for (int c = 0; c < 3; ++c) assert(abs(rgba[c] - levels[i]) <= 10);
    }
}

int main(void) {
    @autoreleasepool {
        CIContext *renderer = [CIContext contextWithOptions:@{kCIContextUseSoftwareRenderer:@YES}];
        CGColorSpaceRef space = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
        SyntheticVideo *video = [SyntheticVideo new];
        const uint8_t upright[] = {0, 85, 170, 255};
        [video setLevels:upright];
        assert(![video jpeg:80 height:120]);
        check(video, renderer, space, 80, 120, 1, upright);
        check(video, renderer, space, 80, 120, 3, (uint8_t[]){255, 170, 85, 0});
        check(video, renderer, space, 160, 240, 1, upright);
        assert(![video jpeg:80 height:120]);
        check(video, renderer, space, 160, 240, 3, (uint8_t[]){255, 170, 85, 0});
        check(video, renderer, space, 240, 160, 6, (uint8_t[]){170, 0, 255, 85});
        check(video, renderer, space, 240, 160, 8, (uint8_t[]){85, 255, 0, 170});
        check(video, renderer, space, 160, 160, 0, upright);
        check(video, renderer, space, 160, 240, 1, upright);
        const uint8_t blank[] = {0, 0, 0, 0};
        [video setLevels:blank];
        check(video, renderer, space, 160, 240, 0, blank);
        check(video, renderer, space, 80, 120, 0, blank);
        CGColorSpaceRelease(space);
        puts("PFVideo validation passed");
    }
    return 0;
}
