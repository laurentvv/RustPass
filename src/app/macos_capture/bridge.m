#define GL_SILENCE_DEPRECATION
#import <AppKit/AppKit.h>
#import <QuartzCore/QuartzCore.h>
#import <AVFoundation/AVFoundation.h>
#import <OpenGL/gl3.h>
#import <OpenGL/OpenGL.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>

static NSString *captionTitle, *captionFirst, *captionSecond;

@interface RPCaptureView : NSView
@end
@implementation RPCaptureView
- (NSView *)hitTest:(NSPoint)p { return nil; }
- (void)drawRect:(NSRect)rect {
    [[NSColor colorWithSRGBRed:.012 green:.094 blue:.08 alpha:1] setFill];
    NSRectFill(self.bounds);
    CGFloat x=NSMidX(self.bounds), y=NSMidY(self.bounds)+30;
    NSColor *mint=[NSColor colorWithSRGBRed:.28 green:.98 blue:.83 alpha:1];
    [mint setFill];
    [[NSBezierPath bezierPathWithOvalInRect:NSMakeRect(x-21,y+20,42,42)] fill];
    NSBezierPath *foot=[NSBezierPath bezierPath];
    [foot moveToPoint:NSMakePoint(x-16,y+30)];
    [foot lineToPoint:NSMakePoint(x+16,y+30)];
    [foot lineToPoint:NSMakePoint(x+23,y+2)];
    [foot lineToPoint:NSMakePoint(x-23,y+2)];
    [foot closePath]; [foot fill];
    [[NSColor colorWithSRGBRed:.012 green:.094 blue:.08 alpha:1] setFill];
    [[NSBezierPath bezierPathWithOvalInRect:NSMakeRect(x-10,y+31,20,20)] fill];
    NSRectFill(NSMakeRect(x-6,y+13,12,24));
    for(int i=0;i<2;i++){
        NSString *s=i?captionTitle:@"RustPass";
        NSDictionary *attrs=@{NSFontAttributeName:[NSFont systemFontOfSize:i?16:24 weight:NSFontWeightSemibold],
            NSForegroundColorAttributeName:i?mint:NSColor.whiteColor};
        [s drawAtPoint:NSMakePoint(x-[s sizeWithAttributes:attrs].width/2,y-(i?70:46)) withAttributes:attrs];
    }
    // The capture card never includes a filename, username or vault state.
    NSString *line1=captionFirst, *line2=captionSecond;
    NSMutableParagraphStyle *style=[NSMutableParagraphStyle new];
    style.alignment=NSTextAlignmentCenter;
    style.lineSpacing=3;
    NSDictionary *caption=@{NSFontAttributeName:[NSFont systemFontOfSize:14 weight:NSFontWeightRegular],
        NSForegroundColorAttributeName:[NSColor colorWithSRGBRed:.74 green:.85 blue:.82 alpha:1],
        NSParagraphStyleAttributeName:style};
    CGFloat width=MIN(560.0,MAX(1.0,NSWidth(self.bounds)-40));
    NSString *message=[NSString stringWithFormat:@"%@\n%@",line1,line2];
    NSStringDrawingOptions opts=NSStringDrawingUsesLineFragmentOrigin|NSStringDrawingUsesFontLeading;
    CGFloat height=ceil([message boundingRectWithSize:NSMakeSize(width,CGFLOAT_MAX)
                                         options:opts attributes:caption context:nil].size.height)+2;
    [message drawWithRect:NSMakeRect(x-width/2,y-84-height,width,height)
                  options:opts attributes:caption context:nil];
}
@end

static __weak NSView *rpHost;
static RPCaptureView *cover;
// Let AppKit anchor the video canvas in view coordinates. Never reposition the
// video sublayer in a changing Core Animation coordinate system during a drag.
static NSView *canvas;
static NSView *previousCanvas;
static AVSampleBufferDisplayLayer *video;
static AVSampleBufferDisplayLayer *previousVideo;
static CGFloat surfaceScale;
static unsigned surfaceW, surfaceH;
static double heldSince, readySince;
static unsigned overlapSamples;
static BOOL hasSample;

static BOOL firstFrame(AVSampleBufferDisplayLayer *layer) {
    if (@available(macOS 14.4, *)) return layer && layer.readyForDisplay;
    return NO;
}

static void releasePrevious(void) {
    [previousVideo removeFromSuperlayer];
    [previousCanvas removeFromSuperview];
    previousVideo=nil;
    previousCanvas=nil;
    readySince=0;
    overlapSamples=0;
}

// A ready sample is not a presentation fence. Keep the protected backing
// surface through a short overlap, without blocking the AppKit main thread.
static int transition(double now, int ready) {
    if(!ready) readySince=0;
    else if(readySince==0) readySince=now;
    if(ready && overlapSamples>=2 && now-readySince>=0.035) return 1;
    if(now-heldSince>=0.120) return -1;
    return 0;
}

static void promoteIfReady(void) {
    if(!previousCanvas) return;
    double now=CACurrentMediaTime();
    int state=transition(now,hasSample && firstFrame(video));
    if(!state) return;
    [CATransaction begin]; [CATransaction setDisableActions:YES];
    releasePrevious();
    [CATransaction commit];
}
static GLuint fbo, color;
static unsigned W,H,capW,capH;
static GLuint flipFBO,flipColor;
static CVPixelBufferPoolRef pool;
static unsigned poolW,poolH;
static BOOL resizing;
static double resizeUntil;
static unsigned reads;
static double readMs;
static int settle;
static unsigned retryCount;
static BOOL needsRetry;
static unsigned hostW,hostH;
static CGFloat lastScale;
static unsigned outW,outH;
static CGLContextObj context;
static BOOL baseline=YES;
static int64_t tick;

#include "frame_plan.h"
static RPFramePlan plan;
static BOOL discardFrame;
static BOOL retryFrame;

static void releaseTargets(void) {
    // Never delete names from a different GL context. A retired context
    // owns its remaining resources until the system destroys it.
    if (context && CGLGetCurrentContext() == context) {
        GLuint buffers[] = {fbo, flipFBO};
        GLuint storage[] = {color, flipColor};
        glDeleteFramebuffers(2, buffers);
        glDeleteRenderbuffers(2, storage);
    }
    context = NULL;
    fbo = flipFBO = color = flipColor = 0;
    W = H = capW = capH = outW = outH = 0;
    hostW = hostH = 0;
    lastScale = resizeUntil = 0;
    resizing = needsRetry = NO;
    reads = 0;
    readMs = 0;
}

static void detachSurface(void) {
    releaseTargets();
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    releasePrevious();
    [video removeFromSuperlayer];
    video=nil; hasSample=NO;
    [canvas removeFromSuperview]; canvas=nil;
    [cover removeFromSuperview]; cover=nil;
    [CATransaction commit];
    if(pool){ CVPixelBufferPoolRelease(pool); pool=NULL; }
}

void rp_mode(int enabled) {
    settle=3; retryCount=0;
    baseline=!enabled;
    if(baseline) detachSurface();
}

static int beginFrame(void *ptr, unsigned w, unsigned h) {
    @autoreleasepool {
        double start=CACurrentMediaTime();
        if(![NSThread isMainThread] || !w || !h || w>16384 || h>16384) return 0;
        if (context && CGLGetCurrentContext() != context) {
            detachSurface();
            retryCount = 0;
        }
        NSView *host=(__bridge NSView *)ptr;
        BOOL wasResizing=resizing;
        // A brief grace period also covers window managers without continuous AppKit flags.
        if(W && H && (w!=W || h!=H)) resizeUntil=start+0.095;
        resizing=host.inLiveResize || host.window.inLiveResize || start<resizeUntil;
        CGFloat scale=host.window.backingScaleFactor;

        if(!host.window || !isfinite(scale) || scale<1) return 0;
        NSRect px=[host convertRectToBacking:host.bounds];
        unsigned hw=(unsigned)llround(px.size.width), hh=(unsigned)llround(px.size.height);
        if(w!=W || h!=H || hw!=hostW || hh!=hostH || scale!=lastScale || wasResizing!=resizing){
            settle=3;
        }
        hostW=hw; hostH=hh; lastScale=scale; needsRetry=NO;

        GLint limit=0;
        glGetIntegerv(GL_MAX_RENDERBUFFER_SIZE,&limit);
        if(limit<=0) return 0;
        plan=rp_plan(true,true,resizing,(RPSize){w,h},(RPSize){hw,hh},
                     (RPSize){capW,capH},scale,(uint32_t)limit);
        if(plan.action==RP_RETRY) { retryFrame=YES; return 0; }
        if(plan.action!=RP_SUBMIT) return 0;
        if(!context) {
            context=CGLGetCurrentContext();

            glGenFramebuffers(1,&fbo);
            glGenRenderbuffers(1,&color);
            glGenFramebuffers(1,&flipFBO);
            glGenRenderbuffers(1,&flipColor);
            if(!(flipFBO && flipColor)) return 0;
        }
        if(!cover){
            cover=[[RPCaptureView alloc] initWithFrame:host.bounds];
            cover.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;
            cover.wantsLayer=YES;
            [host addSubview:cover];
            [cover setNeedsDisplay:YES];
        }
        if(!context || context!=CGLGetCurrentContext() || !fbo || !color || !flipFBO || !flipColor || cover.superview!=host) return 0;
        glBindFramebuffer(GL_FRAMEBUFFER,fbo);
        if(w!=W || h!=H) [cover setNeedsDisplay:YES];
        W=w; H=h;
        // Hysteresis avoids per-pixel GL reallocations during a drag.

        if(capW!=plan.capacity.width || capH!=plan.capacity.height) {
            capW=plan.capacity.width;
            capH=plan.capacity.height;
            {
                glBindFramebuffer(GL_FRAMEBUFFER,flipFBO);
                glBindRenderbuffer(GL_RENDERBUFFER,flipColor);
                glRenderbufferStorage(GL_RENDERBUFFER,GL_RGBA8,capW,capH);
                glFramebufferRenderbuffer(GL_FRAMEBUFFER,GL_COLOR_ATTACHMENT0,GL_RENDERBUFFER,flipColor);
                if(!(glCheckFramebufferStatus(GL_FRAMEBUFFER)==GL_FRAMEBUFFER_COMPLETE)) return 0;
            }
            glBindFramebuffer(GL_FRAMEBUFFER,fbo);
            glBindRenderbuffer(GL_RENDERBUFFER,color);
            glRenderbufferStorage(GL_RENDERBUFFER,GL_RGBA8,capW,capH);
            glFramebufferRenderbuffer(GL_FRAMEBUFFER,GL_COLOR_ATTACHMENT0,GL_RENDERBUFFER,color);
            glBindRenderbuffer(GL_RENDERBUFFER,0);
        }
        promoteIfReady();
        [CATransaction begin]; [CATransaction setDisableActions:YES];
        outW=plan.surface.width;
        outH=plan.surface.height;
        // Never assign a different pixel size to a layer containing an earlier frame.
        if(!video || surfaceW!=outW || surfaceH!=outH || surfaceScale!=scale){
            // A fast second resize may need the just-presented surface as backing.
            if(previousCanvas && hasSample && firstFrame(video) && readySince>0 &&
               CACurrentMediaTime()-readySince>=0.017 && overlapSamples>=2) {
                releasePrevious();
            }
            if(video && !previousCanvas && hasSample && firstFrame(video)){
                previousCanvas=canvas; previousVideo=video; heldSince=CACurrentMediaTime();
            } else if(video){
                if(previousCanvas) { readySince=0; overlapSamples=0; }
                [video removeFromSuperlayer];
                [canvas removeFromSuperview];
            }
            surfaceW=outW; surfaceH=outH; surfaceScale=scale; hasSample=NO;
            canvas=[[NSView alloc] initWithFrame:cover.bounds];
            canvas.wantsLayer=YES;
            canvas.autoresizingMask=NSViewMaxXMargin | (cover.isFlipped?NSViewMaxYMargin:NSViewMinYMargin);
            if(previousCanvas) [cover addSubview:canvas positioned:NSWindowAbove relativeTo:previousCanvas];
            else [cover addSubview:canvas];
            video=[AVSampleBufferDisplayLayer layer];
            video.preventsCapture=YES;
            video.videoGravity=AVLayerVideoGravityResize;
            [canvas.layer addSublayer:video];
        }
        cover.frame=host.bounds;
        cover.layer.masksToBounds=YES;
        // Only a submitted sample may change the bounds of the video.
        video.autoresizingMask=0;
        [CATransaction commit];
        if(!video || !video.preventsCapture || !canvas.layer || video.superlayer!=canvas.layer) return 0;
        if(!(outW>=W && outH>=H && outW<=capW && outH<=capH)) return 0;
        GLint bound=0;
        glGetIntegerv(GL_FRAMEBUFFER_BINDING,&bound);
        return bound==(GLint)fbo && glCheckFramebufferStatus(GL_FRAMEBUFFER)==GL_FRAMEBUFFER_COMPLETE && glGetError()==GL_NO_ERROR;
    }
}

static BOOL submit(void) {
    AVSampleBufferVideoRenderer *renderer=video.sampleBufferRenderer;
    if(!renderer || renderer.status==AVQueuedSampleBufferRenderingStatusFailed) return NO;
    if(![renderer isReadyForMoreMediaData]) { needsRetry=YES; return YES; }
    CVPixelBufferRef pb=NULL;
    CMVideoFormatDescriptionRef desc=NULL;
    CMSampleBufferRef sample=NULL;
    BOOL locked=NO, ok=NO;
    // All exits from the submission block release partially constructed objects.
    do {
        {
            if(!pool || poolW!=outW || poolH!=outH){
                if(pool) CVPixelBufferPoolRelease(pool);
                pool=NULL;
                NSDictionary *spec=@{(__bridge NSString *)kCVPixelBufferWidthKey:@(outW),
                    (__bridge NSString *)kCVPixelBufferHeightKey:@(outH),
                    (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey:@(kCVPixelFormatType_32BGRA),
                    (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey:@{}};
                if(!(CVPixelBufferPoolCreate(NULL,NULL,(__bridge CFDictionaryRef)spec,&pool)==0)) break;
                poolW=outW; poolH=outH;
            }
            if(!(CVPixelBufferPoolCreatePixelBuffer(NULL,pool,&pb)==0)) break;
        }
        double readStart=CACurrentMediaTime();
        {
            glDisable(GL_SCISSOR_TEST);
            glBindFramebuffer(GL_DRAW_FRAMEBUFFER,flipFBO);
            if(outW!=W || outH!=H){
                glClearColor(.012,.094,.08,1);
                glClear(GL_COLOR_BUFFER_BIT);
            }
            glBlitFramebuffer(0,0,W,H,0,H,W,0,GL_COLOR_BUFFER_BIT,GL_NEAREST);
            glBindFramebuffer(GL_FRAMEBUFFER,flipFBO);
            if(!(glGetError()==GL_NO_ERROR)) break;
        }
        if(!(CVPixelBufferGetWidth(pb)==outW && CVPixelBufferGetHeight(pb)==outH)) break;
        if(!(CVPixelBufferLockBaseAddress(pb,0)==0)) break;
        locked=YES;
        size_t stride=CVPixelBufferGetBytesPerRow(pb);
        unsigned char *base=CVPixelBufferGetBaseAddress(pb);
        if(!(base && stride>=outW*4 && stride%4==0)) break;
        GLint prior;
        glGetIntegerv(GL_PACK_ROW_LENGTH,&prior);
        glPixelStorei(GL_PACK_ROW_LENGTH,(GLint)(stride/4));
        glReadPixels(0,0,outW,outH,GL_BGRA,GL_UNSIGNED_BYTE,base);
        glPixelStorei(GL_PACK_ROW_LENGTH,prior);
        if(!(glGetError()==GL_NO_ERROR)) break;
        if(getenv("RUSTPASS_CAPTURE_STATS")) {
            readMs+=(CACurrentMediaTime()-readStart)*1000;
            if(++reads==120) {
                fprintf(stderr,"Capture: %ux%u, %zu bytes, mean flip/read %.2f ms (120 frames)\n",
                        outW,outH,stride*outH,readMs/reads);
                reads=0; readMs=0;
            }
        }
        CVPixelBufferUnlockBaseAddress(pb,0); locked=NO;

        if(!(CMVideoFormatDescriptionCreateForImageBuffer(NULL,pb,&desc)==0)) break;
        CMSampleTimingInfo timing={kCMTimeInvalid,CMTimeMake(++tick,600),kCMTimeInvalid};

        if(!(CMSampleBufferCreateReadyWithImageBuffer(NULL,pb,desc,&timing,&sample)==0)) break;
        CFArrayRef arr=CMSampleBufferGetSampleAttachmentsArray(sample,true);
        if(!(arr && CFArrayGetCount(arr)>0)) break;
        CFDictionarySetValue((CFMutableDictionaryRef)CFArrayGetValueAtIndex(arr,0),kCMSampleAttachmentKey_DisplayImmediately,kCFBooleanTrue);
        // Pair geometry and enqueue in the same transaction. AVFoundation still presents asynchronously.
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        video.contentsScale=lastScale;
        CGFloat cw=plan.width_points, ch=plan.height_points;
        NSRect b=cover.bounds;
        CGFloat y=cover.isFlipped?NSMinY(b):NSMaxY(b)-ch;
        NSRect target=NSMakeRect(NSMinX(b),y,cw,ch);
        if(!NSEqualRects(canvas.frame,target)) canvas.frame=target;
        CGRect full=CGRectMake(0,0,cw,ch);
        if(!CGRectEqualToRect(video.frame,full)){
            video.frame=full;
        }
        [renderer enqueueSampleBuffer:sample];
        hasSample=YES;
        if(previousCanvas) overlapSamples++;
        [CATransaction commit];

        ok=YES;
    } while(0);
    if(locked) CVPixelBufferUnlockBaseAddress(pb,0);
    if(sample) CFRelease(sample);
    if(desc) CFRelease(desc);
    if(pb) CVPixelBufferRelease(pb);
    return ok;
}

void rp_caption(const unsigned char *title, size_t titleLen, const unsigned char *a, size_t aLen,
                const unsigned char *b, size_t bLen) {
    // The registry stores immutable strings for the lifetime of the process.
    static const unsigned char *lastTitle, *lastA, *lastB;
    static size_t lastTitleLen, lastALen, lastBLen;
    if (title==lastTitle && a==lastA && b==lastB &&
        titleLen==lastTitleLen && aLen==lastALen && bLen==lastBLen) return;
    lastTitleLen=titleLen; lastALen=aLen; lastBLen=bLen;
    captionTitle=[[NSString alloc] initWithBytes:title length:titleLen encoding:NSUTF8StringEncoding];
    captionFirst=[[NSString alloc] initWithBytes:a length:aLen encoding:NSUTF8StringEncoding];
    captionSecond=[[NSString alloc] initWithBytes:b length:bLen encoding:NSUTF8StringEncoding];
    lastTitle=title; lastA=a; lastB=b;
    [cover setNeedsDisplay:YES];
}

void rp_attach(void *ptr) {
    rpHost=(__bridge NSView *)ptr;
}

// The Glow painter continues through its mesh list after a callback returns.
// Suppress all rasterization if the protected target could not be bound.
void rp_start(unsigned w, unsigned h) {
    NSView *host=rpHost;
    retryFrame=NO;
    discardFrame=YES;
    if (@available(macOS 14.4, *)) {
        if(host && !baseline && [NSThread isMainThread] && CGLGetCurrentContext())
            discardFrame=!beginFrame((__bridge void *)host,w,h);
    }
#ifdef RP_ALLOW_TEST_FAILURE
    if(getenv("RUSTPASS_CAPTURE_TEST_FAILURE")) {
        discardFrame=YES;
        retryFrame=NO;
    }
#endif
    if(discardFrame) {
        glEnable(GL_RASTERIZER_DISCARD);
        return;
    }
    glDisable(GL_SCISSOR_TEST);
    glClearColor(.012,.094,.08,1);
    glClear(GL_COLOR_BUFFER_BIT);
}

int rp_finish(void) {
    @autoreleasepool {
        BOOL ok=retryFrame;
        if(discardFrame) {
            glDisable(GL_RASTERIZER_DISCARD);
        } else {
            GLint bound=0;
            glGetIntegerv(GL_FRAMEBUFFER_BINDING,&bound);
            ok=bound==(GLint)fbo && submit();
        }
        glBindFramebuffer(GL_FRAMEBUFFER,0);
        glDisable(GL_SCISSOR_TEST);
        glClearColor(.012,.094,.08,1);
        glClear(GL_COLOR_BUFFER_BIT);
        BOOL waiting=retryFrame || needsRetry;
        if(ok && rp_should_retry(&retryCount,waiting)) return 16;
        if(!ok || waiting) {
            detachSurface();
            return -1;
        }
        promoteIfReady();
        if(previousCanvas) return 8;
        if(resizing) return 16;
        if(settle>0) { --settle; return settle==0?90:30; }
        return 0;
    }
}
