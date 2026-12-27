// Geometry for the experimental macOS capture bridge. No AppKit or GL calls.
#ifndef RUSTPASS_FRAME_PLAN_H
#define RUSTPASS_FRAME_PLAN_H
#include <math.h>
#include <stdbool.h>
#include <stdint.h>

typedef struct { uint32_t width, height; } RPSize;
typedef enum {
    RP_DIRECT,      // Only allowed after explicit opt-out.
    RP_COVER,       // Drop the frame and display the non-sensitive cover.
    RP_RETRY,       // Keep the protected layer while geometry settles.
    RP_SUBMIT
} RPAction;
typedef struct {
    RPAction action;
    RPSize capacity, surface;
    double width_points, height_points;
    uint64_t bgra_bytes; // Minimum readback traffic, excluding row padding.
} RPFramePlan;

static inline uint32_t rp_bucket(uint32_t pixels) {
    return (pixels + 255u) & ~255u;
}

// All input sizes are physical pixels. Pass the last successful allocation,
// never a requested but failed allocation. Reset capacity on GL context change.
static inline RPFramePlan rp_plan(bool enabled, bool renderer_ok, bool resizing,
                                  RPSize frame, RPSize backing, RPSize capacity,
                                  double scale, uint32_t hardware_limit) {
    if (!enabled) return (RPFramePlan){ .action = RP_DIRECT };
    const uint32_t limit = hardware_limit < 16384 ? hardware_limit : 16384;
    if (!renderer_ok || !isfinite(scale) || scale < 1 ||
        frame.width > limit || frame.height > limit ||
        capacity.width > limit || capacity.height > limit)
        return (RPFramePlan){ .action = RP_COVER };
    if (!frame.width || !frame.height ||
        frame.width != backing.width || frame.height != backing.height)
        return (RPFramePlan){ .action = RP_RETRY };

    if (frame.width > capacity.width || frame.height > capacity.height ||
        (!resizing && (capacity.width > frame.width + 512 ||
                       capacity.height > frame.height + 512))) {
        if (!resizing || frame.width > capacity.width)
            capacity.width = rp_bucket(frame.width);
        if (!resizing || frame.height > capacity.height)
            capacity.height = rp_bucket(frame.height);
        if (capacity.width > limit) capacity.width = limit;
        if (capacity.height > limit) capacity.height = limit;
    }
    RPSize surface = resizing ? capacity : frame;
    return (RPFramePlan){
        .action = RP_SUBMIT, .capacity = capacity, .surface = surface,
        .width_points = surface.width / scale,
        .height_points = surface.height / scale,
        .bgra_bytes = UINT64_C(4) * surface.width * surface.height
    };
}
// A persistent size mismatch or a busy AV renderer must not loop forever.
static inline bool rp_should_retry(unsigned *retries, bool waiting) {
    if (!waiting) {
        *retries = 0;
        return false;
    }
    if (*retries >= 12) return false;
    ++*retries;
    return true;
}
#endif
