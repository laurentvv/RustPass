#include "frame_plan.h"
#include <assert.h>

int main(void) {
    unsigned retries = 0;
    for (unsigned i = 0; i < 12; ++i) assert(rp_should_retry(&retries, true));
    assert(!rp_should_retry(&retries, true));
    assert(!rp_should_retry(&retries, false));
    assert(retries == 0 && rp_should_retry(&retries, true));
    RPSize empty = {0}, normal = {1240, 760}, retina = {2480, 1520};
    RPFramePlan a = rp_plan(true, true, false, normal, normal, empty, 1, 8192);
    RPFramePlan b = rp_plan(true, true, false, retina, retina, empty, 2, 8192);
    assert(a.action == RP_SUBMIT && b.action == RP_SUBMIT);
    assert(a.width_points == 1240 && b.width_points == a.width_points);
    assert(a.height_points == 760 && b.height_points == a.height_points);
    assert(b.bgra_bytes == 4 * a.bgra_bytes);
    assert(rp_plan(false, false, false, empty, empty, empty, 0, 0).action == RP_DIRECT);
    assert(rp_plan(true, false, false, normal, normal, empty, 1, 8192).action == RP_COVER);
    assert(rp_plan(true, true, false, retina, retina, empty, 2, 2048).action == RP_COVER);
    assert(rp_plan(true, true, false, normal, normal, empty, NAN, 8192).action == RP_COVER);
    assert(rp_plan(true, true, true, normal, retina, empty, 2, 8192).action == RP_RETRY);
    assert(rp_plan(true, true, true, empty, empty, empty, 1, 8192).action == RP_RETRY);
    RPSize cap = a.capacity;
    for (unsigned i = 0; i <= 2400; ++i) {
        unsigned delta = i < 1200 ? i : 2400 - i;
        RPSize size = {normal.width + delta, normal.height + delta / 2};
        RPFramePlan p = rp_plan(true, true, true, size, size, cap, 1, 2500);
        assert(p.action == RP_SUBMIT);
        assert(p.surface.width >= size.width && p.surface.height >= size.height);
        assert(p.surface.width >= cap.width && p.surface.height >= cap.height);
        assert(p.surface.width <= 2500 && p.surface.height <= 2500);
        cap = p.capacity;
    }
    RPFramePlan settled = rp_plan(true, true, false, normal, normal, cap, 1, 2500);
    assert(settled.capacity.width == a.capacity.width && settled.capacity.height == a.capacity.height);
    assert(settled.bgra_bytes == a.bgra_bytes);
}
