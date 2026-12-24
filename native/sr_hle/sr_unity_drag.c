/* Finger movement for games that move something by Touch.deltaPosition in
 * FixedUpdate. Fixed steps run at their own rate, while Unity reports movement
 * per drawn frame, and older versions only that of the last event in it. Most
 * of a swipe is then lost, or counted twice. In a fixed step this reports how
 * far the finger is from where the previous fixed step saw it, times a speed.
 */
#include "sr_hle_internal.h"

#include <string.h>

#define FINGERS 16U
enum { PHASE_MOVED = 1, PHASE_STATIONARY = 2 };

static struct finger { uint32_t id; float time, position[2], delta[2], rest[2]; bool used; } fingers[FINGERS];

static float engine_time(struct sr_hle_frame *frame, uint32_t function) {
    struct sr_guest_call call = {.target = function};
    if (sr_rt_call_guest(&call) != SR_CALL_OK) sr_hle_fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
    float value;
    memcpy(&value, &call.result[0], sizeof(value));
    return value;
}

static struct finger *finger_of(uint32_t id) {
    struct finger *oldest = fingers;
    for (struct finger *f = fingers; f < fingers + FINGERS; ++f) {
        if (f->used && f->id == id) return f;
        if (!f->used || (oldest->used && f->time < oldest->time)) oldest = f;
    }
    *oldest = (struct finger){.id = id};
    return oldest;
}

/* Unity only calls this from its main thread. */
void sr_rt_hle_unity_touch(struct sr_hle_frame *frame) {
    const struct sr_hle_touch_drag *drag = &sr_hle_touch_drag;
    const uint32_t touch = frame->core[drag->result_first ? 0 : 1];
    struct sr_guest_call call = {.target = drag->get_touch, .arguments = {
        frame->core[0], frame->core[1], frame->core[2], frame->core[3]}};
    if (sr_rt_call_guest(&call) != SR_CALL_OK) { sr_hle_fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return; }
    frame->result[0] = call.result[0];
    frame->result[1] = call.result[1];
    /* Time.deltaTime is the length of the step only while one runs. */
    const float step = engine_time(frame, drag->fixed_delta_time);
    if (frame->status != 0 || step != engine_time(frame, drag->delta_time)) return;
    const float now = engine_time(frame, drag->time);
    uint8_t *fields = sr_hle_guest(frame, touch, drag->delta + 20U, true);
    if (fields == NULL) return;
    uint32_t id, phase;
    float position[2];
    memcpy(&id, fields, sizeof(id));
    memcpy(position, fields + drag->position, sizeof(position));
    /* After the movement come its duration, the tap count and the phase. */
    memcpy(&phase, fields + drag->delta + 16U, sizeof(phase));

    struct finger *f = finger_of(id);
    if (!f->used || now != f->time) {
        const bool held = f->used && now > f->time && now - f->time < 1.5F * step && phase != 0;
        for (int axis = 0; axis < 2; ++axis) {
            /* Whole pixels, because games add the movement to an integer. */
            const float moved = held ? (position[axis] - f->position[axis]) * drag->speed + f->rest[axis] : 0;
            f->delta[axis] = (float)(int32_t)moved;
            f->rest[axis] = moved - f->delta[axis];
            f->position[axis] = position[axis];
        }
        f->time = now;
        f->used = true;
    }
    memcpy(fields + drag->delta, f->delta, sizeof(f->delta));
    memcpy(fields + drag->delta + 8U, &step, sizeof(step));
    if (phase == PHASE_STATIONARY && (f->delta[0] != 0 || f->delta[1] != 0)) {
        phase = PHASE_MOVED;
        memcpy(fields + drag->delta + 16U, &phase, sizeof(phase));
    }
}

int sr_rt_hle_touch_drag(const struct sr_runtime_tables *tables) {
    if (&sr_hle_touch_drag == NULL) return 0;
    return sr_rt_replace_engine_function(tables, sr_hle_touch_drag.slot, sr_hle_touch_drag.get_touch,
                                         sr_rt_register_hostcall(sr_hle_touch_drag.bridge));
}
