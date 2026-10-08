"""L5/L6 runtime evidence checks, separate from A-tier/RC publication."""
import math


def _seconds(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def check_runtime(card, build_id, installed, capture, scenes):
    if card not in {'L5', 'L6'}:
        raise ValueError('L5_OR_L6_REQUIRED')
    reasons = []
    if (installed.get('decision') != 'INSTALLED_BYTES_VERIFIED'
            or installed.get('build_id') != build_id or installed.get('configuration') != 'product'):
        reasons.append('SAME_BUILD_PRODUCT_INSTALLATION_REQUIRED')
    if (capture.get('decision') != 'PASS' or capture.get('reason_codes') != []
            or capture.get('build_id') != build_id or capture.get('stop') != 'DELIBERATE'
            or type(capture.get('first_pid')) is not int or capture['first_pid'] <= 0
            or not _seconds(capture.get('metric_duration_seconds'))
            or any(type(capture.get(k)) is not int or capture[k] <= 0
                   for k in ('metric_samples', 'frame_samples', 'collector_records'))):
        reasons.append('COMPLETE_PRODUCT_CAPTURE_REQUIRED')
    if card == 'L6' and (not _seconds(capture.get('metric_duration_seconds'))
                         or capture['metric_duration_seconds'] < 900):
        reasons.append('M5_FIFTEEN_MINUTES_REQUIRED')
    # Observations are independent attestations tied to the captured process
    # and the predeclared route; they must not be used to retime its inputs.
    if (scenes.get('build_id') != build_id or scenes.get('first_pid') != capture.get('first_pid')
            or scenes.get('owner_replies_affect_timing') is not False
            or scenes.get('same_first_process') is not True):
        reasons.append('SCENE_PROCESS_AND_TIMING_BINDING_REQUIRED')
    observations = scenes.get('observations', [])
    expected = ['menu', 'battle', 'battle'] if card == 'L5' else ['menu', 'battle', 'menu', 'battle']
    if (not isinstance(observations, list) or len(observations) != len(expected)
            or any(not isinstance(row, dict) or row.get('scene') != name
                   or row.get('confirmed') is not True or not _seconds(row.get('elapsed_seconds'))
                   for row, name in zip(observations, expected))):
        reasons.append('REQUIRED_SCENES_UNCONFIRMED')
    else:
        times = [row['elapsed_seconds'] for row in observations]
        if any(b <= a for a, b in zip(times, times[1:])) or (
                _seconds(capture.get('metric_duration_seconds')) and times[-1] > capture['metric_duration_seconds']):
            reasons.append('SCENE_TIMING_INVALID')
        if card == 'L5' and times[2] - times[1] < 60:
            reasons.append('M4_SIXTY_SECOND_BATTLE_REQUIRED')
    return dict(schema='armport_sr_live_parity_runtime_v1', card=card, build_id=build_id,
                decision='FAIL' if reasons else 'PASS', reason_codes=sorted(set(reasons)),
                exact_pc_promotion=0, a_tier='NOT_PROVIDED', release_candidate='NOT_DECLARED')
