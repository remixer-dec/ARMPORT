"""Expand atomic region observation points for the runtime signal PC map."""
from .errors import InputError


def cold_extent(record):
    """Validate both legacy interleaved and nonlocal, explicitly bounded cold PCs."""
    region = record.get('engine_region', {})
    low, high = record['host_start'], record['host_end']
    offset = region.get('cold_offset')
    if type(offset) is not int or offset<=0 or offset%4:
        raise InputError('SR_ENGINE_OBSERVATION: invalid cold offset')
    if region.get('outlined') is True:
        end = region.get('cold_end_offset')
        if (type(end) is not int or end%4 or not high-low<=offset<end):
            raise InputError('SR_ENGINE_OBSERVATION: invalid outlined cold extent')
        return low+offset, low+end
    if not offset<high-low:
        raise InputError('SR_ENGINE_OBSERVATION: invalid interleaved cold extent')
    return low+offset, high


def observation_records(record):
    region = record.get('engine_region', {})
    outlined = region.get('outlined') is True
    low, high = record['host_start'], record['host_end']
    cold = cold_extent(record) if region else None
    cold_record = dict(record,host_start=cold[0],host_end=cold[1]) if cold else None
    if 'observation_offset' not in region:
        return (record,cold_record) if outlined else (record,)
    offset = region['observation_offset']
    fast_end = high if outlined else cold[0]
    if (type(offset) is not int or not low < low+offset < fast_end or offset % 4
            or region.get('observation_isa') not in {'A32','T16','T32'}
            or region.get('observation_size') not in {2,4}):
        raise InputError('SR_ENGINE_OBSERVATION: invalid atomic observation point')
    return (dict(record,host_end=low+offset),
            dict(record,host_start=low+offset,host_end=fast_end,
                 guest_pc=record['guest_pc']-record['rva']+region['observation_rva'],
                 isa=region['observation_isa'],size=region['observation_size']),
            cold_record)
