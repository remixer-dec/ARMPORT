"""Source-decoded proof and observation boundaries for sticky host FP status.

This policy never masks comparison results. Scalar operations retain their
existing arithmetic and exception handling; only the final sticky-status fold
may move. Environment-changing operations, NEON and unknown instructions keep
their original handling.
"""
from collections import Counter
import re

from .sr_decode import SysReg, UnsupportedEncoding
from .sr_decode_types import VReg
from .sr_decode_status import excludes_fp_status_access
from .sr_template_core import TemplateInstance
from .sr_templates_ctl import ControlUnsupported, decode_instance
from .sr_fp_status_asm import fp_status_lines

STATUS_MASK = 0x0800009f
# This vocabulary is part of the emission metadata contract. Keep producers
# and structural admission on one definition; execution replay still owns
# qualification of every changed body.
FP_STATUS_LIVENESS_RULES = frozenset({
    'lazy-scalar-status', 'lazy-compare-status', 'coalesced-eager-status',
    'fp-status-observation',
    'lazy-guest-transfer',
    # Cumulative status is unobserved (sr_guest_optimizations, T2).
    'unobserved-status',
})
_PREDICATED_STATUS_RULES = FP_STATUS_LIVENESS_RULES - {'fp-status-observation'}
_EXACT_SCALAR = frozenset({'vabs', 'vadd', 'vsub', 'vmul', 'vdiv', 'vneg',
                          'vnmul', 'vsqrt', 'vmla', 'vmls', 'vnmla', 'vnmls'})
# Allocation and status deferral have different admission rules. In particular,
# adding conversions here must not admit them to arithmetic register regions.
_DEFERRED_SCALAR = _EXACT_SCALAR | {'vcvt', 'vcvtr', 'vfma', 'vfms'}


def library_status_proof(functions, source, image_base, *, progress_callback=None):
    from elftools.elf.elffile import ELFFile
    with source.open('rb') as handle:
        symbols = ELFFile(handle).get_section_by_name('.dynsym')
        imports = [row.name for row in symbols.iter_symbols()
                   if row.name and row['st_shndx'] == 'SHN_UNDEF'] if symbols else []
    return prove_no_status_readers((pc for fn in functions for pc in fn.pcs),
                                  imports, image_base=image_base,
                                  progress_callback=progress_callback,
                                  total=sum(len(fn.pcs) for fn in functions))


_STATUS_CACHE_FILE = "fp-status-proof.json"


def emission_analysis_inputs(library):
    inputs = {"source": library.source, "packets": library.packets, "census": library.census}
    if library.executable_ownership is not None:
        inputs["ownership"] = library.executable_ownership
    return inputs


def bind_library_status_cache(library, cache_root):
    from pathlib import Path

    from .sr_static_stage_cache import StaticStageCache

    # Bind the packet loader and preparation as well as the proof's code.
    return StaticStageCache(
        stage="sr-emit-fp-status-proof",
        parameters={"library": library.name, "image_base": library.image_base,
                    "patchable_spans": [list(span) for span in library.patchable_spans]},
        inputs=emission_analysis_inputs(library), script=Path(__file__).with_name("sr_function.py"),
        files=(_STATUS_CACHE_FILE,), summary=_STATUS_CACHE_FILE,
        decision="PASS", cache_root=cache_root,
    )


def cached_library_status_proof(functions, library, cache, *, progress_callback=None):
    from pathlib import Path
    from tempfile import TemporaryDirectory

    from .errors import InputError
    from .io import write_json

    with TemporaryDirectory(prefix="sr-emit-fp-proof-") as temporary:
        output = Path(temporary)
        restored = cache.restore(output)
        if restored is not None:
            proof = restored.get("proof")
            if (not isinstance(proof, dict)
                    or proof.get("schema") != "armport_fp_status_liveness_v1"
                    or proof.get("decision") not in {"PROVED", "EAGER"}):
                raise InputError("SR_FP_LIVENESS: invalid cached status proof")
            cache.report(None, hit=True)
            return proof
        proof = library_status_proof(
            functions, library.source, library.image_base, progress_callback=progress_callback,
        )
        write_json(output / _STATUS_CACHE_FILE, {"decision": "PASS", "proof": proof})
        publication = cache.publish(output)
        cache.report(None, hit=False, publication=publication)
        return proof


def prove_no_status_readers(pcs, imports, *, image_base=0, progress_callback=None, total=0):
    """Scan each canonical instruction once, including Thumb and IT state.

    An incomplete decode cannot establish absence. Imports that can observe or
    replace the floating environment also block the whole-library proof.
    The result is part of its enclosing source-bound emission artifact.
    """
    imports = tuple(sorted(set(imports)))
    reasons, seen = Counter(), {}
    status_only = 0
    for name in imports:
        name = name.split('@', 1)[0]
        if name.startswith(('feget', 'fetest', 'feset', 'feclear', 'fehold', 'feupdate',
                            'feenable', 'fedisable')):
            reasons['floating-environment-import'] += 1
    completed = 0
    for completed, pc in enumerate(pcs, 1):
        if progress_callback and (completed == 1 or (completed-1) % max(1,total//20) == 0):
            progress_callback(completed-1, total)
        identity = (pc.isa, bytes(pc.encoding), pc.it_cond)
        if pc.rva in seen:
            if seen[pc.rva] != identity:
                reasons['conflicting-source-pc'] += 1
            continue
        seen[pc.rva] = identity
        instruction = getattr(pc, "decoded", None)
        if instruction is None:
            try:
                instruction = decode_instance(TemplateInstance(*identity, {}),
                                              (image_base + pc.rva) & 0xffffffff)
            except (UnsupportedEncoding, ControlUnsupported):
                pass
        if instruction is None or isinstance(instruction, str):
            if excludes_fp_status_access(*identity):
                status_only += 1
            else:
                reasons['undecoded-instruction'] += 1
            continue
        if instruction.mnemonic == 'vmrs' and instruction.operands != (
                SysReg('apsr_nzcv'), SysReg('fpscr')):
            reasons['full-fpscr-reader'] += 1
        elif instruction.mnemonic == 'vmsr':
            reasons['fpscr-writer'] += 1
    if progress_callback:
        progress_callback(completed, total)
    return dict(schema='armport_fp_status_liveness_v1',
                decision='PROVED' if not reasons else 'EAGER',
                instructions=len(seen), imports=len(set(imports)),
                status_only_instructions=status_only,
                reasons=dict(sorted(reasons.items())))


def materialize_status(label):
    """A disposable context marker; no scratch value survives a source PC."""
    return ('ldr w11, [x15, #12]', f'tbz w11, #0, {label}',
            *fp_status_lines(), 'str wzr, [x15, #12]', label + ':')


def _transparent_body(body):
    """Only NZCV system writes and the architectural alignment trap are inert.

    A BRK alignment fault is recovered from the interrupted FPSIMD record.
    Other traps, system writes and native calls remain observation boundaries.
    Labels, comments and predicates do not change this classification.
    """
    for text in body:
        line = text.partition('//')[0].strip()
        if line.startswith(('bl ', 'blr ', 'svc ', 'hvc ', 'smc ')):
            return False
        if line.startswith('msr ') and not line.startswith('msr nzcv, '):
            return False
        if line.startswith('brk ') and line != 'brk #32800':
            return False
    return True


def _guest_transfer_body(body, transfer):
    """Only the emitter's bound guest edges may carry pending host status.

    The product binding verifier still proves the complete transfer, including
    return checks. A native call hidden in a value part is never transparent.
    Return-mismatch traps are observations of the interrupted FPSIMD state.
    """
    calls = transfer in {'call', 'call_fallthrough_entry'}
    if transfer not in {'call', 'call_fallthrough_entry', 'local_call', 'tail',
                        'continuation', 'return', 'local_subroutine_return'}:
        return False
    return all((calls and re.fullmatch(r'bl sr_f_[0-9a-f]{8}', line.strip()))
               or line.strip() == 'brk #5' or _transparent_body((line,))
               for line in body)


def lower_lazy_status(pc, body, result, instruction, *, transfer=None,
                      guest_transfers=False):
    """Return a complete PC body and its rule, preserving predicates/faults.

    Publish the marker before arithmetic so an asynchronous signal reads the
    interrupted FPSR. Bound local guest edges preserve it; native/unknown and
    exception-sensitive operations observe it. Patches need not carry
    a private guard or register value into the next PC.
    """
    body = tuple(body)
    # Keep the marker inside the template's predicate. A skipped instruction
    # must not retire earlier lazy state or manufacture a pending operation.
    # Match the complete wrapper, including its unique private exit, rather
    # than treating an arbitrary conditional branch as a predicate.
    if instruction is not None and instruction.conditional:
        branch = re.fullmatch(r'b\.(eq|ne|cs|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le) '
                              r'(\.Lsr_cond_skip_[0-9a-f]+)', body[0]) if body else None
        inverse = dict(zip(('eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le'),
                           ('ne','eq','cc','cs','pl','mi','vc','vs','ls','hi','lt','ge','le','gt')))
        condition = {'hs':'cs','lo':'cc'}.get(instruction.cond, instruction.cond)
        if (branch and branch[1] == inverse.get(condition)
                and body[-1] == branch[2]+':'
                and not any(branch[2] in line for line in body[1:-1])):
            from dataclasses import replace
            inner_result = result
            if (result is not None and instruction.mnemonic in _DEFERRED_SCALAR
                    and body[-1-len(fp_status_lines()):-1] == fp_status_lines()):
                inner_result = replace(result, fp_status_commit=fp_status_lines())
            inner, rule = lower_lazy_status(pc, body[1:-1], inner_result,
                replace(instruction, cond=None), transfer=transfer,
                guest_transfers=guest_transfers)
            if rule in _PREDICATED_STATUS_RULES:
                return (body[0], *inner, body[-1]), rule
    end = len(body)
    while end and (not body[end-1].strip() or body[end-1].lstrip().startswith('//')):
        end -= 1
    status = fp_status_lines()
    eligible = (result is not None and instruction is not None
        and not instruction.conditional and instruction.mnemonic in _DEFERRED_SCALAR
        and result.fp_status_commit == fp_status_lines()
        and body[max(0, end-len(status)):end] == status
        and instruction.operands
        and all(isinstance(op, VReg) and op.kind in {'s', 'd'}
                for op in instruction.operands)
        and _transparent_body(body))
    if eligible:
        return (('mov w11, #1', 'str w11, [x15, #12]',
                 *body[:end-len(status)], *body[end:]), 'lazy-scalar-status')
    # Scalar compares update the FPSCR NZCV image separately from cumulative
    # exception bits. Keep that update and the old integer flags intact, but
    # defer their ordinary sticky-status fold just like exact arithmetic.
    # Environment changes and unusual conversion paths remain observers.
    commits = [at for at in range(len(body)-len(status)+1)
               if body[at:at+len(status)] == status]
    if (result is not None and instruction is not None and not instruction.conditional
            and instruction.mnemonic in {'vcmp','vcmpe'}
            and result.trap_code is None and result.control_kind == 'fallthrough'
            and len(commits) == 1 and _transparent_body(body)
            and all(not isinstance(op,VReg) or op.kind in {'s','d'} for op in instruction.operands)):
        at = commits[0]
        return (('mov w11, #1', 'str w11, [x15, #12]',
                 *body[:at], *body[at+len(status):]), 'lazy-compare-status')
    # These eager scalar templates already fold sticky host status after the
    # operation. They neither consume cumulative context bits nor clear FPSR,
    # so a preceding commit would only repeat the same work. Keep their exact
    # arithmetic/exception path, and retire the pending marker after the fold.
    # Conditional bodies and control/environment changes remain observers.
    eager_scalar = (result is not None and instruction is not None
        and not instruction.conditional
        and instruction.mnemonic in {'vcmp', 'vcmpe', 'vcvt', 'vcvtr', 'vfma', 'vfms'}
        and result.trap_code is None and result.control_kind == 'fallthrough'
        and len(commits) == 1 and _transparent_body(body))
    if (eager_scalar and instruction.mnemonic in _DEFERRED_SCALAR
            and instruction.operands and all(isinstance(op, VReg)
                and op.kind in {'s', 'd'} for op in instruction.operands)):
        # Conversion generators do not all tag their final commit. Their
        # already-supported coalescing contract proves that this single fold
        # neither consumes context cumulative bits nor clears host FPSR.
        # Retain the complete conversion/rounding path and defer only the fold.
        at = commits[0]
        return (('mov w11, #1', 'str w11, [x15, #12]',
                 *body[:at], *body[at+len(status):]), 'lazy-scalar-status')
    if eager_scalar:
        return ((*body, 'str wzr, [x15, #12]'), 'coalesced-eager-status')
    # Ordinary integer/memory bodies neither observe FPSCR nor change its
    # representation. Their fault snapshots use the interrupted host FPSR.
    # Transfer binding, rather than the decoded branch mnemonic, proves that
    # this edge cannot enter a native call/dispatcher. The runtime boundary
    # contract additionally permits same-library calls and returns: hooks
    # observe at native entry, reverse-entry stubs observe at native return.
    local_edge = transfer in {'local', 'elided'}
    guest_edge = (guest_transfers and instruction is not None
                  and instruction.control is not None and _guest_transfer_body(body, transfer))
    nzcv_only = (instruction is not None and instruction.mnemonic == 'vmrs'
        and instruction.operands == (SysReg('apsr_nzcv'), SysReg('fpscr'))
        and result is not None and not result.fp_status_commit
        and body == ('ldr w11, [x15, #0]', 'msr nzcv, x11'))
    transparent = (result is not None and instruction is not None
        and (instruction.control is None or local_edge or guest_edge) and result.trap_code is None
        and (not ({'fpscr'} & (result.reads | result.writes)) or nzcv_only)
        and not result.fp_status_commit
        and (guest_edge or _transparent_body(body)))
    if transparent:
        return body, 'lazy-guest-transfer' if guest_edge else None
    return ((*materialize_status(f'.Lsr_fp_observe_{pc.rva:08x}'), *body),
            'fp-status-observation')
