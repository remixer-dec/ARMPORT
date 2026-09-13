from __future__ import annotations

import hashlib

from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_emulator import (
    GUEST_DATA_BASE,
    GUEST_REGION_SIZE,
    GUEST_STACK_BASE,
    MprojConcreteMemoryRegion,
    MprojConcreteState,
)
from armport.mproj_runtime_state import (
    MprojBoundaryState,
    MprojGuestStack,
    MprojMemoryRegionState,
    MprojThreadState,
)


def _boundary_state(*, r0: int = 0) -> MprojBoundaryState:
    key = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
    registers = [0] * 15
    registers[0] = r0
    registers[13] = 0x8000
    return MprojBoundaryState(
        key=key,
        gpr_r0_r14=tuple(registers),
        cpsr=0,
        fpscr=0,
        vector_registers_sha256="1" * 64,
        guest_stack=MprojGuestStack(0x8000, 0x7000, 0x9000),
        ras=(),
        memory=(MprojMemoryRegionState(0x7000, 0x2000, "rw", "2" * 64),),
        thread=MprojThreadState("thread-0", 0, 0x1234, 0),
    )


def _concrete_state(
    key: MprojDispatchKey, *, r0: int, guest_lr: int
) -> MprojConcreteState:
    vector_image = bytes(256)
    memory = (
        MprojConcreteMemoryRegion(
            "guest_data", GUEST_DATA_BASE, bytes(0x1000)
        ),
        MprojConcreteMemoryRegion(
            "guest_stack", GUEST_STACK_BASE, bytes(GUEST_REGION_SIZE)
        ),
    )
    registers = [0] * 15
    registers[0] = r0
    registers[13] = GUEST_STACK_BASE + GUEST_REGION_SIZE // 2
    registers[14] = guest_lr
    boundary = MprojBoundaryState(
        key=key,
        gpr_r0_r14=tuple(registers),
        cpsr=0x10 | (1 << 5 if key.isa_state is MprojIsaState.THUMB else 0),
        fpscr=0,
        vector_registers_sha256=hashlib.sha256(vector_image).hexdigest(),
        guest_stack=MprojGuestStack(
            registers[13],
            GUEST_STACK_BASE,
            GUEST_STACK_BASE + GUEST_REGION_SIZE,
        ),
        ras=(),
        memory=tuple(item.state_record() for item in memory),
        thread=MprojThreadState("unicorn-test", 0, 0, 0),
    )
    return MprojConcreteState(boundary, vector_image, memory)

