# SR native form executor

`sr_form_exec.c` and `sr_form_exec.S` implement the Linux/AArch64 side of the
versioned `sr_exec_abi.h` observation contract. The process reserves one 4 GiB
guest window per batch, maps only declared test pages inside that reservation,
and executes the exact assembled template bytes from an RX mapping. Signal
observations are captured from `ucontext`; a contract `brk` also reads its
trailing non-hashed instance word.

Builds must use `-march=armv8-a`. The Python wrapper in
`src/armport/sr_target_exec.py` owns assembly, native compilation, batching,
and the SR-A2 identity/trap gate.
