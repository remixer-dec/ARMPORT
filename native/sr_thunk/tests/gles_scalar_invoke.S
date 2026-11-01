.text
.global invoke_window_bridge
.type invoke_window_bridge,%function
invoke_window_bridge:
 mov x9,x4
 b .Linvoke_bridge
.size invoke_window_bridge,.-invoke_window_bridge
.global invoke_bridge
.type invoke_bridge,%function
invoke_bridge:
 mov x9,#0x5670
.Linvoke_bridge:
 stp x29,x30,[sp,#-208]!
 mov x29,sp
 stp x19,x20,[sp,#16]
 stp x21,x22,[sp,#32]
 stp x23,x24,[sp,#48]
 stp x25,x26,[sp,#64]
 stp x27,x28,[sp,#80]
 stp q4,q5,[sp,#96]
 stp q6,q7,[sp,#128]
 mov x19,x0
 mov x20,x1
 mov x21,x2
 mov x22,x3
 mov x15,x21
 mov w10,#0xabcd
 mov w27,#0x1230
 mov x28,x9
 movi v4.16b,#0x14
 movi v5.16b,#0x25
 movi v6.16b,#0x36
 movi v7.16b,#0x47
 ldp w0,w1,[x20]
 ldp w2,w3,[x20,#8]
 blr x19
 stp w0,w1,[x22]
 str w10,[x22,#8]
 cmp x15,x21
 cset w9,eq
 str w9,[x22,#12]
 stp q4,q5,[x22,#16]
 stp q6,q7,[x22,#48]
 stp w27,w28,[x22,#80]
 ldp q4,q5,[sp,#96]
 ldp q6,q7,[sp,#128]
 ldp x19,x20,[sp,#16]
 ldp x21,x22,[sp,#32]
 ldp x23,x24,[sp,#48]
 ldp x25,x26,[sp,#64]
 ldp x27,x28,[sp,#80]
 ldp x29,x30,[sp],#208
 ret
.size invoke_bridge,.-invoke_bridge
.section .note.GNU-stack,"",%progbits
