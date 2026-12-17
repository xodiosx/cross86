; When CET shadow stacks are not enabled, RDSSPD/RDSSPQ execute as architectural
; no-ops and preserve both the destination register (including upper 32 bits
; for RDSSPD) and RFLAGS.
; Covers: rdsspd_r32, rdsspq_r64

[init.reg]
rax = 0
rbx = 0x1122334455667788
rcx = 0
rdx = 0
r8 = 0

[expect.reg]
rax = 0x00000000FFFFFFFF
rbx = 0x1122334455667788
rcx = 0
rdx = 0xFFFFFFFFFFFFFFFF
r8 = 1
r9 = 0

--------
; mov rdx, -1 ; rdsspq rdx
mov rdx, -1
db 0xF3, 0x48, 0x0F, 0x1E, 0xCA

; mov eax, -1 ; rdsspd eax
mov eax, -1
db 0xF3, 0x0F, 0x1E, 0xC8

; preset rbx = 0x1122334455667788 ; rdsspd ebx
db 0xF3, 0x0F, 0x1E, 0xCB

; xor ecx, ecx ; rdsspq rcx ; test rcx, rcx -> ZF=1
xor ecx, ecx
db 0xF3, 0x48, 0x0F, 0x1E, 0xC9
test rcx, rcx
setz r8b

; verify RDSSPD/RDSSPQ preserve arithmetic flags
stc
cmp rdx, rdx
pushfq
pop r10
db 0xF3, 0x48, 0x0F, 0x1E, 0xCA
db 0xF3, 0x0F, 0x1E, 0xC8
pushfq
pop r9
xor r9, r10

hlt
