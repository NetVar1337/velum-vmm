; user-mode/console/control.asm
; Control-leaf CPUID with a caller-controlled RDX. The C intrinsic __cpuidex
; cannot set RDX, but the hypervisor's exit handler reads the full guest RDX
; before emulating the leaf, so the challenge nonce travels there (see
; shared/control.h). CPUID itself ignores the RDX input architecturally.

.code

; void HvControlCpuid(int Regs[4], unsigned Leaf, unsigned Command,
;                     unsigned long long Nonce)
HvControlCpuid PROC
    push rbx
    mov r10, rcx            ; output buffer
    mov eax, edx            ; leaf
    mov ecx, r8d            ; command
    mov rdx, r9             ; nonce, read by the exit handler
    cpuid
    mov [r10], eax
    mov [r10+4], ebx
    mov [r10+8], ecx
    mov [r10+12], edx
    pop rbx
    ret
HvControlCpuid ENDP

END
