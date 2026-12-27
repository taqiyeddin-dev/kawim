PUBLIC asm_add
.code
asm_add PROC
    lea rax, [rcx+rdx]
    ret
asm_add ENDP
END
