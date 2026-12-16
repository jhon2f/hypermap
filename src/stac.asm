; stac.asm - SMAP toggle helpers + stack probe (ml64)
_TEXT segment
public do_stac
do_stac proc
    stac
    ret
do_stac endp
public do_clac
do_clac proc
    clac
    ret
do_clac endp
public smap_on
smap_on proc
    mov rax, cr4
    shr rax, 21
    and eax, 1
    ret
smap_on endp
; __chkstk: rax = frame size (incl. return address), probe guard pages top-down
; preserves rax/rsp; caller does `sub rsp, rax` afterwards.
public __chkstk
__chkstk proc
    mov r10, rsp
    and r10, -1000h
    mov r11, rsp
    add r11, 8
    sub r11, rax
    and r11, -1000h
probe_loop:
    cmp r10, r11
    jbe chk_done
    sub r10, 1000h
    mov byte ptr [r10], 0
    jmp probe_loop
chk_done:
    ret
__chkstk endp
_TEXT ends
end
