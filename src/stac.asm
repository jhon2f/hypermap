; stac.asm - SMAP toggle helpers (ml64)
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
_TEXT ends
end
