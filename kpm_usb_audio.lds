SECTIONS
{
    .text : ALIGN(64) {
        *(.text.hot .text.hot.*)
        *(.text)
        *(.text.cold .text.cold.* .text.unlikely .text.unlikely.* .text.*)
    }
    .rodata : ALIGN(8) {
        *(.rodata .rodata.* .srodata .srodata.*)
    }
    .kpm.info : ALIGN(1) {
        KEEP(*(.kpm.info))
    }
    .kpm.init : ALIGN(8) {
        KEEP(*(.kpm.init))
    }
    .kpm.exit : ALIGN(8) {
        KEEP(*(.kpm.exit))
    }
    .kpm.ctl0 : ALIGN(8) {
        KEEP(*(.kpm.ctl0))
    }
    .data : ALIGN(8) {
        *(.data .data.* .sdata .sdata.*)
    }
    .bss : ALIGN(64) {
        *(.bss .bss.* .sbss .sbss.* COMMON)
    }
    /DISCARD/ : {
        *(.eh_frame .eh_frame_hdr)
        *(.note .note.*)
        *(.comment)
    }
}
