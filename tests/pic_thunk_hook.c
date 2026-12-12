// Inline hooks on i386 functions whose prologue reads the program counter.
//
// 32-bit PIC code starts with `call __x86.get_pc_thunk.<reg>` (the thunk is
// `mov (%esp),%reg; ret`) and adds the distance to its GOT. When that call is
// copied into the trampoline, it must still yield the original address, or the
// function reads its data from the wrong place. Each target below returns a
// word it finds relative to the program counter; calling it through the
// trampoline must return the same word.
#include <assert.h>
#include <stdio.h>
#include <stdint.h>

#include <flh/flh.h>

#if defined(__i386__)

#define EXPECTED_WORD 0x1234ABCDu

// endbr32; call thunk.cx; add $imm,%ecx   (glibc 2.44 style)
// push edi; push esi; push ebx; call thunk.bx; add $imm,%ebx   (libasound 1.1.3 style)
// call 1f; 1: pop %eax   (older PIC style)
__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl pic_target_cx\n"
    "pic_target_cx:\n"
    "    .byte 0xf3, 0x0f, 0x1e, 0xfb\n"  /* endbr32, spelled out for old assemblers */
    "    call pic_thunk_cx\n"
    "1:  addl $(pic_word - 1b), %ecx\n"
    "    movl (%ecx), %eax\n"
    "    ret\n"
    "\n"
    ".p2align 4\n"
    ".globl pic_target_bx\n"
    "pic_target_bx:\n"
    "    pushl %edi\n"
    "    pushl %esi\n"
    "    pushl %ebx\n"
    "    call pic_thunk_bx\n"
    "2:  addl $(pic_word - 2b), %ebx\n"
    "    movl (%ebx), %eax\n"
    "    popl %ebx\n"
    "    popl %esi\n"
    "    popl %edi\n"
    "    ret\n"
    "\n"
    ".p2align 4\n"
    ".globl pic_target_pop\n"
    "pic_target_pop:\n"
    "    call 3f\n"
    "3:  popl %eax\n"
    "    addl $(pic_word - 3b), %eax\n"
    "    movl (%eax), %eax\n"
    "    ret\n"
    "\n"
    "pic_thunk_cx:\n"
    "    movl (%esp), %ecx\n"
    "    ret\n"
    "pic_thunk_bx:\n"
    "    movl (%esp), %ebx\n"
    "    ret\n"
    "\n"
    ".p2align 2\n"
    "pic_word:\n"
    "    .long 0x1234ABCD\n"
);

typedef uint32_t (*pic_func_t)(void);
uint32_t pic_target_cx(void);
uint32_t pic_target_bx(void);
uint32_t pic_target_pop(void);

static pic_func_t real_cx, real_bx, real_pop;
static int calls_cx, calls_bx, calls_pop;

static uint32_t hook_cx(void)  { calls_cx++;  return real_cx(); }
static uint32_t hook_bx(void)  { calls_bx++;  return real_bx(); }
static uint32_t hook_pop(void) { calls_pop++; return real_pop(); }

int main(void){
    assert(pic_target_cx() == EXPECTED_WORD);
    assert(pic_target_bx() == EXPECTED_WORD);
    assert(pic_target_pop() == EXPECTED_WORD);

    real_cx = (pic_func_t)flh_inline_hook((void*)pic_target_cx, (void*)hook_cx);
    real_bx = (pic_func_t)flh_inline_hook((void*)pic_target_bx, (void*)hook_bx);
    real_pop = (pic_func_t)flh_inline_hook((void*)pic_target_pop, (void*)hook_pop);
    assert(real_cx && real_bx && real_pop);

    // Through the hook, then through the trampoline into the original code.
    assert(pic_target_cx() == EXPECTED_WORD);
    assert(pic_target_bx() == EXPECTED_WORD);
    assert(pic_target_pop() == EXPECTED_WORD);
    assert(calls_cx == 1 && calls_bx == 1 && calls_pop == 1);

    // The trampoline on its own.
    assert(real_cx() == EXPECTED_WORD);
    assert(real_bx() == EXPECTED_WORD);
    assert(real_pop() == EXPECTED_WORD);

    puts("pic thunk hooks: ok");
    return 0;
}

#else

int main(void){
    puts("pic thunk hooks: i386 only, skipped");
    return 0;
}

#endif
