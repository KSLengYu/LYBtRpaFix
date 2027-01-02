// Copyright 2026 KSLengYu
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

// BtRpaFix x86_64 position-independent trampolines relocated at runtime into
// bluetoothd's __TEXT header zero gap (tail fallback). Data lives in
// bluetoothd's __DATA tail zero cave:
//   _btrpa_table  (16 slots * 24 bytes = 384 bytes)
//   _btrpa_cursor (4 bytes)
//
// Slot layout (24 bytes, 8-byte aligned atomic fields):
//   +0x00: uint64_t id          (bytes 0..6: identity addr, byte 7: 0)
//   +0x08: uint64_t last_rpa    (bytes 0..6: latest scanned RPA, bit 63: valid)
//   +0x10: uint64_t active_rpa  (bytes 0..6: FAL active RPA, bit 63: valid)
//
// Single-instruction 8-byte loads/stores avoid torn 7-byte addresses and
// lost flag RMW updates while keeping the blob within the 288-byte aligned
// header gap on Tahoe 25G83/25G342. (Adding a global spinlock across all
// 4 hooks would exceed that 296-byte gap and fall back to cluster 681.)

.text
.align 4

// Internal helper: pack 7 bytes at (%rdi) into %rdx with byte 7 cleared.
// Clobbers: %rsi. Reads strictly bytes 0..6.
pack7:
    movl 3(%rdi), %esi
    shlq $24, %rsi
    movl (%rdi), %edx
    orq %rsi, %rdx
    ret

// Internal helper: find slot matching 7-byte address at (%rdi).
// Clobbers: rcx, rdx, rsi. Returns slot pointer in %rax, or NULL if not found.
find_slot:
    call pack7
    leaq _btrpa_table(%rip), %rax
    movl $16, %ecx
1:
    movq 8(%rax), %rsi
    orq 16(%rax), %rsi
    jns 2f
    cmpq %rdx, (%rax)
    je 3f
2:
    addq $24, %rax
    decl %ecx
    jnz 1b
    xorl %eax, %eax
3:
    ret

// Hook 1: RPA resolution write-back site (15 bytes -> call rel32 + 10 nops)
// On entry: -0x48(%rbp) = 7-byte resolved identity addr, (%r12) = 7-byte scanned live RPA.
// Preserves all non-overwritten registers and executes original 4 instructions at exit.
.globl _hook1_save_rpa
_hook1_save_rpa:
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi

    leaq -0x48(%rbp), %rdi
    call find_slot
    testq %rax, %rax
    jnz 1f

    // Allocate slot round-robin
    movl $1, %eax
    lock xaddl %eax, _btrpa_cursor(%rip)
    andl $15, %eax
    imull $24, %eax, %eax
    leaq _btrpa_table(%rip), %rcx
    addq %rcx, %rax

    // Hide slot first (clear active_rpa and last_rpa valid bytes), then store packed id.
    movb $0, 23(%rax)
    movb $0, 15(%rax)
    call pack7
    movq %rdx, (%rax)
1:
    // Publish packed 7-byte live RPA + valid bit (bit 63) atomically.
    movq %r12, %rdi
    call pack7
    btsq $63, %rdx
    movq %rdx, 8(%rax)

    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax

    // Hook 1 exit: execute the original 4 instructions replaced at the hook site
    movl -0x48(%rbp), %eax
    movl -0x45(%rbp), %ecx
    movl %ecx, 3(%r12)
    movl %eax, (%r12)
    ret

// Hook 2: LE_Add_Device_To_Filter_Accept_List (0x2011) site (8 bytes -> call rel32 + 3 nops)
// On entry: (%r15) = 7-byte peer address being added to Filter Accept List (0x2011).
// Output: %edx = addrType, %rcx = 6-byte addr pointer. All other registers preserved except %rax.
.globl _hook2_add_fal
_hook2_add_fal:
    pushq %rsi
    pushq %rdi

    movq %r15, %rdi
    call find_slot
    testq %rax, %rax
    jz 1f
    movq 8(%rax), %rdx
    testq %rdx, %rdx
    jns 1f

    // Copy packed last_rpa -> active_rpa atomically (keeps valid bit 63 set).
    movq %rdx, 16(%rax)
    movzbl %dl, %edx
    leaq 17(%rax), %rcx
    jmp 2f
1:
    movzbl (%r15), %edx
    leaq 1(%r15), %rcx
2:
    popq %rdi
    popq %rsi
    ret

// Hook 3: LE_Remove_Device_From_Filter_Accept_List (0x2012) site (8 bytes -> call rel32 + 3 nops)
// On entry: (%r15) = 7-byte peer address being removed from Filter Accept List (0x2012).
// Output: %edx = addrType, %rcx = 6-byte addr pointer. All other registers preserved except %rax.
.globl _hook3_rem_fal
_hook3_rem_fal:
    pushq %rsi
    pushq %rdi

    movq %r15, %rdi
    call find_slot
    testq %rax, %rax
    jz 1f
    movq 16(%rax), %rdx
    testq %rdx, %rdx
    jns 1f

    movb $0, 23(%rax)
    movzbl %dl, %edx
    leaq 17(%rax), %rcx
    jmp 2f
1:
    movzbl (%r15), %edx
    leaq 1(%r15), %rcx
2:
    popq %rdi
    popq %rsi
    ret

// Hook 4: LE_Clear_Filter_Accept_List (0x2010) site (5 bytes -> call rel32)
// Clears active_rpa valid byte (offset 23) across all 16 slots without touching last_rpa,
// then performs original `movl $0xb0, %edi`. Preserves all registers except %edi.
.globl _hook4_clr_fal
_hook4_clr_fal:
    pushq %rax
    pushq %rcx
    leaq _btrpa_table(%rip), %rax
    movl $16, %ecx
1:
    movb $0, 23(%rax)
    addq $24, %rax
    decl %ecx
    jnz 1b
    popq %rcx
    popq %rax
    movl $0xb0, %edi
    ret

// Hook 5: NULL guard for btdev->deviceInterface before cmpq $0, (%rax) (8 bytes -> call rel32 + 3 nops)
.globl _hook5_check_devif
_hook5_check_devif:
    movq 0x20(%rbx), %rax
    testq %rax, %rax
    jz 1f
    cmpq $0, (%rax)
1:
    ret

// Hook 6: NULL guard for btdev->deviceInterface before USBDeviceReEnumerate (15 bytes -> call rel32 + 10 nops)
.globl _hook6_safe_reenum
_hook6_safe_reenum:
    movq 0x20(%rbx), %rdi
    testq %rdi, %rdi
    jz 1f
    movq (%rdi), %rax
    testq %rax, %rax
    jz 1f
    xorl %esi, %esi
    jmp *0x128(%rax)
1:
    movl $0xe00002c0, %eax
    ret
