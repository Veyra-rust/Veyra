// SPDX-License-Identifier: MIT
#include "byval.h"
uint64_t use_value(Words *original) {
    uint64_t n = change_value(*original);
    return n + original->last;
}
uint64_t use_pointer(Words *original) {
    uint64_t n = change_pointer(original);
    return n + original->last;
}
uint64_t use_stacked(Words *original) {
    uint64_t n = change_stacked(0,0,0,0,0,0,0,0,*original);
    return n + original->last;
}
uint64_t use_transform(Words *original) {
    Words changed = transform(*original);
    return changed.last + original->last;
}

/* The pointer formal can also receive the address of a local copy. */
uint64_t pointer_to_copy(Words *original) {
    Words temporary = *original;
    uint64_t n = change_pointer(&temporary);
    return n + original->last;
}

uint64_t possible_alias(Words *original, uint64_t *maybe) {
    Words temporary = *original;
    __asm__ volatile("" : : "r"(&temporary) : "memory");
    *maybe = 123;
    return change_pointer(&temporary);
}

uint64_t patch_copy(Words *original) {
    Words temporary = *original;
    __asm__ volatile("" : : "r"(&temporary) : "memory");
    ((volatile unsigned char *)&temporary.second)[3] = 42;
    return change_pointer(&temporary);
}
