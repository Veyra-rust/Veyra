// SPDX-License-Identifier: MIT
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
enum { REA_NEXT, REA_JUMP, REA_COND, REA_CALL, REA_RETURN, REA_STOP };
enum { REA_REG = 1, REA_IMM = 2, REA_MEM = 3 };
enum { REA_NO_EXT, REA_UXTW, REA_SXTW, REA_SXTX, REA_UXTX, REA_UXTB, REA_SXTB, REA_UXTH, REA_SXTH };
enum { REA_SHIFT_NONE, REA_LSL, REA_LSR, REA_ASR, REA_ROR };
typedef struct {
  int64_t imm;
  int32_t scale;
  uint16_t width;
  uint8_t kind, access, modified, lanes, lane_bits, index_extend, reg_extend, reg_shift, shift_amount;
  char reg[24], base[24], index[24], segment[24];
} rea_operand;
typedef struct {
  uint64_t address, target;
  uint8_t size, flow, has_target, count, modified, flags_written, writeback, arm_cc;
  char mnemonic[40], arguments[192];
  rea_operand operands[8];
} rea_instruction;
typedef struct rea_decoder rea_decoder;
rea_decoder *rea_decoder_open(const char *architecture, int big_endian);
void rea_decoder_close(rea_decoder *);
int rea_decode(rea_decoder *, const uint8_t *bytes, size_t len,
               uint64_t address, rea_instruction *out);
#ifdef __cplusplus
}
#endif
