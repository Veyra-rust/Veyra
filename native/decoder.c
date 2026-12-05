// SPDX-License-Identifier: MIT
#include "bridge.h"
#include <capstone.h>
#if CS_API_MAJOR != 5
#error "Veyra requires Capstone 5"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct rea_decoder {
  csh handle;
  cs_arch arch;
  cs_insn *slot;
};

rea_decoder *rea_decoder_open(const char *architecture, int big_endian) {
  cs_arch arch;
  cs_mode mode = CS_MODE_LITTLE_ENDIAN;
  if (!strcmp(architecture, "x86-64")) {
    arch = CS_ARCH_X86;
    mode = CS_MODE_64;
  } else if (!strcmp(architecture, "x86")) {
    arch = CS_ARCH_X86;
    mode = CS_MODE_32;
  } else if (!strcmp(architecture, "arm64") || !strcmp(architecture, "arm64e"))
    arch = CS_ARCH_ARM64;
  else if (!strcmp(architecture, "arm32"))
    arch = CS_ARCH_ARM;
  else if (!strcmp(architecture, "thumb")) {
    arch = CS_ARCH_ARM;
    mode = CS_MODE_THUMB;
  } else
    return NULL;
  rea_decoder *decoder = calloc(1, sizeof(*decoder));
  if (!decoder)
    return NULL;
  decoder->arch = arch;
  if (big_endian)
    mode |= CS_MODE_BIG_ENDIAN;
  if (cs_open(arch, mode, &decoder->handle) != CS_ERR_OK ||
      cs_option(decoder->handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK ||
      !(decoder->slot = cs_malloc(decoder->handle))) {
    rea_decoder_close(decoder);
    return NULL;
  }
  return decoder;
}
void rea_decoder_close(rea_decoder *d) {
  if (!d)
    return;
  if (d->slot)
    cs_free(d->slot, 1);
  if (d->handle)
    cs_close(&d->handle);
  free(d);
}
static void reg_name(csh h, unsigned id, char out[24]) {
  const char *name = id ? cs_reg_name(h, id) : NULL;
  if (name)
    snprintf(out, 24, "%s", name);
}
static uint8_t a64_extend(arm64_extender ext) {
  switch (ext) {
  case ARM64_EXT_UXTB: return REA_UXTB;
  case ARM64_EXT_UXTH: return REA_UXTH;
  case ARM64_EXT_UXTW: return REA_UXTW;
  case ARM64_EXT_UXTX: return REA_UXTX;
  case ARM64_EXT_SXTB: return REA_SXTB;
  case ARM64_EXT_SXTH: return REA_SXTH;
  case ARM64_EXT_SXTW: return REA_SXTW;
  case ARM64_EXT_SXTX: return REA_SXTX;
  default: return REA_NO_EXT;
  }
}
static uint8_t a64_shift(arm64_shifter shift) {
  switch (shift) {
  case ARM64_SFT_LSL: return REA_LSL;
  case ARM64_SFT_LSR: return REA_LSR;
  case ARM64_SFT_ASR: return REA_ASR;
  case ARM64_SFT_ROR: return REA_ROR;
  default: return REA_SHIFT_NONE;
  }
}
static void operands(rea_decoder *d, rea_instruction *o) {
  cs_detail *detail = d->slot->detail;
  for (unsigned j = 0; j < 8; j++) {
    rea_operand *p = &o->operands[j];
    p->scale = 1;
    if (d->arch == CS_ARCH_X86) {
      cs_x86 *x = &detail->x86;
      if (j >= x->op_count)
        break;
      cs_x86_op a = x->operands[j];
      p->access = a.access;
      p->width = a.size * 8;
      if (a.type == X86_OP_REG) {
        p->kind = REA_REG;
        reg_name(d->handle, a.reg, p->reg);
      }
      if (a.type == X86_OP_IMM) {
        p->kind = REA_IMM;
        p->imm = a.imm;
      }
      if (a.type == X86_OP_MEM) {
        p->kind = REA_MEM;
        p->imm = a.mem.disp;
        p->scale = a.mem.scale;
        reg_name(d->handle, a.mem.base, p->base);
        reg_name(d->handle, a.mem.index, p->index);
        reg_name(d->handle, a.mem.segment, p->segment);
      }
      o->modified |= x->prefix[0] != 0 || x->prefix[3] != 0;
    } else if (d->arch == CS_ARCH_ARM64) {
      cs_arm64 *x = &detail->arm64;
      if (j >= x->op_count)
        break;
      cs_arm64_op a = x->operands[j];
      p->access = a.access;
      p->modified = a.shift.type || a.ext || a.vas || a.vector_index >= 0;
      if (!a.shift.type && !a.ext && a.vector_index < 0) {
        switch (a.vas) {
        case ARM64_VAS_16B: p->lanes = 16; p->lane_bits = 8; break;
        case ARM64_VAS_8B: p->lanes = 8; p->lane_bits = 8; break;
        case ARM64_VAS_8H: p->lanes = 8; p->lane_bits = 16; break;
        case ARM64_VAS_4H: p->lanes = 4; p->lane_bits = 16; break;
        case ARM64_VAS_4S: p->lanes = 4; p->lane_bits = 32; break;
        case ARM64_VAS_2S: p->lanes = 2; p->lane_bits = 32; break;
        case ARM64_VAS_2D: p->lanes = 2; p->lane_bits = 64; break;
        default: break;
        }
      }
      o->writeback = x->writeback ? (x->post_index ? 2 : 1) : 0;
      o->modified |= x->writeback;
      if (a.type == ARM64_OP_REG) {
        p->kind = REA_REG;
        if (!a.vas && a.vector_index < 0 && a.shift.value <= 63 &&
            (!a.shift.type || a64_shift(a.shift.type)) &&
            (!a.ext || a64_extend(a.ext))) {
          p->reg_shift = a64_shift(a.shift.type);
          p->shift_amount = a.shift.value;
          p->reg_extend = a64_extend(a.ext);
        }
        reg_name(d->handle, a.reg, p->reg);
      }
      if (a.type == ARM64_OP_IMM) {
        p->kind = REA_IMM;
        p->imm = a.imm;
      }
      if (a.type == ARM64_OP_MEM) {
        p->kind = REA_MEM;
        p->imm = a.mem.disp;
        if (a.mem.index && (!a.shift.type || a.shift.type == ARM64_SFT_LSL) &&
            a.shift.value <= 4 && !a.vas && a.vector_index < 0) {
          switch (a.ext) {
          case ARM64_EXT_INVALID: p->index_extend = REA_NO_EXT; break;
          case ARM64_EXT_UXTW: p->index_extend = REA_UXTW; break;
          case ARM64_EXT_SXTW: p->index_extend = REA_SXTW; break;
          case ARM64_EXT_SXTX: p->index_extend = REA_SXTX; break;
          case ARM64_EXT_UXTX: p->index_extend = REA_UXTX; break;
          default: break;
          }
          if (!a.ext || p->index_extend) {
            p->scale = 1 << a.shift.value;
            p->modified = 0;
          }
        }
        reg_name(d->handle, a.mem.base, p->base);
        reg_name(d->handle, a.mem.index, p->index);
      }
      o->flags_written = x->update_flags;
    } else {
      cs_arm *x = &detail->arm;
      if (j >= x->op_count)
        break;
      cs_arm_op a = x->operands[j];
      p->access = a.access;
      p->modified = a.shift.type || a.subtracted;
      o->modified |= x->writeback ||
                     x->op_count > 8;
      if (a.type == ARM_OP_REG) {
        p->kind = REA_REG;
        p->width = 32;
        reg_name(d->handle, a.reg, p->reg);
      }
      if (a.type == ARM_OP_IMM) {
        p->kind = REA_IMM;
        p->imm = a.imm;
      }
      if (a.type == ARM_OP_MEM) {
        p->kind = REA_MEM;
        p->imm = a.mem.disp;
        p->scale = a.mem.scale;
        reg_name(d->handle, a.mem.base, p->base);
        reg_name(d->handle, a.mem.index, p->index);
      }
      o->flags_written = x->update_flags;
    }
    o->count++;
  }
}
int rea_decode(rea_decoder *d, const uint8_t *bytes, size_t len,
               uint64_t address, rea_instruction *o) {
  if (!cs_disasm_iter(d->handle, &bytes, &len, &address, d->slot))
    return 0;
  cs_insn *i = d->slot;
  memset(o, 0, sizeof(*o));
  o->address = i->address;
  o->size = (uint8_t)i->size;
  snprintf(o->mnemonic, sizeof(o->mnemonic), "%s", i->mnemonic);
  snprintf(o->arguments, sizeof(o->arguments), "%s", i->op_str);
  operands(d, o);
  if (d->arch == CS_ARCH_ARM && i->id != ARM_INS_IT)
    o->arm_cc = (uint8_t)i->detail->arm.cc;
  if (d->arch == CS_ARCH_X86) {
    for (unsigned j = 0; j < i->detail->regs_write_count; j++)
      if (i->detail->regs_write[j] == X86_REG_EFLAGS)
        o->flags_written = 1;
  }
  const char *m = i->mnemonic;
  if (cs_insn_group(d->handle, i, CS_GRP_CALL) || !strcmp(m, "bl") ||
      !strncmp(m, "blr", 3))
    o->flow = REA_CALL;
  else if (cs_insn_group(d->handle, i, CS_GRP_RET) || !strncmp(m, "retaa", 5) ||
           !strcmp(m, "retab") ||
           (!strcmp(m, "bx") && !strcmp(i->op_str, "lr")))
    o->flow = REA_RETURN;
  else if (cs_insn_group(d->handle, i, CS_GRP_IRET) || !strcmp(m, "ud2") ||
           !strcmp(m, "int3") || !strcmp(m, "brk") || !strcmp(m, "hlt") ||
           !strcmp(m, "udf"))
    o->flow = REA_STOP;
  else if (cs_insn_group(d->handle, i, CS_GRP_JUMP) || !strcmp(m, "br") ||
           !strncmp(m, "braa", 4) || !strncmp(m, "brab", 4)) {
    o->flow = (!strcmp(m, "b") || !strcmp(m, "b.w") || !strcmp(m, "br") ||
               !strcmp(m, "bx") || !strcmp(m, "jmp") || !strcmp(m, "ljmp") ||
               !strncmp(m, "braa", 4) || !strncmp(m, "brab", 4))
                  ? REA_JUMP
                  : REA_COND;
  }
  if (d->arch == CS_ARCH_ARM && o->flow == REA_NEXT) {
    cs_arm *a = &i->detail->arm;
    for (unsigned j = 0; j < a->op_count; j++)
      if (a->operands[j].type == ARM_OP_REG &&
          a->operands[j].reg == ARM_REG_PC &&
          (a->operands[j].access & CS_AC_WRITE))
        o->flow = (a->cc != ARM_CC_INVALID && a->cc != ARM_CC_AL) ? REA_COND
                                                                  : REA_JUMP;
  }
  if (d->arch == CS_ARCH_ARM && i->id == ARM_INS_POP) {
    cs_arm *a = &i->detail->arm;
    for (unsigned n = 0; n < a->op_count; ++n) {
      if (a->operands[n].type == ARM_OP_REG && a->operands[n].reg == ARM_REG_PC)
        o->flow = (a->cc == ARM_CC_INVALID || a->cc == ARM_CC_AL) ? REA_RETURN
                                                                  : REA_COND;
    }
  }
  if (d->arch == CS_ARCH_ARM && o->arm_cc != ARM_CC_INVALID &&
      o->arm_cc != ARM_CC_AL && (o->flow == REA_RETURN || o->flow == REA_STOP))
    o->flow = REA_COND;
  if (d->arch == CS_ARCH_X86 &&
      (i->id == X86_INS_LOOP || i->id == X86_INS_LOOPE ||
       i->id == X86_INS_LOOPNE))
    o->flow = REA_COND;
  if (o->flow == REA_CALL || o->flow == REA_COND || o->flow == REA_JUMP) {
    // An instruction that writes PC may also contain a displacement or
    // arithmetic immediate. Only branch encodings define an immediate operand
    // as the actual destination.
    bool direct = d->arch == CS_ARCH_X86 && o->count == 1;
    if (d->arch == CS_ARCH_ARM)
      direct = i->id == ARM_INS_B || i->id == ARM_INS_BL ||
               i->id == ARM_INS_BLX || i->id == ARM_INS_CBZ ||
               i->id == ARM_INS_CBNZ;
    if (d->arch == CS_ARCH_ARM64)
      direct = i->id == ARM64_INS_B || i->id == ARM64_INS_BC ||
               i->id == ARM64_INS_BL || i->id == ARM64_INS_CBZ ||
               i->id == ARM64_INS_CBNZ || i->id == ARM64_INS_TBZ ||
               i->id == ARM64_INS_TBNZ;
    if (direct && o->count && o->operands[o->count - 1].kind == REA_IMM) {
      o->target = (uint64_t)o->operands[o->count - 1].imm;
      o->has_target = 1;
    }
  }
  // Capstone ARM64 detail supplies the register class instead of a size field.
  if (d->arch == CS_ARCH_ARM64) {
    for (unsigned j = 0; j < o->count; ++j) {
      rea_operand *p = &o->operands[j];
      if (p->kind != REA_REG)
        continue;
      switch (p->reg[0]) {
      case 'x':
      case 'd':
      case 'l':
      case 'f':
        p->width = 64;
        break;
      case 'w':
        p->width = 32;
        break;
      case 's':
        p->width = !strcmp(p->reg, "sp") ? 64 : 32;
        break;
      case 'q':
      case 'v':
        p->width = 128;
        break;
      case 'h':
        p->width = 16;
        break;
      case 'b':
        p->width = 8;
        break;
      }
    }
  }
  return 1;
}
