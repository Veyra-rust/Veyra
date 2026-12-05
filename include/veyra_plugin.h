/* SPDX-License-Identifier: MIT */
#ifndef VEYRA_PLUGIN_H
#define VEYRA_PLUGIN_H
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define VRA_EXPORT __declspec(dllexport)
#else
#define VRA_EXPORT __attribute__((visibility("default")))
#endif
#ifdef __cplusplus
extern "C" {
#endif

#define VRA_ABI_V1 1u
typedef struct {
    const uint8_t *data;
    size_t len;
} vra_bytes_v1;

typedef struct {
    uint32_t abi_version;
    uint32_t struct_size;
    vra_bytes_v1 file_slice;
    vra_bytes_v1 architecture;
    vra_bytes_v1 format;
    uint64_t slice_file_offset;
    uint64_t entry;
    uint8_t has_entry;
    uint8_t address_bits;
    uint8_t big_endian;
} vra_image_v1;

/* Append UTF-8 JSON to the host buffer. Return zero on success. */
typedef int32_t (*vra_write_v1)(void *context, const uint8_t *data, size_t length);
/* The host may call inspect concurrently. The image, its spans and context are
 * borrowed only for this call. Invoke write synchronously on the calling
 * thread, with the supplied context. Emit one JSON value, at most 16 MiB.
 * Plugin allocations stay owned by the plugin. Exceptions must not cross
 * this C boundary. Future V1 fields will be appended after existing fields. */
typedef int32_t (*vra_inspect_v1)(const vra_image_v1 *image, vra_write_v1 write, void *context);
typedef struct {
    uint32_t abi_version;
    uint32_t struct_size;
    vra_bytes_v1 command;
    vra_inspect_v1 inspect;
} vra_descriptor_v1;

/* Return a descriptor with static lifetime. All names are length-delimited UTF-8. */
VRA_EXPORT const vra_descriptor_v1 *vra_plugin_v1(void);
#ifdef __cplusplus
}
#endif
#endif
