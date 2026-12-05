/* SPDX-License-Identifier: MIT */
#include "veyra_plugin.h"
#include <stdio.h>


#ifndef ABI_VERSION
#define ABI_VERSION VRA_ABI_V1
#endif

static int32_t inspect(const vra_image_v1 *image, vra_write_v1 write, void *context) {
    if (image->abi_version != VRA_ABI_V1 || image->struct_size < sizeof *image ||
        image->file_slice.len == 0)
        return 1;
    if (image->file_slice.data[0] == 0) {
        return write(context, (const uint8_t *)"?", 1);
    }
    if (image->file_slice.data[0] == 1) {
        static const uint8_t chunk[65536] = {0};
        for (size_t sent = 0; sent <= (16u << 20); sent += sizeof chunk) {
            if (write(context, chunk, sizeof chunk) != 0)
                return 1;
        }
        return 0;
    }
    char result[160];
    int length = snprintf(result, sizeof result,
                          "{\"bytes\":%zu,\"bits\":%u,\"first\":%u,\"arch\":\"%.*s\"}",
                          image->file_slice.len, (unsigned)image->address_bits,
                          (unsigned)image->file_slice.data[0],
                          (int)image->architecture.len, (const char *)image->architecture.data);
    if (length < 1 || (size_t)length >= sizeof result)
        return 2;
    if (write(context, (const uint8_t *)result, 1) != 0)
        return 3;
    return write(context, (const uint8_t *)result + 1, (size_t)length - 1);
}

VRA_EXPORT const vra_descriptor_v1 *vra_plugin_v1(void) {
    static const uint8_t name[] = "image-summary";
    static const vra_descriptor_v1 plugin = {
        ABI_VERSION, sizeof(vra_descriptor_v1), {name, sizeof name - 1}, inspect
    };
    return &plugin;
}
