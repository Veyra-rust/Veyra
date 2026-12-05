// SPDX-License-Identifier: MIT
typedef unsigned char U8;
typedef unsigned int U32;
typedef struct Pixel { U8 tag; U32 width; } Pixel;
typedef const Pixel ReadPixel;
typedef ReadPixel *PixelView;
typedef union Choice { U32 value; int count; } Choice;
typedef struct Signed { U32 tag; short delta; } Signed;
__attribute__((noinline)) U32 get_width(PixelView p) { return p->width; }
__attribute__((noinline)) void set_width(Pixel *p, U32 w) { p->width = w; }
__attribute__((noinline)) U32 next_width(PixelView p) { return p[1].width; }
__attribute__((noinline)) U8 padding(PixelView p) { return ((const U8 *)p)[2]; }
__attribute__((noinline)) U8 partial(const volatile Pixel *p) { return ((const volatile U8 *)&p->width)[1]; }
__attribute__((noinline)) U32 previous(PixelView p) { return p[-1].width; }
__attribute__((noinline)) void set_previous(Pixel *p, U32 w) { p[-1].width = w; }
__attribute__((noinline)) U32 ambiguous(const Choice *p) { return p->value; }
__attribute__((noinline)) long get_delta(const Signed *p) { return p->delta; }
__attribute__((noinline)) U32 indexed(PixelView p, unsigned long i) { return p[i].width; }
typedef struct Flagged { U32 tag; volatile U32 width; } Flagged;
__attribute__((noinline)) U8 partial_member(Flagged *p) { return ((volatile U8 *)&p->width)[1]; }
__attribute__((noinline)) void set_partial(Flagged *p, U8 b) { ((volatile U8 *)&p->width)[1] = b; }
typedef struct WithArray { U8 header[4]; U32 width; U32 *data; } WithArray;
__attribute__((noinline)) U32 after_array(const WithArray *p) { return p->width; }
__attribute__((noinline)) U32 *get_data(const WithArray *p) { return p->data; }
__attribute__((noinline)) void set_data(WithArray *p, U32 *q) { p->data = q; }
__attribute__((noinline)) PixelView advance(PixelView p) { return p + 1; }
__attribute__((noinline)) U32 returned_width(PixelView p) { return advance(p)->width; }
