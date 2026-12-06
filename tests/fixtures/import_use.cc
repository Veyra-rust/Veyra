extern "C" int imported_diff(int left, int right);
extern "C" int imported_sum(int left, int right);

// Keep the external declarations in the caller's unoptimized DWARF.
namespace api {
using ::imported_diff;
using ::imported_sum;
}

extern "C" int use_diff(int x, int y) { return api::imported_diff(y, x) + 5; }
extern "C" int use_sum(int x, int y) { return api::imported_sum(y, x) + 5; }
