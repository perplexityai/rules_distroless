#include <string.h>
#include <zlib.h>

// The header and the library are of the same package version, and not of the host.
int main(void) {
  return strcmp(ZLIB_VERSION, "1.2.11") || strcmp(zlibVersion(), ZLIB_VERSION);
}
