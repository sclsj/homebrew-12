#include <stdio.h>
#include <string.h>
#include <lzma.h>
#include <zstd.h>
int main(void) {
  const char input[] = "historical ABI consumer";
  unsigned char packed[1024], result[1024];
  size_t n = ZSTD_compress(packed, sizeof packed, input, sizeof input, 1);
  if (ZSTD_isError(n)) return 1;
  size_t m = ZSTD_decompress(result, sizeof result, packed, n);
  if (m != sizeof input || memcmp(input, result, m)) return 2;
  size_t out = 0, in = 0, decoded = 0;
  uint64_t limit = UINT64_MAX;
  if (lzma_easy_buffer_encode(1, LZMA_CHECK_CRC64, NULL,
      (const unsigned char *)input, sizeof input, packed, &out, sizeof packed) != LZMA_OK) return 3;
  if (lzma_stream_buffer_decode(&limit, 0, NULL, packed, &in, out,
      result, &decoded, sizeof result) != LZMA_OK) return 4;
  if (decoded != sizeof input || memcmp(input, result, decoded)) return 5;
  printf("XZ %s; Zstd %s\n", lzma_version_string(), ZSTD_versionString());
  return 0;
}
