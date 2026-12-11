#include <stddef.h>
extern "C" {
void* memcpy(void* d, const void* s, size_t n) { auto* a = (unsigned char*)d; auto* b = (const unsigned char*)s; while (n--) *a++ = *b++; return d; }
void* memset(void* d, int c, size_t n) { auto* a = (unsigned char*)d; while (n--) *a++ = (unsigned char)c; return d; }
}
