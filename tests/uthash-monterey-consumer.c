/* Compiled outside the keg; never a bottle payload. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <utarray.h>
#include <uthash.h>
#include <utlist.h>
#include <utringbuffer.h>
#include <utstack.h>
#include <utstring.h>

#if !defined(__APPLE__) || !defined(__aarch64__) || __ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ != 120000
#error "The consumer must really target arm64 macOS 12.0"
#endif

struct entry {
    int id;
    struct entry *next;
    UT_hash_handle hh;
};
int main(void) {
    struct entry *table = NULL, *found = NULL, *stack = NULL, *list = NULL;
    struct entry a = { .id = 42 };
    struct entry b = { .id = 99 };
    int id = 42;
    HASH_ADD_INT(table, id, &a);
    HASH_FIND_INT(table, &id, found);
    if (found != &a || HASH_COUNT(table) != 1) return 1;
    HASH_DEL(table, &a);

    LL_APPEND(list, &a);
    LL_APPEND(list, &b);
    if (list != &a || list->next != &b) return 2;
    LL_DELETE(list, &b);
    LL_DELETE(list, &a);

    STACK_PUSH(stack, &a);
    STACK_PUSH(stack, &b);
    STACK_POP(stack, found);
    if (found != &b || stack != &a) return 3;

    UT_array *array;
    utarray_new(array, &ut_int_icd);
    utarray_push_back(array, &id);
    if (utarray_len(array) != 1 || *(int *)utarray_eltptr(array, 0) != id) return 4;
    utarray_free(array);

    UT_ringbuffer *ring;
    utringbuffer_new(ring, 2, &ut_int_icd);
    utringbuffer_push_back(ring, &id);
    if (utringbuffer_len(ring) != 1 || *(int *)utringbuffer_eltptr(ring, 0) != id) return 5;
    utringbuffer_free(ring);

    UT_string *string;
    utstring_new(string);
    utstring_printf(string, "uthash-hosted-%d", id);
    if (strcmp(utstring_body(string), "uthash-hosted-42") != 0) return 6;
    utstring_free(string);
    puts("uthash arm64 macOS 12.0 target, hosted consumer passed");
    return 0;
}
