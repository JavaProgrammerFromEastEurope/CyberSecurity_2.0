#include <linux/landlock.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
_Static_assert(sizeof(struct landlock_path_beneath_attr) == 12, "path ABI size");
_Static_assert(offsetof(struct landlock_path_beneath_attr, allowed_access) == 0, "access offset");
_Static_assert(offsetof(struct landlock_path_beneath_attr, parent_fd) == 8, "fd offset");
_Static_assert(sizeof(((struct landlock_ruleset_attr *)0)->handled_access_fs) == 8, "ruleset prefix width");
_Static_assert(offsetof(struct landlock_ruleset_attr, handled_access_fs) == 0, "ruleset prefix offset");
int main(void) {
    struct landlock_path_beneath_attr a = { .allowed_access = UINT64_C(0x0123456789abcdef), .parent_fd = -1234567 };
    const unsigned char *p = (const unsigned char *)&a;
    for (size_t i = 0; i < sizeof(a); ++i) printf("%02x", (unsigned)p[i]);
    puts("");
    return 0;
}
