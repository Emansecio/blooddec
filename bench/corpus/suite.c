#include <stdint.h>
#include <stdio.h>

__attribute__((noinline))
int add_mul(int a, int b, int c) {
    return (a + b) * c;
}

__attribute__((noinline))
int abs_i32(int x) {
    if (x < 0) return -x;
    return x;
}

__attribute__((noinline))
int clamp_i32(int x, int lo, int hi) {
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

__attribute__((noinline))
int sum_loop(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        s += i;
    }
    return s;
}

__attribute__((noinline))
uint32_t hash_u32(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

__attribute__((noinline))
int switch_jump(int x) {
    switch (x) {
    case 0: return 11;
    case 1: return 22;
    case 2: return 33;
    case 3: return 44;
    case 4: return 55;
    case 5: return 66;
    case 6: return 77;
    default: return -1;
    }
}

__attribute__((noinline))
int gcd_iter(int a, int b) {
    while (b != 0) {
        int t = a % b;
        a = b;
        b = t;
    }
    return a;
}

__attribute__((noinline))
int fib_rec(int n) {
    if (n <= 1) return n;
    return fib_rec(n - 1) + fib_rec(n - 2);
}

__attribute__((noinline))
const char *greet_msg(int flag) {
    if (flag) return "blooddec_fast_path";
    return "blooddec_slow_path";
}

int main(void) {
    printf("%d %d %d %d %u %d %d %d %s\n",
           add_mul(2, 3, 4),
           abs_i32(-9),
           clamp_i32(50, 0, 10),
           sum_loop(10),
           hash_u32(42u),
           switch_jump(3),
           gcd_iter(48, 18),
           fib_rec(7),
           greet_msg(1));
    return 0;
}
