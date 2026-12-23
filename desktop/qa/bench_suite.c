#include <stdint.h>

typedef struct Entity {
    int32_t hp;
    uint32_t flags;
    float x;
    float y;
    float vx;
    float vy;
} Entity;

#define EXPORT __declspec(dllexport)
int _fltused = 1;

/* 1. Nested 2D loop with accumulator and conditional skip */
EXPORT int64_t nested_matrix_sum(const int32_t *m, int rows, int cols) {
    int64_t sum = 0;
    for (int r = 0; r < rows; r++) {
        for (int c = 0; c < cols; c++) {
            int32_t v = m[r * cols + c];
            if (v > 0) sum += v;
        }
    }
    return sum;
}

/* 2. Recursive Euclid GCD with signed modulo (idiv) */
EXPORT int32_t gcd_recursive(int32_t a, int32_t b) {
    if (b == 0) return a;
    return gcd_recursive(b, a % b);
}

/* 3. Dense 8-case switch jump table */
EXPORT int32_t dispatch_opcode(uint32_t op, int32_t x, int32_t y) {
    switch (op) {
        case 0: return x + y;
        case 1: return x - y;
        case 2: return x * y;
        case 3: return (y != 0) ? (x / y) : -1;
        case 4: return x ^ y;
        case 5: return x & y;
        case 6: return x | y;
        case 7: return (x << 2) + y;
        default: return 0x7fffffff;
    }
}

/* 4. C Struct pointer + float32 physics + branch */
EXPORT void update_entity(Entity *e, float dt) {
    if (e->hp <= 0) return;
    e->x = e->x + e->vx * dt;
    e->y = e->y + e->vy * dt;
    if (e->x > 100.0f) {
        e->x = 100.0f;
        e->flags |= 1u;
    }
}

/* 5. IEEE-754 double math + hardware sqrtsd */
EXPORT double distance_2d(double x1, double y1, double x2, double y2) {
    double dx = x2 - x1;
    double dy = y2 - y1;
    double sq = dx * dx + dy * dy;
    double res;
    __asm__("sqrtsd %1, %0" : "=x"(res) : "x"(sq));
    return res;
}

/* 6. Linear MBA obfuscated expression preserved in binary for deobfuscation check */
EXPORT __attribute__((optnone)) uint32_t mba_obf(uint32_t a, uint32_t b) {
    uint32_t t1 = (a | b) + (a & b);
    uint32_t t2 = (a | b) - (a & b);
    return t1 ^ t2;
}

/* 7. Auto-vectorizable loop (SSE2 SIMD under -O2) */
EXPORT uint32_t simd_checksum(const uint32_t *arr, uint32_t n) {
    uint32_t acc = 0;
    for (uint32_t i = 0; i < n; i++) {
        acc += arr[i] ^ 0x5a5a5a5au;
    }
    return acc;
}

/* 8. 6-parameter Win64 stack-arg function reading a .rdata global lookup table */
static const uint32_t kGlobalWeights[8] = { 3u, 7u, 11u, 13u, 17u, 19u, 23u, 29u };

EXPORT int32_t sum6_with_global(int32_t a, int32_t b, int32_t c, int32_t d, int32_t e, int32_t f) {
    uint32_t idx = (uint32_t)(a + e) & 7u;
    return (int32_t)(kGlobalWeights[idx] * (uint32_t)(a + b)) + (c - d) + e * 3 + f * 5;
}

/* 9. Multi-call function branching on callee return values (tested with Call-Oracle trace verification) */
EXPORT int32_t pipeline_with_calls(int32_t x, int32_t y) {
    uint32_t t = mba_obf((uint32_t)x, (uint32_t)y);
    if (t & 1u) {
        return dispatch_opcode((uint32_t)x & 7u, (int32_t)t, y) + 10;
    }
    return dispatch_opcode(((uint32_t)y & 7u), x, (int32_t)t) - 10;
}

int __stdcall _DllMainCRTStartup(void *h, uint32_t reason, void *res) {
    (void)h; (void)reason; (void)res;
    return 1;
}
