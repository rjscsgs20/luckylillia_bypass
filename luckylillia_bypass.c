/* luckylillia_bypass：LuckyLillia.NTQQ.node 免 token 补丁（LD_PRELOAD）。 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#define CAVE_VA 0x618300UL
#define N(a) (sizeof(a) / sizeof(*(a)))

/* 代码洞：VMP trampoline 与鉴权网络拦截桩（尾部为运行时填入的指针表）。 */
static const char CB_HEX[] =
  "41335493043d0ddbe343742c3d0404349374253d33541961741e3d4bace63074173d958549957410"
  "3d1bb68f8e74093dc78918e27402eb0489c2f7d2488d0cbd05e72c60ff25ce0000009c4c3b0dce00"
  "000075204983fb01751a4d39ec75154d85e474106683faff750a6642c7449ffc0c00eb0666428954"
  "9ffc9d4200441c144a895c5cfeff259d0000009c483b359d000000750731db48891aeb03488b1a9d"
  "480fb3c94889dfff258b0000009c483b1d8b000000751448baffffffffffffff7f4b89940a7a85ff"
  "ffeb084b8b940a7a85ffff9d4a8994167a85ffffff25660000009c4c3b0566000000750e49c7c101"
  "0000004c894c825ceb054c8b4c825c9d41c1c20dff254e000000488b842490000000ff2548000000"
  "11111111111111112222222222222222333333333333333344444444444444445555555555555555"
  "6666666666666666777777777777777788888888888888889999999999999999aaaaaaaaaaaaaaaa"
  "0fb78424300100006683f8ff750f66c78424300100000c00b80c000000e9000000004c8bac249004"
  "00004983fdff751f6683bc24980400000c75144531ed488dbc249804000031c0b91e000000f3abe9"
  "0000000066c707ffffc3534889fb4883ec30660fefc00f1104240f114424100f114424204889e731"
  "f6e8000000004889c1660fefc00f1141080f1141180f1141280f1141380f11414848c703ffffffff"
  "488943084883c4305bc34c8bc749b96170692d617574684d3908742449b96c6c626f742d61704d39"
  "08741549b96c6c626f742e77754d39087406ff2520ebfeffb8feffffffc3";

/* 跳转补丁表。 */
struct patch { uint32_t rva, dst; uint8_t len, siglen, sig[8]; };
static const struct patch PATCHES[]={
  {0x311dd0,0x6184bc,7,7,{0x55,0x41,0x57,0x41,0x56,0x41,0x55}},
  {0x6cd299,0x618300,13,5,{0x41,0x33,0x54,0x93,0x04}},
  {0x6cff0d,0x61834a,16,6,{0x66,0x42,0x89,0x54,0x9f,0xfc}},
  {0x77ee36,0x61838b,11,4,{0x48,0x8b,0x1c,0x22}},
  {0xda90b7,0x6183ad,16,8,{0x4b,0x8b,0x94,0x0a,0x7a,0x85,0xff,0xff}},
  {0xe7ed32,0x6183e2,9,5,{0x4c,0x8b,0x4c,0x82,0x5c}},
  {0x3390b5,0x61840a,10,2,{0x74,0x3c}},
  {0x218de6,0x618468,8,8,{0x0f,0xb7,0x84,0x24,0x30,0x01,0x00,0x00}},
  {0x214d33,0x61848a,8,8,{0x4c,0x8b,0xac,0x24,0x90,0x04,0x00,0x00}},
  {0x323362,0x3235c8,6,6,{0x0f,0x85,0x60,0x02,0x00,0x00}},
  {0x215532,0x215398,5,5,{0xe8,0x57,0xa0,0xf5,0xff}},
  {0x219790,0x6184bc,6,6,{0x55,0x41,0x57,0x41,0x56,0x41}},
  {0x335630,0x6184bc,6,6,{0x55,0x41,0x57,0x41,0x56,0x41}},
  {0x21501c,0x215077,5,5,{0x74,0x59,0x48,0x8b,0x84}},
  {0x2150a1,0x21516c,6,6,{0x0f,0x84,0xc5,0x00,0x00,0x00}},
  {0x3783b6,0x37848a,6,6,{0x0f,0x84,0xce,0x00,0x00,0x00}},
};
/* call 补丁表：鉴权 HTTP 传输、鉴权域名解析拦截。 */
static const struct patch CALLPATCH[]={
  {0x1e06b3,0x6184c2,5,5,{0xe8,0xb8,0x40,0x28,0x00}},
  {0x32a583,0x6184c2,5,5,{0xe8,0xe8,0xa1,0x13,0x00}},
  {0x53e7b2,0x618512,6,6,{0xff,0x15,0xb0,0x88,0x0c,0x00}},
};

struct expect { uint32_t rva, val; };
static const struct expect EXP[]={
  {0xed4140,0xc0feab17U},{0xed4dc4,0x923dea3bU},{0xed5dcc,0x3dff9ff7U},
  {0xed6dd4,0xff127625U},{0xed7de8,0x6b4e72c7U},{0xed8df0,0x8589089fU},
  {0xed8f70,0x79bd1ae1U},{0xed9c78,0x890ab5f3U},{0xed9df8,0xbbb160c4U},
  {0xed9e64,0x358ba78bU},{0xedae0c,0x54861465U},{0xedbe2c,0xafe8fd4cU},
  {0xedce34,0x9e50b67bU},{0xedd860,0xe5335b38U},{0xedda7c,0x51a72e7bU},
};

/* CB 内指针槽 -> 模块 RVA。 */
struct slot { uint32_t o, rva; };
static const struct slot SLOT[]={
  {0x118,0x6cd2a6},
  {0x120,0x969902},
  {0x128,0x6cff1d},
  {0x130,0x930d6e},
  {0x138,0x77ee41},
  {0x140,0xbaa04c},
  {0x148,0xda90c7},
  {0x150,0xaca653},
  {0x158,0xe7ed3b},
  {0x160,0x3390bf},
};

struct rel { uint16_t o, e; uint32_t t; };
static const struct rel RR[]={
  {0x186,0x18a,0x218deeU},
  {0x1b8,0x1bc,0x214d3bU},
  {0x1e2,0x1e6,0x463b00U},
};

static int patched, lock;

static int write_mem(uintptr_t a, const void *p, size_t n)
{
  uintptr_t lo = a & ~4095UL, hi = (a + n + 4095UL) & ~4095UL;
  if (mprotect((void *)lo, hi - lo, 7)) return 0;
  memcpy((void *)a, p, n);
  __builtin___clear_cache((char *)a, (char *)a + n);
  mprotect((void *)lo, hi - lo, 5);
  return 1;
}

static unsigned nibble(char c)
{
  return (unsigned)(c <= '9' ? c - '0' : (c | 32) - 'a' + 10);
}

static int match_sigs(uintptr_t b, const struct patch *t, unsigned n)
{
  for (unsigned i = 0; i < n; i++)
    if (memcmp((const void *)(b + t[i].rva), t[i].sig, t[i].siglen)) return 0;
  return 1;
}

static int put_patches(uintptr_t b, const struct patch *t, unsigned n, unsigned char op)
{
  for (unsigned i = 0; i < n; i++) {
    unsigned char c[16];
    int32_t d = (int32_t)((int64_t)t[i].dst - (int64_t)(t[i].rva + 5));
    c[0] = op;
    memcpy(c + 1, &d, 4);
    memset(c + 5, 0x90, t[i].len - 5);
    if (!write_mem(b + t[i].rva, c, t[i].len)) return 0;
  }
  return 1;
}

static int apply(uintptr_t b)
{
  unsigned char cb[0x24e];
  for (unsigned i = 0; i < N(cb); i++)
    cb[i] = (unsigned char)(nibble(CB_HEX[i * 2]) << 4 | nibble(CB_HEX[i * 2 + 1]));
  for (unsigned i = 0; i < N(RR); i++) {
    int32_t d = (int32_t)((int64_t)RR[i].t - (int64_t)(CAVE_VA + RR[i].e));
    memcpy(cb + RR[i].o, &d, 4);
  }
  for (unsigned i = 0; i < N(SLOT); i++) {
    uint64_t q = b + SLOT[i].rva;
    memcpy(cb + SLOT[i].o, &q, 8);
  }
  if (!write_mem(b + CAVE_VA, cb, sizeof cb)) return 0;
  if (!put_patches(b, PATCHES, N(PATCHES), 0xe9)) return 0;
  if (!put_patches(b, CALLPATCH, N(CALLPATCH), 0xe8)) return 0;
  for (unsigned i = 0; i < N(EXP); i++)
    if (!write_mem(b + EXP[i].rva, &EXP[i].val, 4)) return 0;
  return 1;
}

static int try_patch(void *h)
{
  struct link_map *lm = 0;
  if (dlinfo(h, RTLD_DI_LINKMAP, &lm) || !lm || !lm->l_addr) return 0;
  if (!lm->l_name || !strstr(lm->l_name, "LuckyLillia")) return 0;
  uintptr_t b = (uintptr_t)lm->l_addr;
  if (*(const uint32_t *)b != 0x464c457fU) return 0;
  if (*(const unsigned char *)(b + CAVE_VA) != 0xcc) return 0;
  if (!match_sigs(b, PATCHES, N(PATCHES))) return 0;
  if (!match_sigs(b, CALLPATCH, N(CALLPATCH))) return 0;
  return apply(b);
}

static void on_dlopen(void *h)
{
  if (__atomic_load_n(&patched, __ATOMIC_ACQUIRE)) return;
  while (__atomic_exchange_n(&lock, 1, __ATOMIC_ACQUIRE)) usleep(200);
  if (!__atomic_load_n(&patched, __ATOMIC_ACQUIRE) && try_patch(h))
    __atomic_store_n(&patched, 1, __ATOMIC_RELEASE);
  __atomic_store_n(&lock, 0, __ATOMIC_RELEASE);
}

static void *(*real_dlopen)(const char *, int);

void *dlopen(const char *f, int m)
{
  if (!real_dlopen) real_dlopen = (void *(*)(const char *, int))dlsym(RTLD_NEXT, "dlopen");
  void *h = real_dlopen ? real_dlopen(f, m) : 0;
  if (h) on_dlopen(h);
  return h;
}

__attribute__((constructor)) static void init(void)
{
  real_dlopen = (void *(*)(const char *, int))dlsym(RTLD_NEXT, "dlopen");
  const char *cur = getenv("AUTH_TOKEN");
  if (!cur || !*cur) setenv("AUTH_TOKEN", "luckylillia-bypass", 1);
}
