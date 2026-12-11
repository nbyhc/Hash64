/* Hash64 - 64-bit file hash calculator. Pure C + Win32, no external crypto libs. */
#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "ids.h"

#define WM_PROGRESS (WM_APP + 1)
#define WM_FINISHED (WM_APP + 2)
#define WM_ALLDONE  (WM_APP + 3)
#define BUFSIZE     (1u << 20)
#define RESLEN      4096

/* ---------- global state ---------- */
static HWND      g_hwnd;
static wchar_t (*g_files)[MAX_PATH];
static int       g_fileCount, g_threadCount;
static volatile LONG g_next, g_live;
static volatile BOOL g_stop;
static wchar_t  *g_results;
static unsigned char *g_flags;
static int       g_flush, g_doneCount;
static HANDLE   *g_threads;
static BOOL      g_showVer, g_showDate;
static int       g_want;                 /* bit0 CRC32, 1 MD5, 2 SHA1, 3 SHA256 */

/* ---------- CRC32 ---------- */
static uint32_t crc_tab[256];
static void crc_init(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        crc_tab[i] = c;
    }
}
static uint32_t crc32_up(uint32_t crc, const uint8_t *p, size_t n) {
    while (n--) crc = crc_tab[(crc ^ *p++) & 0xFF] ^ (crc >> 8);
    return crc;
}

/* ---------- MD5 ---------- */
typedef struct { uint32_t a, b, c, d; uint64_t len; uint8_t buf[64]; size_t idx; } MD5_CTX;
static const uint32_t K5[64] = {
0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};
static const uint8_t S5[64] = {
 7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
 5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
 4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
 6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21};
#define ROL(x,n) (((x) << (n)) | ((x) >> (32 - (n))))
static void md5_init(MD5_CTX *c) {
    c->a=0x67452301; c->b=0xefcdab89; c->c=0x98badcfe; c->d=0x10325476;
    c->len=0; c->idx=0;
}
static void md5_block(MD5_CTX *c, const uint8_t *p) {
    uint32_t m[16], a=c->a, b=c->b, cc=c->c, d=c->d;
    for (int i=0;i<16;i++) m[i]=(uint32_t)p[i*4]|((uint32_t)p[i*4+1]<<8)|((uint32_t)p[i*4+2]<<16)|((uint32_t)p[i*4+3]<<24);
    for (int i=0;i<64;i++) {
        uint32_t f, g, t;
        if (i<16)      { f=(b&cc)|(~b&d);       g=i; }
        else if (i<32) { f=(d&b)|(~d&cc);       g=(5*i+1)&15; }
        else if (i<48) { f=b^cc^d;              g=(3*i+5)&15; }
        else           { f=cc^(b|~d);           g=(7*i)&15; }
        t=d; d=cc; cc=b; b=b+ROL(a+f+K5[i]+m[g], S5[i]); a=t;
    }
    c->a+=a; c->b+=b; c->c+=cc; c->d+=d;
}
static void md5_up(MD5_CTX *c, const uint8_t *p, size_t n) {
    c->len += n;
    while (n) {
        size_t k = 64 - c->idx; if (k > n) k = n;
        memcpy(c->buf + c->idx, p, k); c->idx += k; p += k; n -= k;
        if (c->idx == 64) { md5_block(c, c->buf); c->idx = 0; }
    }
}
static void md5_final(MD5_CTX *c, uint8_t out[16]) {
    uint64_t bits = c->len * 8;
    uint8_t pad[64] = {0x80};
    size_t pl = (c->idx < 56) ? (56 - c->idx) : (120 - c->idx);
    md5_up(c, pad, pl);
    uint8_t lb[8]; for (int i=0;i<8;i++) lb[i]=(uint8_t)(bits>>(i*8));
    md5_up(c, lb, 8);
    for (int i=0;i<4;i++) {
        out[i]   =(uint8_t)(c->a>>(i*8)); out[4+i] =(uint8_t)(c->b>>(i*8));
        out[8+i] =(uint8_t)(c->c>>(i*8)); out[12+i]=(uint8_t)(c->d>>(i*8));
    }
}

/* ---------- SHA1 ---------- */
typedef struct { uint32_t h[5]; uint64_t len; uint8_t buf[64]; size_t idx; } SHA1_CTX;
static void sha1_init(SHA1_CTX *c) {
    c->h[0]=0x67452301; c->h[1]=0xefcdab89; c->h[2]=0x98badcfe;
    c->h[3]=0x10325476; c->h[4]=0xc3d2e1f0; c->len=0; c->idx=0;
}
static void sha1_block(SHA1_CTX *c, const uint8_t *p) {
    uint32_t w[80];
    for (int i=0;i<16;i++) w[i]=((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|p[i*4+3];
    for (int i=16;i<80;i++) w[i]=ROL(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
    uint32_t a=c->h[0], b=c->h[1], cc=c->h[2], d=c->h[3], e=c->h[4];
    for (int i=0;i<80;i++) {
        uint32_t f, k, t;
        if (i<20)      { f=(b&cc)|(~b&d);            k=0x5a827999; }
        else if (i<40) { f=b^cc^d;                   k=0x6ed9eba1; }
        else if (i<60) { f=(b&cc)|(b&d)|(cc&d);      k=0x8f1bbcdc; }
        else           { f=b^cc^d;                   k=0xca62c1d6; }
        t=ROL(a,5)+f+e+k+w[i]; e=d; d=cc; cc=ROL(b,30); b=a; a=t;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d; c->h[4]+=e;
}
static void sha1_up(SHA1_CTX *c, const uint8_t *p, size_t n) {
    c->len += n;
    while (n) {
        size_t k = 64 - c->idx; if (k > n) k = n;
        memcpy(c->buf + c->idx, p, k); c->idx += k; p += k; n -= k;
        if (c->idx == 64) { sha1_block(c, c->buf); c->idx = 0; }
    }
}
static void sha1_final(SHA1_CTX *c, uint8_t out[20]) {
    uint64_t bits = c->len * 8;
    uint8_t pad[64] = {0x80};
    size_t pl = (c->idx < 56) ? (56 - c->idx) : (120 - c->idx);
    sha1_up(c, pad, pl);
    uint8_t lb[8]; for (int i=0;i<8;i++) lb[i]=(uint8_t)(bits>>(56-i*8));
    sha1_up(c, lb, 8);
    for (int i=0;i<5;i++) {
        out[i*4]= (uint8_t)(c->h[i]>>24); out[i*4+1]= (uint8_t)(c->h[i]>>16);
        out[i*4+2]=(uint8_t)(c->h[i]>>8); out[i*4+3]= (uint8_t)c->h[i];
    }
}

/* ---------- SHA256 ---------- */
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t idx; } SHA256_CTX;
static const uint32_t K256[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha256_init(SHA256_CTX *c) {
    static const uint32_t iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                                   0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->h, iv, sizeof iv); c->len=0; c->idx=0;
}
static void sha256_block(SHA256_CTX *c, const uint8_t *p) {
    uint32_t w[64];
    for (int i=0;i<16;i++) w[i]=((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|p[i*4+3];
    for (int i=16;i<64;i++) {
        uint32_t s0=ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1=ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10);
        w[i]=w[i-16]+s0+w[i-7]+s1;
    }
    uint32_t a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],hh=c->h[7];
    for (int i=0;i<64;i++) {
        uint32_t s1=ROR(e,6)^ROR(e,11)^ROR(e,25);
        uint32_t ch=(e&f)^(~e&g);
        uint32_t t1=hh+s1+ch+K256[i]+w[i];
        uint32_t s0=ROR(a,2)^ROR(a,13)^ROR(a,22);
        uint32_t mj=(a&b)^(a&cc)^(b&cc);
        uint32_t t2=s0+mj;
        hh=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=hh;
}
static void sha256_up(SHA256_CTX *c, const uint8_t *p, size_t n) {
    c->len += n;
    while (n) {
        size_t k = 64 - c->idx; if (k > n) k = n;
        memcpy(c->buf + c->idx, p, k); c->idx += k; p += k; n -= k;
        if (c->idx == 64) { sha256_block(c, c->buf); c->idx = 0; }
    }
}
static void sha256_final(SHA256_CTX *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    uint8_t pad[64] = {0x80};
    size_t pl = (c->idx < 56) ? (56 - c->idx) : (120 - c->idx);
    sha256_up(c, pad, pl);
    uint8_t lb[8]; for (int i=0;i<8;i++) lb[i]=(uint8_t)(bits>>(56-i*8));
    sha256_up(c, lb, 8);
    for (int i=0;i<8;i++) {
        out[i*4]= (uint8_t)(c->h[i]>>24); out[i*4+1]= (uint8_t)(c->h[i]>>16);
        out[i*4+2]=(uint8_t)(c->h[i]>>8); out[i*4+3]= (uint8_t)c->h[i];
    }
}

/* ---------- combined hash: one read, all algorithms ---------- */
typedef struct {
    int want;
    uint32_t crc;
    MD5_CTX md5; SHA1_CTX sha1; SHA256_CTX sha256;
} HASH;
static void hexw(const uint8_t *b, int n, wchar_t *out) {
    static const wchar_t hx[] = L"0123456789ABCDEF";
    for (int i=0;i<n;i++) { out[i*2]=hx[b[i]>>4]; out[i*2+1]=hx[b[i]&15]; }
    out[n*2]=0;
}
static void hash_init(HASH *h) {
    h->want = g_want;
    if (h->want & 1) h->crc = 0xFFFFFFFFu;
    if (h->want & 2) md5_init(&h->md5);
    if (h->want & 4) sha1_init(&h->sha1);
    if (h->want & 8) sha256_init(&h->sha256);
}
static void hash_up(HASH *h, const uint8_t *p, size_t n) {
    if (h->want & 1) h->crc = crc32_up(h->crc, p, n);
    if (h->want & 2) md5_up(&h->md5, p, n);
    if (h->want & 4) sha1_up(&h->sha1, p, n);
    if (h->want & 8) sha256_up(&h->sha256, p, n);
}
static void hash_final(HASH *h, wchar_t out[4][65]) {
    uint8_t d[32];
    if (h->want & 1) wsprintfW(out[0], L"%08X", h->crc ^ 0xFFFFFFFFu);
    if (h->want & 2) { md5_final(&h->md5, d); hexw(d,16,out[1]); }
    if (h->want & 4) { sha1_final(&h->sha1, d); hexw(d,20,out[2]); }
    if (h->want & 8) { sha256_final(&h->sha256, d); hexw(d,32,out[3]); }
}

/* ---------- file metadata ---------- */
static void get_version(const wchar_t *path, wchar_t *out, int cap) {
    out[0] = 0;
    DWORD sz = GetFileVersionInfoSizeW(path, NULL);
    if (!sz) return;
    void *buf = malloc(sz);
    if (!buf) return;
    if (GetFileVersionInfoW(path, 0, sz, buf)) {
        VS_FIXEDFILEINFO *fi = NULL; UINT len = 0;
        if (VerQueryValueW(buf, L"\\", (void **)&fi, &len) && len) {
            wsprintfW(out, L"%u.%u.%u.%u",
                HIWORD(fi->dwFileVersionMS), LOWORD(fi->dwFileVersionMS),
                HIWORD(fi->dwFileVersionLS), LOWORD(fi->dwFileVersionLS));
        }
    }
    free(buf);
}
static void get_modified(HANDLE h, wchar_t *out, int cap) {
    out[0] = 0;
    FILETIME ft, lt; SYSTEMTIME st;
    if (!GetFileTime(h, NULL, NULL, &ft)) return;
    if (!FileTimeToLocalFileTime(&ft, &lt) || !FileTimeToSystemTime(&lt, &st)) return;
    wchar_t date[64], time[64];
    GetDateFormatW(LOCALE_USER_DEFAULT, DATE_SHORTDATE, &st, NULL, date, 64);
    GetTimeFormatW(LOCALE_USER_DEFAULT, 0, &st, NULL, time, 64);
    wsprintfW(out, L"%s, %s", date, time);
}

/* ---------- worker ---------- */
static void process_one(int idx, uint8_t *buf) {
    const wchar_t *path = g_files[idx];
    wchar_t *o = g_results + (size_t)idx * RESLEN;
    HANDLE h = CreateFileW(path, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        o += wsprintfW(o, L"无法打开文件 \"%s\"\r\n\r\n", path);
        PostMessageW(g_hwnd, WM_FINISHED, (WPARAM)idx, 0);
        return;
    }
    LARGE_INTEGER total; GetFileSizeEx(h, &total);
    HASH hs; hash_init(&hs);
    ULONGLONG done = 0; int lastpct = -1; DWORD rd;
    while (!g_stop && ReadFile(h, buf, BUFSIZE, &rd, NULL) && rd) {
        hash_up(&hs, buf, rd);
        done += rd;
        int pct = total.QuadPart > 0 ? (int)(done * 100 / (ULONGLONG)total.QuadPart) : 100;
        if (pct != lastpct) { lastpct = pct; PostMessageW(g_hwnd, WM_PROGRESS, (WPARAM)idx, (LPARAM)pct); }
    }
    if (g_stop) { CloseHandle(h); return; }
    CloseHandle(h);

    wchar_t ver[64] = L"", mod[64] = L"", hex[4][65] = {{0}};
    hash_final(&hs, hex);
    if (g_showVer) get_version(path, ver, 64);
    if (g_showDate) {
        HANDLE mh = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (mh != INVALID_HANDLE_VALUE) { get_modified(mh, mod, 64); CloseHandle(mh); }
    }
    o += wsprintfW(o, L"文件: %s\r\n", path);
    o += wsprintfW(o, L"大小: %I64u 字节\r\n", total.QuadPart);
    if (g_showVer && ver[0])  o += wsprintfW(o, L"文件版本: %s\r\n", ver);
    if (g_showDate && mod[0]) o += wsprintfW(o, L"修改日期: %s\r\n", mod);
    if (g_want & 2)   o += wsprintfW(o, L"MD5: %s\r\n", hex[1]);
    if (g_want & 4)   o += wsprintfW(o, L"SHA1: %s\r\n", hex[2]);
    if (g_want & 1)   o += wsprintfW(o, L"CRC32: %s\r\n", hex[0]);
    if (g_want & 8)   o += wsprintfW(o, L"SHA-256: %s\r\n", hex[3]);
    wsprintfW(o, L"\r\n");
    PostMessageW(g_hwnd, WM_FINISHED, (WPARAM)idx, 0);
}
static DWORD WINAPI worker(LPVOID arg) {
    (void)arg;
    uint8_t *buf = (uint8_t *)VirtualAlloc(NULL, BUFSIZE, MEM_COMMIT, PAGE_READWRITE);
    if (!buf) { InterlockedDecrement(&g_live); return 1; }
    for (;;) {
        if (g_stop) break;
        int idx = (int)InterlockedIncrement(&g_next) - 1;
        if (idx >= g_fileCount) break;
        process_one(idx, buf);
    }
    VirtualFree(buf, 0, MEM_RELEASE);
    if (InterlockedDecrement(&g_live) == 0) PostMessageW(g_hwnd, WM_ALLDONE, 0, 0);
    return 0;
}

/* ---------- helpers ---------- */
static void append_result(HWND hwnd, const wchar_t *text) {
    HWND ed = GetDlgItem(hwnd, IDC_RESULT);
    int n = GetWindowTextLengthW(ed);
    SendMessageW(ed, EM_SETSEL, n, n);
    SendMessageW(ed, EM_REPLACESEL, FALSE, (LPARAM)text);
    SendMessageW(ed, EM_SCROLLCARET, 0, 0);
}
static void flush_results(HWND hwnd) {
    while (g_flush < g_fileCount && g_flags[g_flush]) {
        append_result(hwnd, g_results + (size_t)g_flush * RESLEN);
        g_flush++;
    }
}
static void cleanup_threads(void) {
    if (g_threads) {
        WaitForMultipleObjects(g_threadCount, g_threads, TRUE, INFINITE);
        for (int i=0;i<g_threadCount;i++) CloseHandle(g_threads[i]);
        free(g_threads); g_threads = NULL;
    }
    free(g_files); free(g_results); free(g_flags);
    g_files = NULL; g_results = NULL; g_flags = NULL; g_fileCount = 0;
}
static void start_files(HWND hwnd, wchar_t **paths, int n, const wchar_t *dir) {
    if (!n || g_files) return;
    g_files    = (wchar_t (*)[MAX_PATH])calloc((size_t)n, MAX_PATH * sizeof(wchar_t));
    g_results  = (wchar_t *)calloc((size_t)n, RESLEN * sizeof(wchar_t));
    g_flags    = (unsigned char *)calloc((size_t)n, 1);
    if (!g_files || !g_results || !g_flags) { cleanup_threads(); return; }
    for (int i=0;i<n;i++) {
        if (dir && dir[0]) {
            wsprintfW(g_files[i], L"%s\\%s", dir, paths[i]);
            if (g_files[i][wcslen(g_files[i])-1] == L'\\') g_files[i][wcslen(g_files[i])-1] = 0;
        } else lstrcpynW(g_files[i], paths[i], MAX_PATH);
    }
    g_fileCount = n; g_next = 0; g_stop = FALSE;
    g_flush = 0; g_doneCount = 0;
    g_showVer    = IsDlgButtonChecked(hwnd, IDC_CHK_VER)    == BST_CHECKED;
    g_showDate   = IsDlgButtonChecked(hwnd, IDC_CHK_DATE)   == BST_CHECKED;
    g_want = (IsDlgButtonChecked(hwnd, IDC_CHK_CRC32)  == BST_CHECKED ? 1 : 0)
           | (IsDlgButtonChecked(hwnd, IDC_CHK_MD5)    == BST_CHECKED ? 2 : 0)
           | (IsDlgButtonChecked(hwnd, IDC_CHK_SHA1)   == BST_CHECKED ? 4 : 0)
           | (IsDlgButtonChecked(hwnd, IDC_CHK_SHA256) == BST_CHECKED ? 8 : 0);

    EnableWindow(GetDlgItem(hwnd, IDC_BROWSE), FALSE);
    EnableWindow(GetDlgItem(hwnd, IDC_CLEAR),  FALSE);
    EnableWindow(GetDlgItem(hwnd, IDC_SAVE),   FALSE);
    EnableWindow(GetDlgItem(hwnd, IDC_STOP),   TRUE);
    SendDlgItemMessageW(hwnd, IDC_PROG_FILE,  PBM_SETPOS, 0, 0);
    SendDlgItemMessageW(hwnd, IDC_PROG_TOTAL, PBM_SETPOS, 0, 0);

    SYSTEM_INFO si; GetSystemInfo(&si);
    int nt = (int)si.dwNumberOfProcessors;
    if (nt < 1) nt = 1; if (nt > 8) nt = 8; if (nt > n) nt = n;
    g_threads = (HANDLE *)calloc((size_t)nt, sizeof(HANDLE));
    g_threadCount = nt; g_live = nt;
    for (int i=0;i<nt;i++) g_threads[i] = CreateThread(NULL, 0, worker, NULL, 0, NULL);
}
static void do_browse(HWND hwnd) {
    wchar_t *buf = (wchar_t *)malloc(65536 * sizeof(wchar_t));
    if (!buf) return;
    buf[0] = 0;
    OPENFILENAMEW ofn; ZeroMemory(&ofn, sizeof ofn);
    ofn.lStructSize = sizeof ofn; ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"所有文件 (*.*)\0*.*\0\0";
    ofn.lpstrFile = buf; ofn.nMaxFile = 65536;
    ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_HIDEREADONLY;
    if (!GetOpenFileNameW(&ofn)) { free(buf); return; }
    wchar_t *p = buf;
    if (!*(p + wcslen(p) + 1)) {
        start_files(hwnd, &p, 1, NULL);
    } else {
        wchar_t dir[MAX_PATH]; lstrcpynW(dir, p, MAX_PATH);
        p += wcslen(p) + 1;
        int cnt = 0; for (wchar_t *q=p; *q; q += wcslen(q)+1) cnt++;
        if (cnt) start_files(hwnd, &p, cnt, dir);
    }
    free(buf);
}
static void do_drop(HWND hwnd, HDROP drop) {
    UINT n = DragQueryFileW(drop, 0xFFFFFFFF, NULL, 0);
    if (!n) return;
    wchar_t **paths = (wchar_t **)calloc(n, sizeof(wchar_t *));
    if (!paths) return;
    for (UINT i=0;i<n;i++) {
        paths[i] = (wchar_t *)malloc(MAX_PATH * sizeof(wchar_t));
        DragQueryFileW(drop, i, paths[i], MAX_PATH);
    }
    start_files(hwnd, paths, (int)n, NULL);
    for (UINT i=0;i<n;i++) free(paths[i]);
    free(paths);
}
static void do_copy(HWND hwnd) {
    HWND ed = GetDlgItem(hwnd, IDC_RESULT);
    int len = GetWindowTextLengthW(ed);
    if (!len) return;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, (size_t)(len+1) * sizeof(wchar_t));
    if (!hg) return;
    wchar_t *s = (wchar_t *)GlobalLock(hg);
    GetWindowTextW(ed, s, len+1); GlobalUnlock(hg);
    if (OpenClipboard(hwnd)) {
        EmptyClipboard(); SetClipboardData(CF_UNICODETEXT, hg); CloseClipboard();
    } else GlobalFree(hg);
}
static void do_save(HWND hwnd) {
    wchar_t fn[MAX_PATH] = L"哈希结果.txt";
    OPENFILENAMEW ofn; ZeroMemory(&ofn, sizeof ofn);
    ofn.lStructSize = sizeof ofn; ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"文本文件 (*.txt)\0*.txt\0所有文件 (*.*)\0*.*\0\0";
    ofn.lpstrFile = fn; ofn.nMaxFile = MAX_PATH; ofn.lpstrDefExt = L"txt";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_HIDEREADONLY;
    if (!GetSaveFileNameW(&ofn)) return;
    HWND ed = GetDlgItem(hwnd, IDC_RESULT);
    int len = GetWindowTextLengthW(ed);
    wchar_t *text = (wchar_t *)malloc((size_t)(len+1) * sizeof(wchar_t));
    if (!text) return;
    GetWindowTextW(ed, text, len+1);
    int ulen = WideCharToMultiByte(CP_UTF8, 0, text, len, NULL, 0, NULL, NULL);
    char *utf8 = (char *)malloc((size_t)ulen + 1);
    WideCharToMultiByte(CP_UTF8, 0, text, len, utf8, ulen, NULL, NULL);
    HANDLE f = CreateFileW(fn, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        const unsigned char bom[3] = {0xEF, 0xBB, 0xBF}; DWORD w;
        WriteFile(f, bom, 3, &w, NULL); WriteFile(f, utf8, (DWORD)ulen, &w, NULL);
        CloseHandle(f);
    }
    free(utf8); free(text);
}

/* ---------- dialog ---------- */
static INT_PTR CALLBACK dlg_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_INITDIALOG:
        g_hwnd = hwnd;
        DragAcceptFiles(hwnd, TRUE);
        SendDlgItemMessageW(hwnd, IDC_RESULT, EM_LIMITTEXT, 32 * 1024 * 1024, 0);
        SendDlgItemMessageW(hwnd, IDC_PROG_FILE,  PBM_SETRANGE32, 0, 100);
        SendDlgItemMessageW(hwnd, IDC_PROG_TOTAL, PBM_SETRANGE32, 0, 100);
        CheckDlgButton(hwnd, IDC_CHK_VER,    BST_CHECKED);
        CheckDlgButton(hwnd, IDC_CHK_DATE,   BST_CHECKED);
        CheckDlgButton(hwnd, IDC_CHK_CRC32,  BST_CHECKED);
        CheckDlgButton(hwnd, IDC_CHK_MD5,    BST_CHECKED);
        CheckDlgButton(hwnd, IDC_CHK_SHA1,   BST_CHECKED);
        CheckDlgButton(hwnd, IDC_CHK_SHA256, BST_CHECKED);
        EnableWindow(GetDlgItem(hwnd, IDC_STOP), FALSE);
        return TRUE;
    case WM_DROPFILES:
        if (!g_files) do_drop(hwnd, (HDROP)wParam);
        DragFinish((HDROP)wParam);
        return TRUE;
    case WM_PROGRESS:
        SendDlgItemMessageW(hwnd, IDC_PROG_FILE, PBM_SETPOS, (WPARAM)lParam, 0);
        return TRUE;
    case WM_FINISHED:
        if (g_files) {
            int i = (int)wParam;
            if (i >= 0 && i < g_fileCount && !g_flags[i]) {
                g_flags[i] = 1; g_doneCount++;
                SendDlgItemMessageW(hwnd, IDC_PROG_TOTAL, PBM_SETPOS,
                    (WPARAM)(g_doneCount * 100 / g_fileCount), 0);
                flush_results(hwnd);
            }
        }
        return TRUE;
    case WM_ALLDONE:
        cleanup_threads();
        SendDlgItemMessageW(hwnd, IDC_PROG_FILE, PBM_SETPOS, 100, 0);
        SendDlgItemMessageW(hwnd, IDC_PROG_TOTAL, PBM_SETPOS, 100, 0);
        EnableWindow(GetDlgItem(hwnd, IDC_BROWSE), TRUE);
        EnableWindow(GetDlgItem(hwnd, IDC_CLEAR),  TRUE);
        EnableWindow(GetDlgItem(hwnd, IDC_SAVE),   TRUE);
        EnableWindow(GetDlgItem(hwnd, IDC_STOP),   FALSE);
        return TRUE;
    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case IDC_BROWSE: if (!g_files) do_browse(hwnd); break;
        case IDC_CLEAR:
            SetDlgItemTextW(hwnd, IDC_RESULT, L"");
            SendDlgItemMessageW(hwnd, IDC_PROG_FILE,  PBM_SETPOS, 0, 0);
            SendDlgItemMessageW(hwnd, IDC_PROG_TOTAL, PBM_SETPOS, 0, 0);
            break;
        case IDC_COPY: do_copy(hwnd); break;
        case IDC_SAVE: if (!g_files) do_save(hwnd); break;
        case IDC_STOP:
            g_stop = TRUE;
            EnableWindow(GetDlgItem(hwnd, IDC_STOP), FALSE);
            break;
        }
        return TRUE;
    case WM_CLOSE:
        g_stop = TRUE;
        EndDialog(hwnd, 0);
        return TRUE;
    }
    return FALSE;
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR cmd, int show) {
    (void)hPrev; (void)cmd; (void)show;
    INITCOMMONCONTROLSEX icc = {sizeof(icc), ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);
    crc_init();
    DialogBoxParamW(hInst, MAKEINTRESOURCEW(IDD_MAIN), NULL, dlg_proc, 0);
    return 0;
}
