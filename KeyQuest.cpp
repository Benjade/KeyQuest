/*
  ------------------------------------------------------------------------------
  KeyQuest V1.5 by Benjade https://github.com/Benjade/KeyQuest

  DISCLAIMER:
  This program is created exclusively for tackling challenging cryptographic puzzles,
  such as the 1000BTC Bitcoin Challenge (see https://privatekeys.pw/puzzles/bitcoin-puzzle-tx).
  Illicit usage is expressly prohibited, and the author assumes no liability
  for any misuse by third parties.
  ------------------------------------------------------------------------------

  Build on Linux:
  make -j2

  Run (choose the worker count in the program's menu):
  ./KeyQuest

  Optional CPU placement:
  OMP_PROC_BIND=spread OMP_PLACES=cores ./KeyQuest
  OpenMP spreads the selected workers across available core places.
  OMP_NUM_THREADS does not override the worker count chosen in the menu.
  unset OMP_PROC_BIND OMP_PLACES  # Clear exported placement settings.

  Press Ctrl-C to save a checkpoint. Start ./KeyQuest again and choose Y to resume.

  Fast test using Address:
  19YZECXj3SxEZMoUeJ1yiPsw8xANe7M7QR Range: 349b84b6431a000000:349b84b6431affffff Suffix: 6
  -------------------------------------------------------------------------------
*/

#include <immintrin.h>
#include <cpuid.h>
#include <iostream>
#include <iomanip>
#include <string>
#include <cstring>
#include <chrono>
#include <ctime>
#include <vector>
#include <sstream>
#include <stdexcept>
#include <algorithm>
#include <fstream>
#include <array>
#include <utility>
#include <cstdio>
#include <cstdlib>
#include <cerrno>
#include <climits>
#include <numeric>
#include <random>
#include <omp.h>
#include <cctype>
#include <thread>
#include <atomic>
#include <mutex>
#include <cmath>
#include <csignal>
#include <set>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <termios.h>

// Local headers
#include "p2pkh_decoder.h"
#include "sha256_avx2.h"
#include "ripemd160_avx2.h"
#include "sha256_avx512.h"
#include "ripemd160_avx512.h"
#include "SECP256K1.h"
#include "Point.h"
#include "Int.h"
#include "IntGroup.h"

// =====================
// Global configurable settings
// =====================
static std::string MAIL_FROM      = "KeyQuest";
static std::string MAIL_TO        = "your@email.com";
static std::string MAIL_SUBJECT   = "🚨ALERT🚨 FOUND MATCH!";
static std::string MAIL_PROGRAM   = "msmtp -t"; // or "/usr/sbin/sendmail" as needed

// === Configurable ANSI Colors ===
static std::string COLOR_FRAME    = "\033[38;5;208m"; // outline / frame (orange)
static std::string COLOR_LABEL    = "\033[38;5;221m"; // labels (yellow)
static std::string COLOR_VALUE    = "\033[1;37m";     // values ​​/ details (bright white)
static std::string COLOR_RESET    = "\033[0m";        // reset

// -----------------------------------------------------------------------------
// Function to get server IP via api.ipify.org
// -----------------------------------------------------------------------------
static std::string getPublicIP() {
    std::string ip;
    FILE* pipe = popen("curl -s --connect-timeout 2 --max-time 5 https://api.ipify.org", "r");
    if (!pipe) return "unknown";
    char buf[64];
    if (fgets(buf, sizeof(buf), pipe)) {
        ip = buf;
        if (!ip.empty() && ip.back() == '\n')
            ip.pop_back();
    }
    pclose(pipe);
    return ip;
}

// -----------------------------------------------------------------------------
// Function to convert __uint128_t to std::string (base 10)
// -----------------------------------------------------------------------------
std::string uint128ToString(__uint128_t value) {
    if (value == 0)
        return "0";
    std::string result;
    while (value > 0) {
        int digit = value % 10;
        result.push_back('0' + digit);
        value /= 10;
    }
    std::reverse(result.begin(), result.end());
    return result;
}

// -----------------------------------------------------------------------------
// Function to insert commas in a large number represented as a string
// -----------------------------------------------------------------------------
std::string formatWithCommas128(const std::string &s) {
    std::string result = s;
    int pos = result.size() - 3;
    while (pos > 0) {
        result.insert(pos, ",");
        pos -= 3;
    }
    return result;
}

// =====================
// Minimal SHA256 and Base58 functions
// =====================

typedef unsigned char BYTE;
typedef unsigned int  WORD;
#define SHA256_BLOCK_SIZE 32

// SHA256 macros
#define ROTLEFT(a,b) (((a) << (b)) | ((a) >> (32-(b))))
#define ROTRIGHT(a,b) (((a) >> (b)) | ((a) << (32-(b))))
#define CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTRIGHT(x,2) ^ ROTRIGHT(x,13) ^ ROTRIGHT(x,22))
#define EP1(x) (ROTRIGHT(x,6) ^ ROTRIGHT(x,11) ^ ROTRIGHT(x,25))
#define SIG0(x) (ROTRIGHT(x,7) ^ ROTRIGHT(x,18) ^ ((x) >> 3))
#define SIG1(x) (ROTRIGHT(x,17) ^ ROTRIGHT(x,19) ^ ((x) >> 10))

static const WORD k[64] = {
   0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
   0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
   0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
   0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
   0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
   0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
   0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
   0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
   0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
   0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
   0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
   0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
   0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
   0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
   0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
   0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

typedef struct {
    BYTE data[64];
    WORD datalen;
    unsigned long long bitlen;
    WORD state[8];
} SHA256_CTX;

static inline __attribute__((always_inline))
void sha256_transform(SHA256_CTX *ctx, const BYTE data[]) {
    WORD a, b, c, d, e, f, g, h, i, j, t1, t2, m[64];
    for (i = 0, j = 0; i < 16; ++i, j += 4)
        m[i] = (data[j] << 24) | (data[j+1] << 16) | (data[j+2] << 8) | (data[j+3]);
    for (; i < 64; ++i)
        m[i] = SIG1(m[i-2]) + SIG0(m[i-15]) + m[i-7] + m[i-16];
    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];
    for (i = 0; i < 64; ++i) {
        t1 = h + EP1(e) + CH(e, f, g) + k[i] + m[i];
        t2 = EP0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static inline __attribute__((always_inline))
void sha256_init(SHA256_CTX *ctx) {
    ctx->datalen = 0;
    ctx->bitlen  = 0;
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85;
    ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c;
    ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
}

static void sha256_update(SHA256_CTX *ctx, const BYTE data[], size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(SHA256_CTX *ctx, BYTE hash[]) {
    WORD i = ctx->datalen;
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    ctx->bitlen += ctx->datalen * 8;
    for (int j = 0; j < 8; ++j) {
        ctx->data[63 - j] = (ctx->bitlen >> (j*8)) & 0xFF;
    }
    sha256_transform(ctx, ctx->data);
    for (i = 0; i < 4; ++i) {
        hash[i]      = (ctx->state[0] >> (24 - i*8)) & 0xff;
        hash[i+4]    = (ctx->state[1] >> (24 - i*8)) & 0xff;
        hash[i+8]    = (ctx->state[2] >> (24 - i*8)) & 0xff;
        hash[i+12]   = (ctx->state[3] >> (24 - i*8)) & 0xff;
        hash[i+16]   = (ctx->state[4] >> (24 - i*8)) & 0xff;
        hash[i+20]   = (ctx->state[5] >> (24 - i*8)) & 0xff;
        hash[i+24]   = (ctx->state[6] >> (24 - i*8)) & 0xff;
        hash[i+28]   = (ctx->state[7] >> (24 - i*8)) & 0xff;
    }
}

static std::vector<uint8_t> simpleSHA256(const std::vector<uint8_t>& data) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data.data(), data.size());
    BYTE hash[SHA256_BLOCK_SIZE];
    sha256_final(&ctx, hash);
    return std::vector<uint8_t>(hash, hash + SHA256_BLOCK_SIZE);
}

static const char* pszBase58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

static std::string base58Encode(const std::vector<uint8_t>& input) {
    int zeros = 0;
    while (zeros < (int)input.size() && input[zeros] == 0) zeros++;
    std::vector<uint8_t> b58((input.size()-zeros)*138/100+1);
    size_t length = 0;
    for (int i = zeros; i < (int)input.size(); ++i) {
        int carry = input[i];
        size_t j = 0;
        for (auto it = b58.rbegin(); (carry != 0 || j < length) && it != b58.rend(); ++it, ++j) {
            carry += 256 * (*it);
            *it = carry % 58;
            carry /= 58;
        }
        length = j;
    }
    auto it = b58.begin() + (b58.size() - length);
    std::string result;
    result.reserve(zeros + length);
    result.assign(zeros, '1');
    while (it != b58.end()) {
        result.push_back(pszBase58[*it]);
        ++it;
    }
    return result;
}

static std::string encodeAddress(const std::vector<uint8_t>& hash160) {
    std::vector<uint8_t> v;
    v.push_back(0x00);
    v.insert(v.end(), hash160.begin(), hash160.end());
    auto h1 = simpleSHA256(v);
    auto h2 = simpleSHA256(h1);
    v.insert(v.end(), h2.begin(), h2.begin() + 4);
    return base58Encode(v);
}

// =====================
// End of SHA256/Base58 functions
// =====================

// -----------------------------------------------------------------------------
// Global constants/structures
// -----------------------------------------------------------------------------
static int g_pointsBatchSize = 512;
static constexpr int HASH_BATCH_SIZE   = 16;

struct Config {
    bool loaded        = false;
    bool encryption    = false;
    int numThreads     = 1;
    std::string address;
    std::string range;
    int randomHexCount = 0;
    int fullRandomMode = -1; // absent from older config files
};

static const char* kConfigFile = "config.txt";

// Encryption
static bool        g_encryptResult = false;
static std::string g_passphrase    = "";

static bool g_fullRandomMode = false;
static bool g_useAvx512 = false;
static bool DEBUG_MODE = false;
static std::mutex debugMutex;

static bool cpuHasAvx512() {
    unsigned int a, b, c, d;
    if (!__get_cpuid(1, &a, &b, &c, &d) ||
        !(c & bit_OSXSAVE) || !(c & bit_AVX)) return false;
    unsigned int xcrLow, xcrHigh;
    asm volatile("xgetbv" : "=a"(xcrLow), "=d"(xcrHigh) : "c"(0));
    const uint64_t xcr0 = (uint64_t(xcrHigh) << 32) | xcrLow;
    if ((xcr0 & 0xE6) != 0xE6) return false;
    if (!__get_cpuid_count(7, 0, &a, &b, &c, &d)) return false;
    constexpr unsigned int required = (1u << 16) | (1u << 17) |
                                      (1u << 30) | (1u << 31);
    return (b & required) == required;
}

static bool g_showThreadProgress = true;
static std::vector<std::string> g_threadKeys;
static std::mutex g_threadKeysMutex;
static std::mutex g_comparedCountBNMutex;
static std::vector<uint64_t> g_comparedCountBN{0}, g_sessionStartBN{0};
static double g_elapsedBase = 0.0;
static std::atomic<int> g_actualThreads(0);
static std::atomic<bool>               g_stopStats(false);
static volatile std::sig_atomic_t g_stopSignal = 0;
static std::atomic<bool> g_checkpointError(false);
static int g_checkpointLockFd = -1;
static constexpr const char *kLegacyCheckpointFile = "KeyQuest.checkpoint";
static constexpr const char *kCheckpointPrefix = "KeyQuest.checkpoint.";
static std::string g_checkpointFilePath;

static std::atomic<bool> g_found(false);
static bool g_resultPersisted = false; // written by the winning thread
static bool g_mainPersisted = false;
static int g_resultLockFd = -1;
static std::string g_recoveryPath;
static long double g_totalCombosLD = 0.0L;
static std::string g_foundPriv, g_foundPub, g_foundWIF;
static double g_finalElapsed=0.0, g_finalSpeed=0.0;

static std::atomic<unsigned long long> g_prefixRestarts(0ULL);
static std::atomic<unsigned long long> g_prefixCompleted(0ULL);
static bool g_altBufferUsed_display=false;

// -----------------------------------------------------------------------------
// Helper: remove ANSI
// -----------------------------------------------------------------------------
static inline __attribute__((always_inline))
std::string removeANSI(const std::string &s) {
    bool inEscape=false;
    std::ostringstream out;
    for(char c:s){
        if(!inEscape&&c=='\033'){inEscape=true;continue;}
        if(inEscape&&c=='m'){inEscape=false;continue;}
        if(!inEscape) out<<c;
    }
    return out.str();
}

// -----------------------------------------------------------------------------
// Formatting functions
// -----------------------------------------------------------------------------
static inline __attribute__((always_inline))
std::string padHex(const std::string &s, int width){
    return s.size()>= (size_t)width? s:std::string(width-s.size(),'0')+s;
}

static inline __attribute__((always_inline))
std::string formatWithCommas(unsigned long long n){
    auto s=std::to_string(n);
    int pos=(int)s.size()-3;
    while(pos>0){s.insert(pos, ",");pos-=3;}
    return s;
}

static inline __attribute__((always_inline))
std::string formatElapsedTime(double sec){
    int hrs=(int)sec/3600;
    int mins=((int)sec%3600)/60;
    int secs=(int)sec%60;
    std::ostringstream oss;
    oss<<std::setw(2)<<std::setfill('0')<<hrs<<":"
       <<std::setw(2)<<std::setfill('0')<<mins<<":"
       <<std::setw(2)<<std::setfill('0')<<secs;
    return oss.str();
}

static std::string formatEstimatedTime(long double seconds) {
    if (!std::isfinite(seconds) || seconds < 0) return "estimating";
    constexpr long double century = 100.0L * 365.25L * 86400.0L;
    if (seconds > century) return ">100 years";
    uint64_t total = uint64_t(std::ceil(seconds));
    uint64_t days = total / 86400;
    uint64_t hours = (total / 3600) % 24;
    uint64_t minutes = (total / 60) % 60;
    uint64_t secs = total % 60;
    std::ostringstream oss;
    if (days) oss << days << "d ";
    oss << std::setfill('0') << std::setw(2) << hours << ":"
        << std::setw(2) << minutes << ":" << std::setw(2) << secs;
    return oss.str();
}

// -----------------------------------------------------------------------------
// BigNum conversion
// -----------------------------------------------------------------------------
static std::vector<uint64_t> hexToBigNum(const std::string &hex){
    std::vector<uint64_t> bn;
    size_t len=hex.size();
    bn.reserve((len+15)/16);
    for(size_t i=0;i<len;i+=16){
        size_t st=len>=16+i?len-16-i:0;
        size_t ln=len>=16+i?16:len-i;
        bn.push_back(std::stoull(hex.substr(st,ln),nullptr,16));
    }
    if(bn.empty()) bn.push_back(0ULL);
    return bn;
}

static std::string bigNumToHex(const std::vector<uint64_t> &bn){
    if(bn.empty()) return "0";
    std::ostringstream oss;
    oss<<std::hex<<std::nouppercase;
    bool first=true;
    for(auto it=bn.rbegin();it!=bn.rend();++it){
        if(first){oss<<*it;first=false;}
        else oss<<std::setw(16)<<std::setfill('0')<<*it;
    }
    return oss.str();
}

static std::vector<uint64_t> singleElementVector(uint64_t v){
    return {v};
}

static std::vector<uint64_t> bigNumAdd(const std::vector<uint64_t> &a,
                                       const std::vector<uint64_t> &b){
    std::vector<uint64_t> sum;
    sum.reserve(std::max(a.size(),b.size())+1);
    uint64_t carry=0;
    size_t sz=std::max(a.size(),b.size());
    for(size_t i=0;i<sz;++i){
        uint64_t x=i<a.size()?a[i]:0;
        uint64_t y=i<b.size()?b[i]:0;
        __uint128_t s=(__uint128_t)x+(__uint128_t)y+carry;
        carry=(uint64_t)(s>>64);
        sum.push_back((uint64_t)s);
    }
    if(carry) sum.push_back(carry);
    return sum;
}

static std::vector<uint64_t> bigNumMultiply(const std::vector<uint64_t> &a,
                                            uint64_t factor) {
    std::vector<uint64_t> product;
    __uint128_t carry = 0;
    for (uint64_t limb : a) {
        __uint128_t value = (__uint128_t)limb * factor + carry;
        product.push_back((uint64_t)value);
        carry = value >> 64;
    }
    if (carry) product.push_back((uint64_t)carry);
    return product;
}

static std::vector<uint64_t> bigNumSubtract(const std::vector<uint64_t> &a,
                                            const std::vector<uint64_t> &b){
    std::vector<uint64_t> diff=a;
    uint64_t borrow=0;
    for(size_t i=0;i<diff.size();++i){
        __uint128_t sub = (__uint128_t)(i<b.size()?b[i]:0) + borrow;
        if((__uint128_t)diff[i]<sub){
            diff[i]=(uint64_t)(((__uint128_t)1<<64)+diff[i]-sub);
            borrow=1;
        } else {
            diff[i]=(uint64_t)((__uint128_t)diff[i]-sub);
            borrow=0;
        }
    }
    while(!diff.empty()&&diff.back()==0) diff.pop_back();
    if(diff.empty()) diff.push_back(0ULL);
    return diff;
}

static std::pair<std::vector<uint64_t>,uint64_t>
bigNumDivide(const std::vector<uint64_t> &a,uint64_t divisor){
    std::vector<uint64_t> q(a.size(),0);
    uint64_t rem=0;
    for(int i=(int)a.size()-1;i>=0;--i){
        __uint128_t tmp=((__uint128_t)rem<<64)|a[i];
        q[i]=(uint64_t)(tmp/divisor);
        rem=(uint64_t)(tmp%divisor);
    }
    while(!q.empty()&&q.back()==0) q.pop_back();
    if(q.empty()) q.push_back(0ULL);
    return {q,rem};
}

static std::string bigNumToDecimal(std::vector<uint64_t> value) {
    std::string digits;
    do {
        auto quotient = bigNumDivide(value, 10);
        digits.push_back(char('0' + quotient.second));
        value = std::move(quotient.first);
    } while (value.size() != 1 || value[0] != 0);
    std::reverse(digits.begin(), digits.end());
    return digits;
}

static long double hexStrToLongDouble(const std::string &hex){
    long double r=0.0L;
    for(char c:hex){
        r*=16.0L;
        if(c>='0'&&c<='9') r+=c-'0';
        else if(c>='a'&&c<='f') r+=c-'a'+10;
        else if(c>='A'&&c<='F') r+=c-'A'+10;
    }
    return r;
}

// ----------------------------------------------------------------------------
// Compare two vectors “big-ints” little-endian
//   –1 si a<b, 0 si égal, +1 si a>b
static int bigNumCompare(const std::vector<uint64_t>& a,
                         const std::vector<uint64_t>& b) {
  int La = (int)a.size(), Lb = (int)b.size(), L = std::max(La,Lb);
  for(int i=L-1; i>=0; --i) {
    uint64_t ai = (i<La? a[i]:0), bi = (i<Lb? b[i]:0);
    if (ai<bi) return -1;
    if (ai>bi) return +1;
  }
  return 0;
}

static std::vector<uint64_t> bigNumRandom(const std::vector<uint64_t>& sizeBN) {
  thread_local std::mt19937_64 rng([] {
    std::random_device rd;
    std::seed_seq seed{rd(), rd(), rd(), rd(),
                       uint32_t(omp_get_thread_num())};
    return std::mt19937_64(seed);
  }());
  if (sizeBN.empty() || (sizeBN.size() == 1 && sizeBN[0] == 0))
    throw std::invalid_argument("Random range must be positive");
  auto maximum = bigNumSubtract(sizeBN, singleElementVector(1ULL));
  size_t L = maximum.size();
  uint64_t top = maximum.back();
  uint64_t topMask = top;
  topMask |= topMask >> 1;
  topMask |= topMask >> 2;
  topMask |= topMask >> 4;
  topMask |= topMask >> 8;
  topMask |= topMask >> 16;
  topMask |= topMask >> 32;
  std::vector<uint64_t> rnd(L);
  do {
    for(size_t i=0;i<L;++i) rnd[i] = rng();
    rnd[L-1] &= topMask;
  } while(bigNumCompare(rnd, sizeBN) >= 0);
  return rnd;
}

static void addCompared(uint64_t amount) {
    std::lock_guard<std::mutex> lock(g_comparedCountBNMutex);
    g_comparedCountBN = bigNumAdd(g_comparedCountBN,
                                 singleElementVector(amount));
}

static std::vector<uint64_t> comparedSnapshot() {
    std::lock_guard<std::mutex> lock(g_comparedCountBNMutex);
    return g_comparedCountBN;
}

static long double bigNumLongDouble(const std::vector<uint64_t> &value) {
    return hexStrToLongDouble(bigNumToHex(value));
}

static std::string comparedText(const std::vector<uint64_t> &value) {
    return formatWithCommas128(bigNumToDecimal(value));
}

static uint64_t bigNumU64Saturating(const std::vector<uint64_t> &value) {
    return value.size() > 1 ? UINT64_MAX : value[0];
}

static void checkpointSignalHandler(int signal) { g_stopSignal = signal; }

// A constant-memory permutation of [0, itemCount). The balanced Feistel
// network permutes a power-of-two domain; cycle walking restricts that
// permutation to the exact number of items without introducing collisions.
struct RandomIndexPermutation {
    std::vector<uint64_t> itemCount;
    unsigned halfBits = 0;
    __uint128_t halfMask = 0;
    std::array<std::array<uint64_t, 2>, 8> roundKeys{};

    void setGeometry() {
        if (itemCount.size() == 1 && itemCount[0] == 1) return;
        auto maximum = bigNumSubtract(itemCount, singleElementVector(1));
        unsigned bits = unsigned(64 * (maximum.size() - 1) +
            64 - __builtin_clzll(maximum.back()));
        halfBits = (bits + 1) / 2;
        halfMask = halfBits == 128 ? ~__uint128_t(0) :
            (__uint128_t(1) << halfBits) - 1;
    }

    explicit RandomIndexPermutation(std::vector<uint64_t> count)
        : itemCount(std::move(count)) {
        setGeometry();
        if (!halfBits) return;
        std::random_device rd;
        std::seed_seq seed{rd(), rd(), rd(), rd(), rd(), rd(), rd(), rd()};
        std::mt19937_64 rng(seed);
        for (auto &key : roundKeys) {
            key[0] = rng();
            key[1] = rng();
        }
    }

    RandomIndexPermutation(std::vector<uint64_t> count,
        const std::array<std::array<uint64_t, 2>, 8> &keys)
        : itemCount(std::move(count)), roundKeys(keys) {
        setGeometry();
    }

    static uint64_t mix64(uint64_t x) {
        x += 0x9e3779b97f4a7c15ULL;
        x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
        x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
        return x ^ (x >> 31);
    }

    static __uint128_t slice(const std::vector<uint64_t> &value,
                             unsigned firstBit) {
        auto word = [&](unsigned bit) {
            size_t limb = bit / 64;
            unsigned shift = bit % 64;
            uint64_t result = limb < value.size() ? value[limb] >> shift : 0;
            if (shift && limb + 1 < value.size())
                result |= value[limb + 1] << (64 - shift);
            return result;
        };
        return (__uint128_t(word(firstBit + 64)) << 64) | word(firstBit);
    }

    static std::vector<uint64_t> join(__uint128_t low, __uint128_t high,
                                      unsigned halfBits) {
        std::vector<uint64_t> result((2 * halfBits + 63) / 64, 0);
        auto insert = [&](const __uint128_t part, unsigned firstBit) {
            size_t limb = firstBit / 64;
            unsigned shift = firstBit % 64;
            uint64_t lo = uint64_t(part);
            uint64_t hi = uint64_t(part >> 64);
            if (limb < result.size()) result[limb] |= lo << shift;
            if (limb + 1 < result.size()) {
                result[limb + 1] |= shift ? lo >> (64 - shift) : hi;
                if (shift) result[limb + 1] |= hi << shift;
            }
            if (shift && limb + 2 < result.size())
                result[limb + 2] |= hi >> (64 - shift);
        };
        insert(low, 0);
        insert(high, halfBits);
        while (result.size() > 1 && result.back() == 0) result.pop_back();
        return result;
    }

    std::vector<uint64_t> operator()(const std::vector<uint64_t> &ordinal) const {
        if (halfBits == 0) return singleElementVector(0);
        auto value = ordinal;
        do {
            __uint128_t right = slice(value, 0) & halfMask;
            __uint128_t left = slice(value, halfBits) & halfMask;
            for (const auto &key : roundKeys) {
                uint64_t lo = mix64(uint64_t(right) ^ key[0]);
                uint64_t hi = mix64(uint64_t(right >> 64) ^ key[1] ^ lo);
                __uint128_t f = ((__uint128_t(hi) << 64) | lo) & halfMask;
                __uint128_t next = (left ^ f) & halfMask;
                left = right;
                right = next;
            }
            value = join(right, left, halfBits);
        } while (bigNumCompare(value, itemCount) >= 0);
        return value;
    }
};

static std::array<std::array<uint64_t, 2>, 8> hybridPrefixKeys(
    const std::array<std::array<uint64_t, 2>, 8> &seed,
    const std::vector<uint64_t> &prefix) {
    uint64_t hash = 0x4b65795175657374ULL;
    for (uint64_t limb : prefix)
        hash = RandomIndexPermutation::mix64(hash ^ limb);
    auto keys = seed;
    for (size_t i = 0; i < keys.size(); ++i)
        for (size_t j = 0; j < keys[i].size(); ++j)
            keys[i][j] = RandomIndexPermutation::mix64(
                keys[i][j] ^ hash ^ (uint64_t(i * 2 + j) << 48));
    return keys;
}

struct HybridPrefixBounds {
    std::vector<uint64_t> begin, end, blockCount, chunkCount;
    uint64_t chunkSize = 1;
};

static HybridPrefixBounds hybridPrefixBounds(
    const std::vector<uint64_t> &prefix, int prefixDigits, int suffixDigits,
    const std::vector<uint64_t> &rangeBegin,
    const std::vector<uint64_t> &rangeEnd, uint64_t blockWidth) {
    std::string hex = bigNumToHex(prefix);
    if (hex.size() < size_t(prefixDigits))
        hex.insert(0, prefixDigits - hex.size(), '0');
    const auto base = hexToBigNum(hex + std::string(suffixDigits, '0'));
    const auto maximum = bigNumAdd(base,
        hexToBigNum(std::string(suffixDigits, 'f')));
    HybridPrefixBounds result;
    result.begin = bigNumCompare(base, rangeBegin) < 0 ? rangeBegin : base;
    result.end = bigNumCompare(maximum, rangeEnd) > 0 ? rangeEnd : maximum;
    const auto size = bigNumAdd(bigNumSubtract(result.end, result.begin),
                                singleElementVector(1));
    result.blockCount = bigNumDivide(bigNumAdd(size,
        singleElementVector(blockWidth - 1)), blockWidth).first;
    const uint64_t blocks = result.blockCount.size() == 1
        ? result.blockCount[0] : UINT64_MAX;
    result.chunkSize = std::min<uint64_t>(64,
        std::max<uint64_t>(1, blocks / 16));
    result.chunkCount = bigNumDivide(bigNumAdd(result.blockCount,
        singleElementVector(result.chunkSize - 1)), result.chunkSize).first;
    return result;
}

static std::vector<uint64_t> hybridMaxRounds(
    const std::vector<uint64_t> &first, const std::vector<uint64_t> &last,
    uint64_t prefixStep, int prefixDigits, int suffixDigits,
    const std::vector<uint64_t> &rangeBegin,
    const std::vector<uint64_t> &rangeEnd, uint64_t blockWidth) {
    if (bigNumCompare(first, last) > 0) return singleElementVector(0);
    const auto distance = bigNumDivide(bigNumSubtract(last, first), prefixStep).first;
    const auto finalPrefix = bigNumAdd(first, bigNumMultiply(distance, prefixStep));
    auto maximum = hybridPrefixBounds(first, prefixDigits, suffixDigits,
        rangeBegin, rangeEnd, blockWidth).chunkCount;
    const auto finalCount = hybridPrefixBounds(finalPrefix, prefixDigits,
        suffixDigits, rangeBegin, rangeEnd, blockWidth).chunkCount;
    if (bigNumCompare(finalCount, maximum) > 0) maximum = finalCount;
    if (bigNumCompare(distance, singleElementVector(2)) >= 0) {
        const auto fullSize = hexToBigNum("1" + std::string(suffixDigits, '0'));
        const auto fullBlocks = bigNumDivide(bigNumAdd(fullSize,
            singleElementVector(blockWidth - 1)), blockWidth).first;
        const uint64_t blocks = fullBlocks.size() == 1
            ? fullBlocks[0] : UINT64_MAX;
        const uint64_t chunkSize = std::min<uint64_t>(64,
            std::max<uint64_t>(1, blocks / 16));
        const auto fullChunks = bigNumDivide(bigNumAdd(fullBlocks,
            singleElementVector(chunkSize - 1)), chunkSize).first;
        if (bigNumCompare(fullChunks, maximum) > 0) maximum = fullChunks;
    }
    return maximum;
}

// A lane is owned by one OpenMP thread. Its search state changes only after a
// complete ECC block; copying lanes at different times is safe because their
// key sets are disjoint.
struct PrefixState {
    std::vector<uint64_t> begin, end, blockCount, blockIndex;
    std::vector<uint64_t> chunkCount, chunkIndex, chunkStep, visitedChunks;
    uint64_t chunkSize = 1, chunkPosition = 0, chunkLength = 0;
};

struct CheckpointLane {
    std::vector<uint64_t> nextPrefix{0}, randomOrdinal{0}, checked{0};
    uint64_t randomChunkPosition = 0, activePrefix = 0;
    std::vector<PrefixState> activePrefixes;
    // KQCP3 Hybrid sweep.  In a bridge, nextPrefix is the immutable boundary
    // between prefixes owned by the legacy state and untouched prefixes.
    std::vector<uint64_t> sweepFirst{0}, sweepPrefix{0}, sweepRound{0};
    uint64_t sweepBlockPosition = 0;
    bool sweepNextLegacy = false;
};

struct SearchCheckpoint {
    Config cfg;
    int batch = 512;
    bool randomMode = false, showProgress = true;
    std::string startHex, endHex, targetHex, label;
    double elapsed = 0.0;
    uint64_t prefixRestarts = 0, prefixCompleted = 0;
    std::array<std::array<uint64_t, 2>, 8> roundKeys{};
    std::vector<CheckpointLane> lanes;
    std::vector<std::vector<uint64_t>> smallChunks;
    char schedule = 'R'; // R: Random, S: Hybrid sweep, B: legacy bridge
    unsigned formatVersion = 2;
};

static uint64_t checkpointHash(const std::string &text) {
    uint64_t hash = 14695981039346656037ULL;
    for (unsigned char ch : text) {
        hash ^= ch;
        hash *= 1099511628211ULL;
    }
    return hash;
}

static std::string checkpointHex64(uint64_t value) {
    std::ostringstream out;
    out << std::hex << std::setfill('0') << std::setw(16) << value;
    return out.str();
}

static std::string hashHex(const std::vector<uint8_t> &bytes) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (uint8_t byte : bytes) out << std::setw(2) << unsigned(byte);
    return out.str();
}

static bool validCheckpointLabel(const std::string &label) {
    if (label.size() > 120) return false;
    for (size_t i = 0; i < label.size();) {
        const unsigned char first = uint8_t(label[i]);
        if (first < 0x80) {
            if (first < 0x20 || first == 0x7f) return false;
            ++i;
            continue;
        }
        unsigned length = 0;
        uint32_t codepoint = 0;
        if (first >= 0xc2 && first <= 0xdf) {
            length = 2; codepoint = first & 0x1f;
        } else if (first >= 0xe0 && first <= 0xef) {
            length = 3; codepoint = first & 0x0f;
        } else if (first >= 0xf0 && first <= 0xf4) {
            length = 4; codepoint = first & 0x07;
        } else return false;
        if (i + length > label.size()) return false;
        for (unsigned j = 1; j < length; ++j) {
            const unsigned char next = uint8_t(label[i + j]);
            if ((next & 0xc0) != 0x80) return false;
            codepoint = (codepoint << 6) | (next & 0x3f);
        }
        if ((length == 3 && codepoint < 0x800) ||
            (length == 4 && codepoint < 0x10000) ||
            codepoint > 0x10ffff ||
            (codepoint >= 0xd800 && codepoint <= 0xdfff) ||
            (codepoint >= 0x80 && codepoint <= 0x9f) ||
            codepoint == 0x061c ||
            (codepoint >= 0x200b && codepoint <= 0x200f) ||
            codepoint == 0x2028 || codepoint == 0x2029 ||
            (codepoint >= 0x202a && codepoint <= 0x202e) ||
            (codepoint >= 0x2066 && codepoint <= 0x2069) ||
            codepoint == 0x2060 ||
            codepoint == 0xfeff) return false;
        i += length;
    }
    return true;
}

static std::string checkpointLabelHex(const std::string &label) {
    if (label.empty()) return "-";
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (unsigned char byte : label) out << std::setw(2) << unsigned(byte);
    return out.str();
}

static std::string checkpointLabelFromHex(const std::string &encoded) {
    if (encoded == "-") return {};
    if (encoded.empty() || encoded.size() > 240 || encoded.size() % 2 ||
        !std::all_of(encoded.begin(), encoded.end(), [](unsigned char ch) {
            return std::isxdigit(ch) != 0;
        })) throw std::runtime_error("invalid checkpoint name encoding");
    std::string label;
    label.reserve(encoded.size() / 2);
    for (size_t i = 0; i < encoded.size(); i += 2)
        label.push_back(char(std::stoul(encoded.substr(i, 2), nullptr, 16)));
    if (!validCheckpointLabel(label))
        throw std::runtime_error("invalid checkpoint name");
    return label;
}

static std::string serializeCheckpoint(const SearchCheckpoint &state) {
    std::ostringstream out;
    const bool hybridSweep = state.schedule == 'S' || state.schedule == 'B';
    out << (hybridSweep ? "KQCP3\n" : "KQCP2\n")
        << "threads " << state.cfg.numThreads << '\n'
        << "batch " << state.batch << '\n'
        << "mode " << (state.randomMode ? 'R' : 'H') << '\n';
    if (hybridSweep) out << "schedule " << state.schedule << '\n';
    out
        << "suffix " << state.cfg.randomHexCount << '\n'
        << "encryption " << (state.cfg.encryption ? 1 : 0) << '\n'
        << "progress " << (state.showProgress ? 1 : 0) << '\n'
        << "address " << state.cfg.address << '\n'
        << "range " << state.cfg.range << '\n'
        << "start " << state.startHex << '\n'
        << "end " << state.endHex << '\n'
        << "target " << state.targetHex << '\n'
        << "labelhex " << checkpointLabelHex(state.label) << '\n'
        << "elapsed " << std::setprecision(17) << state.elapsed << '\n'
        << "restarts " << state.prefixRestarts << '\n'
        << "completed " << state.prefixCompleted << '\n';
    out << "roundkeys";
    for (const auto &key : state.roundKeys)
        out << ' ' << checkpointHex64(key[0]) << ' ' << checkpointHex64(key[1]);
    out << '\n';
    if (hybridSweep) {
        out << "smallchunks " << state.smallChunks.size() << '\n';
        for (const auto &count : state.smallChunks)
            out << "smallchunk " << bigNumToHex(count) << '\n';
    }
    out << "lanes " << state.lanes.size() << '\n';
    for (const auto &lane : state.lanes) {
        out << "lane " << bigNumToHex(lane.nextPrefix) << ' '
            << bigNumToHex(lane.randomOrdinal) << ' '
            << lane.randomChunkPosition << ' '
            << bigNumToHex(lane.checked) << ' '
            << lane.activePrefix << ' ' << lane.activePrefixes.size();
        if (hybridSweep)
            out << ' ' << bigNumToHex(lane.sweepFirst)
                << ' ' << bigNumToHex(lane.sweepPrefix)
                << ' ' << bigNumToHex(lane.sweepRound)
                << ' ' << lane.sweepBlockPosition
                << ' ' << (lane.sweepNextLegacy ? 1 : 0);
        out << '\n';
        for (const auto &prefix : lane.activePrefixes) {
            out << "prefix " << bigNumToHex(prefix.begin) << ' '
                << bigNumToHex(prefix.end) << ' '
                << bigNumToHex(prefix.blockCount) << ' '
                << bigNumToHex(prefix.blockIndex) << ' '
                << bigNumToHex(prefix.chunkCount) << ' '
                << bigNumToHex(prefix.chunkIndex) << ' '
                << bigNumToHex(prefix.chunkStep) << ' '
                << bigNumToHex(prefix.visitedChunks) << ' '
                << prefix.chunkSize << ' ' << prefix.chunkPosition << ' '
                << prefix.chunkLength << '\n';
        }
    }
    const std::string payload = out.str();
    return payload + "checksum " + checkpointHex64(checkpointHash(payload)) + "\n";
}

static std::string checkpointToken(std::istream &in) {
    std::string token;
    if (!(in >> token)) throw std::runtime_error("truncated checkpoint");
    return token;
}

static void checkpointExpect(std::istream &in, const char *expected) {
    if (checkpointToken(in) != expected)
        throw std::runtime_error(std::string("invalid checkpoint field: ") + expected);
}

static uint64_t checkpointUint(std::istream &in) {
    const std::string token = checkpointToken(in);
    if (token.empty() || !std::all_of(token.begin(), token.end(),
        [](unsigned char ch) { return std::isdigit(ch) != 0; }))
        throw std::runtime_error("invalid checkpoint integer");
    size_t used = 0;
    uint64_t value = std::stoull(token, &used, 10);
    if (used != token.size()) throw std::runtime_error("invalid checkpoint integer");
    return value;
}

static std::vector<uint64_t> checkpointBigNum(std::istream &in) {
    const std::string token = checkpointToken(in);
    if (token.empty() || token.size() > 64 ||
        !std::all_of(token.begin(), token.end(), [](unsigned char ch) {
            return std::isxdigit(ch) != 0;
        }))
        throw std::runtime_error("invalid checkpoint big integer");
    return hexToBigNum(token);
}

static uint64_t checkpointHexNumber(std::istream &in) {
    const std::string token = checkpointToken(in);
    if (token.size() != 16 ||
        !std::all_of(token.begin(), token.end(), [](unsigned char ch) {
            return std::isxdigit(ch) != 0;
        }))
        throw std::runtime_error("invalid checkpoint round key");
    return std::stoull(token, nullptr, 16);
}

static bool loadCheckpoint(const std::string &path,
                           SearchCheckpoint &state, std::string &error) {
    try {
        std::ifstream file(path, std::ios::binary);
        if (!file) throw std::runtime_error("cannot open checkpoint");
        file.seekg(0, std::ios::end);
        const auto length = file.tellg();
        if (length < 0 || length > 64 * 1024 * 1024)
            throw std::runtime_error("checkpoint is too large");
        std::string contents(size_t(length), '\0');
        file.seekg(0, std::ios::beg);
        if (!file.read(contents.data(), std::streamsize(contents.size())))
            throw std::runtime_error("cannot read checkpoint");
        const auto checksumPos = contents.rfind("checksum ");
        if (checksumPos == std::string::npos ||
            (checksumPos && contents[checksumPos - 1] != '\n') ||
            contents.size() != checksumPos + 9 + 16 + 1 ||
            contents.back() != '\n')
            throw std::runtime_error("checkpoint checksum is missing");
        const std::string checksumText = contents.substr(checksumPos + 9, 16);
        if (!std::all_of(checksumText.begin(), checksumText.end(),
            [](unsigned char ch) { return std::isxdigit(ch) != 0; }) ||
            std::stoull(checksumText, nullptr, 16) !=
                checkpointHash(contents.substr(0, checksumPos)))
            throw std::runtime_error("checkpoint checksum mismatch");
        std::istringstream in(contents.substr(0, checksumPos));
        const std::string format = checkpointToken(in);
        if (format != "KQCP1" && format != "KQCP2" && format != "KQCP3")
            throw std::runtime_error("unsupported checkpoint format");
        state.formatVersion = unsigned(format.back() - '0');
        checkpointExpect(in, "threads");
        uint64_t threads = checkpointUint(in);
        if (!threads || threads > INT_MAX)
            throw std::runtime_error("invalid checkpoint thread count");
        state.cfg.numThreads = int(threads);
        checkpointExpect(in, "batch");
        uint64_t batch = checkpointUint(in);
        if (!batch || batch > (INT_MAX - HASH_BATCH_SIZE) / 2)
            throw std::runtime_error("invalid checkpoint batch size");
        state.batch = int(batch);
        checkpointExpect(in, "mode");
        const std::string mode = checkpointToken(in);
        if (mode != "R" && mode != "H")
            throw std::runtime_error("invalid checkpoint mode");
        state.randomMode = mode == "R";
        state.schedule = state.randomMode ? 'R' : 'B';
        if (format == "KQCP3") {
            checkpointExpect(in, "schedule");
            const std::string schedule = checkpointToken(in);
            if (state.randomMode || (schedule != "S" && schedule != "B"))
                throw std::runtime_error("invalid checkpoint schedule");
            state.schedule = schedule[0];
        }
        checkpointExpect(in, "suffix");
        uint64_t suffix = checkpointUint(in);
        if (!suffix || suffix > 64)
            throw std::runtime_error("invalid checkpoint suffix length");
        state.cfg.randomHexCount = int(suffix);
        checkpointExpect(in, "encryption");
        uint64_t encryption = checkpointUint(in);
        if (encryption > 1) throw std::runtime_error("invalid checkpoint encryption");
        state.cfg.encryption = encryption != 0;
        checkpointExpect(in, "progress");
        uint64_t progress = checkpointUint(in);
        if (progress > 1) throw std::runtime_error("invalid checkpoint display flag");
        state.showProgress = progress != 0;
        checkpointExpect(in, "address"); state.cfg.address = checkpointToken(in);
        checkpointExpect(in, "range"); state.cfg.range = checkpointToken(in);
        checkpointExpect(in, "start"); state.startHex = checkpointToken(in);
        checkpointExpect(in, "end"); state.endHex = checkpointToken(in);
        checkpointExpect(in, "target"); state.targetHex = checkpointToken(in);
        if (format != "KQCP1") {
            checkpointExpect(in, "labelhex");
            state.label = checkpointLabelFromHex(checkpointToken(in));
        } else state.label.clear();
        checkpointExpect(in, "elapsed");
        const std::string elapsedToken = checkpointToken(in);
        size_t elapsedUsed = 0;
        state.elapsed = std::stod(elapsedToken, &elapsedUsed);
        if (elapsedUsed != elapsedToken.size())
            throw std::runtime_error("invalid checkpoint elapsed time");
        if (!std::isfinite(state.elapsed) || state.elapsed < 0)
            throw std::runtime_error("invalid checkpoint elapsed time");
        checkpointExpect(in, "restarts"); state.prefixRestarts = checkpointUint(in);
        checkpointExpect(in, "completed"); state.prefixCompleted = checkpointUint(in);
        checkpointExpect(in, "roundkeys");
        for (auto &key : state.roundKeys) {
            key[0] = checkpointHexNumber(in);
            key[1] = checkpointHexNumber(in);
        }
        state.smallChunks.clear();
        if (format == "KQCP3") {
            checkpointExpect(in, "smallchunks");
            const uint64_t count = checkpointUint(in);
            if (count > threads) throw std::runtime_error(
                "invalid checkpoint small prefix count");
            for (uint64_t i = 0; i < count; ++i) {
                checkpointExpect(in, "smallchunk");
                state.smallChunks.push_back(checkpointBigNum(in));
            }
        }
        checkpointExpect(in, "lanes");
        uint64_t laneCount = checkpointUint(in);
        if (laneCount != threads || laneCount > contents.size() / 20)
            throw std::runtime_error("invalid checkpoint lane count");
        state.lanes.clear();
        state.lanes.reserve(size_t(laneCount));
        for (uint64_t i = 0; i < laneCount; ++i) {
            CheckpointLane lane;
            checkpointExpect(in, "lane");
            lane.nextPrefix = checkpointBigNum(in);
            lane.randomOrdinal = checkpointBigNum(in);
            lane.randomChunkPosition = checkpointUint(in);
            lane.checked = checkpointBigNum(in);
            lane.activePrefix = checkpointUint(in);
            uint64_t prefixCount = checkpointUint(in);
            if (format == "KQCP3") {
                lane.sweepFirst = checkpointBigNum(in);
                lane.sweepPrefix = checkpointBigNum(in);
                lane.sweepRound = checkpointBigNum(in);
                lane.sweepBlockPosition = checkpointUint(in);
                const auto nextLegacy = checkpointUint(in);
                if (nextLegacy > 1)
                    throw std::runtime_error("invalid checkpoint sweep turn");
                lane.sweepNextLegacy = nextLegacy != 0;
            }
            if (prefixCount > 256 || prefixCount > contents.size() / 50)
                throw std::runtime_error("invalid checkpoint prefix count");
            lane.activePrefixes.reserve(size_t(prefixCount));
            for (uint64_t j = 0; j < prefixCount; ++j) {
                PrefixState prefix;
                checkpointExpect(in, "prefix");
                prefix.begin = checkpointBigNum(in);
                prefix.end = checkpointBigNum(in);
                prefix.blockCount = checkpointBigNum(in);
                prefix.blockIndex = checkpointBigNum(in);
                prefix.chunkCount = checkpointBigNum(in);
                prefix.chunkIndex = checkpointBigNum(in);
                prefix.chunkStep = checkpointBigNum(in);
                prefix.visitedChunks = checkpointBigNum(in);
                prefix.chunkSize = checkpointUint(in);
                prefix.chunkPosition = checkpointUint(in);
                prefix.chunkLength = checkpointUint(in);
                lane.activePrefixes.push_back(std::move(prefix));
            }
            if ((!lane.activePrefixes.empty() &&
                 lane.activePrefix >= lane.activePrefixes.size()) ||
                (lane.activePrefixes.empty() && lane.activePrefix != 0))
                throw std::runtime_error("invalid checkpoint active prefix");
            state.lanes.push_back(std::move(lane));
        }
        std::string extra;
        if (in >> extra) throw std::runtime_error("unexpected checkpoint data");
        state.cfg.fullRandomMode = state.randomMode ? 1 : 0;
        state.cfg.loaded = true;
        return true;
    } catch (const std::exception &exception) {
        error = exception.what();
        return false;
    }
}

struct CheckpointMenuEntry {
    std::string path;
    std::string description;
    std::string error;
    std::time_t modified = 0;
    long modifiedNanoseconds = 0;
};

static bool isCheckpointName(const std::string &name) {
    if (name == kLegacyCheckpointFile) return true;
    const std::string prefix = kCheckpointPrefix;
    if (name.size() != prefix.size() + 16 ||
        name.compare(0, prefix.size(), prefix) != 0) return false;
    return std::all_of(name.begin() + prefix.size(), name.end(),
        [](unsigned char ch) { return std::isxdigit(ch) != 0; });
}

static std::string checkpointMenuText(const SearchCheckpoint &state) {
    std::vector<uint64_t> checked{0};
    for (const auto &lane : state.lanes)
        checked = bigNumAdd(checked, lane.checked);
    auto bounded = [](const std::string &value, size_t limit) {
        return value.size() <= limit ? value : value.substr(0, limit - 3) + "...";
    };
    std::ostringstream out;
    out << "Name: " << (state.label.empty() ? "(unnamed)" : state.label)
        << " | " << (state.randomMode ? "Random" : "Hybrid")
        << " | Target: " << bounded(state.cfg.address, 64)
        << " | Range: " << bounded(state.cfg.range, 136)
        << " | Checked: " << comparedText(checked)
        << " | Threads: " << state.cfg.numThreads
        << " | -b " << state.batch;
    return out.str();
}

static bool listCheckpoints(std::vector<CheckpointMenuEntry> &entries,
                            std::string &error) {
    DIR *directory = opendir(".");
    if (!directory) {
        error = std::string("cannot list checkpoint directory: ") +
            std::strerror(errno);
        return false;
    }
    while (dirent *entry = readdir(directory)) {
        const std::string name = entry->d_name;
        if (!isCheckpointName(name)) continue;
        struct stat info;
        if (fstatat(g_checkpointLockFd, name.c_str(), &info,
                    AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(info.st_mode))
            continue;
        CheckpointMenuEntry item;
        item.path = name;
        item.modified = info.st_mtim.tv_sec;
        item.modifiedNanoseconds = info.st_mtim.tv_nsec;
        entries.push_back(std::move(item));
    }
    if (closedir(directory) != 0) {
        error = std::string("cannot close checkpoint directory: ") +
            std::strerror(errno);
        return false;
    }
    std::sort(entries.begin(), entries.end(),
        [](const CheckpointMenuEntry &a, const CheckpointMenuEntry &b) {
            if (a.modified != b.modified) return a.modified > b.modified;
            if (a.modifiedNanoseconds != b.modifiedNanoseconds)
                return a.modifiedNanoseconds > b.modifiedNanoseconds;
            return a.path < b.path;
        });
    for (auto &entry : entries) {
        SearchCheckpoint state;
        if (loadCheckpoint(entry.path, state, entry.error))
            entry.description = checkpointMenuText(state);
    }
    return true;
}

static std::string newCheckpointName() {
    std::random_device random;
    const uint64_t clockBits = uint64_t(
        std::chrono::high_resolution_clock::now().time_since_epoch().count());
    for (uint64_t attempt = 0; attempt < 128; ++attempt) {
        uint64_t bits = (uint64_t(random()) << 32) ^ uint64_t(random());
        bits = RandomIndexPermutation::mix64(bits ^ clockBits ^
            (uint64_t(getpid()) << 16) ^ attempt);
        const std::string name = std::string(kCheckpointPrefix) +
            checkpointHex64(bits);
        struct stat info;
        if (fstatat(g_checkpointLockFd, name.c_str(), &info,
                    AT_SYMLINK_NOFOLLOW) == 0) continue;
        if (errno == ENOENT) return name;
        throw std::runtime_error(std::string("cannot check checkpoint name: ") +
                                 std::strerror(errno));
    }
    throw std::runtime_error("cannot create a unique checkpoint name");
}

static bool saveCheckpointAtomic(const SearchCheckpoint &state) {
    if (g_checkpointFilePath.empty()) return false;
    const std::string output = serializeCheckpoint(state);
    const std::string tempName = g_checkpointFilePath + ".tmp.XXXXXX";
    std::vector<char> temp(tempName.begin(), tempName.end());
    temp.push_back('\0');
    int fd = mkstemp(temp.data());
    if (fd < 0) return false;
    bool ok = fchmod(fd, 0600) == 0 &&
              fcntl(fd, F_SETFD, FD_CLOEXEC) == 0;
    size_t written = 0;
    while (ok && written < output.size()) {
        ssize_t step = write(fd, output.data() + written, output.size() - written);
        if (step < 0 && errno == EINTR) continue;
        if (step <= 0) { ok = false; break; }
        written += size_t(step);
    }
    if (ok && fsync(fd) != 0) ok = false;
    if (close(fd) != 0) ok = false;
    if (ok && rename(temp.data(), g_checkpointFilePath.c_str()) != 0) ok = false;
    if (ok && fsync(g_checkpointLockFd) != 0) ok = false;
    if (!ok) remove(temp.data());
    return ok;
}

static bool removeCheckpoint() {
    if (g_checkpointFilePath.empty()) return false;
    if (remove(g_checkpointFilePath.c_str()) != 0 && errno != ENOENT) return false;
    return fsync(g_checkpointLockFd) == 0;
}

// -----------------------------------------------------------------------------
// ECC helper functions
// -----------------------------------------------------------------------------
static inline __attribute__((always_inline))
bool isEven(const Int &val){ return ((Int&)val).IsEven(); }

static inline __attribute__((always_inline))
std::string intToHex(const Int &val){
    Int t; t.Set((Int*)&val);
    return t.GetBase16();
}

static std::string pointToCompressedHex(const Point &p){
    Int tx; tx.Set((Int*)&p.x);
    auto hx=tx.GetBase16();
    if(hx.size()<64) hx=std::string(64-hx.size(),'0')+hx;
    return (isEven(p.y)?"02":"03")+hx;
}

static void pointToCompressedBin(const Point &p,uint8_t out[33]){
    out[0] = (p.y.bits[0] & 1) ? 0x03 : 0x02;
    const uint8_t *xBytes = reinterpret_cast<const uint8_t*>(p.x.bits);
    for (int i=0; i<32; ++i) out[1+i] = xBytes[31-i];
}

// -----------------------------------------------------------------------------
// p2pkh in batch
// -----------------------------------------------------------------------------
using Align64 = std::array<uint8_t, 64>;
using Align32 = std::array<uint8_t, 32>;


static inline __attribute__((always_inline))
void prepareShaBlock(const uint8_t* dataSrc, size_t dataLen, uint8_t* outBlock) {
    std::fill_n(outBlock, 64, 0);
    memcpy(outBlock, dataSrc, dataLen);
    outBlock[dataLen] = 0x80;
    uint32_t bitLen = (uint32_t)(dataLen * 8);
    outBlock[60] = (bitLen >> 24) & 0xFF;
    outBlock[61] = (bitLen >> 16) & 0xFF;
    outBlock[62] = (bitLen >> 8 ) & 0xFF;
    outBlock[63] =  bitLen        & 0xFF;
}

static inline __attribute__((always_inline))
void prepareRipemdBlock(const uint8_t* dataSrc, uint8_t* outBlock) {
    std::fill_n(outBlock, 64, 0);
    memcpy(outBlock, dataSrc, 32);
    outBlock[32] = 0x80;
    uint32_t bitLen = 256;
    outBlock[60] = (bitLen >> 24) & 0xFF;
    outBlock[61] = (bitLen >> 16) & 0xFF;
    outBlock[62] = (bitLen >> 8 ) & 0xFF;
    outBlock[63] =  bitLen        & 0xFF;
}

// Optional four-stream SHA-NI kernel. The AVX2 path below remains available
// on processors without SHA extensions.
extern "C" void cc_shani_mb4(__m128i *state, const uint8_t *const *blocks,
                                size_t count);
static bool hasShaNi() {
    static const bool available = [] {
        unsigned int a,b,c,d;
        if (!__get_cpuid(1,&a,&b,&c,&d) ||
            !(c & (1u << 9)) || !(c & (1u << 19))) return false;
        return __get_cpuid_count(7,0,&a,&b,&c,&d) && (b & (1u << 29));
    }();
    return available;
}
__attribute__((target("ssse3,sse4.1")))
static void sha256Shani16(const uint8_t* const input[16], uint8_t* const output[16]) {
    static constexpr uint32_t iv[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    __m128i t = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i*)iv), 0xB1);
    __m128i u = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i*)(iv+4)), 0x1B);
    const __m128i abef = _mm_alignr_epi8(t,u,8);
    const __m128i cdgh = _mm_blend_epi16(u,t,0xF0);
    alignas(16) __m128i state[8];
    const uint8_t *blocks[4];
    for (int base=0; base<16; base+=4) {
        for (int i=0; i<4; ++i) {
            state[2*i]=abef; state[2*i+1]=cdgh;
            blocks[i]=input[base+i];
        }
        cc_shani_mb4(state,blocks,1);
        for (int i=0; i<4; ++i) {
            __m128i a = _mm_shuffle_epi32(state[2*i],0x1B);
            __m128i c = _mm_shuffle_epi32(state[2*i+1],0xB1);
            uint32_t h[8];
            _mm_storeu_si128((__m128i*)h,_mm_blend_epi16(a,c,0xF0));
            _mm_storeu_si128((__m128i*)(h+4),_mm_alignr_epi8(c,a,8));
            for (int j=0; j<8; ++j) {
                output[base+i][4*j]   = uint8_t(h[j]>>24);
                output[base+i][4*j+1] = uint8_t(h[j]>>16);
                output[base+i][4*j+2] = uint8_t(h[j]>>8);
                output[base+i][4*j+3] = uint8_t(h[j]);
            }
        }
    }
}

static void computeHash160BatchBinSingle(int numKeys,
                                         uint8_t pubKeys[][33],
                                         uint8_t hashRes[][20]) {
    std::array<Align64, HASH_BATCH_SIZE> shaIn;
    std::array<Align32, HASH_BATCH_SIZE> shaOut;
    std::array<Align64, HASH_BATCH_SIZE> ripemdIn;
    std::array<std::array<uint8_t,20>, HASH_BATCH_SIZE> ripemdOut;

    int totalB = (numKeys + (HASH_BATCH_SIZE - 1)) / HASH_BATCH_SIZE;
    for(int b=0; b<totalB; ++b){
        int bCount = std::min(HASH_BATCH_SIZE, numKeys - b * HASH_BATCH_SIZE);

        /* ── Prepare the 16 SHA blocks ─────────────────── */
        for(int i=0; i<bCount; ++i){
            int idx = b * HASH_BATCH_SIZE + i;
            prepareShaBlock(pubKeys[idx], 33, shaIn[i].data());
        }
        for(int i=bCount; i<HASH_BATCH_SIZE; ++i)
            memcpy(shaIn[i].data(), shaIn[0].data(), 64);

        const uint8_t* inPtr[HASH_BATCH_SIZE];
        uint8_t*       outPtr[HASH_BATCH_SIZE];
        for(int i=0; i<HASH_BATCH_SIZE; ++i){
            inPtr[i]  = shaIn[i].data();
            outPtr[i] = shaOut[i].data();
        }

        /* ── SHA-256: use AVX512 only when the CPU and OS support it ── */
        if (g_useAvx512) {
            sha256_avx512_16B(
                inPtr[0], inPtr[1], inPtr[2], inPtr[3],
                inPtr[4], inPtr[5], inPtr[6], inPtr[7],
                inPtr[8], inPtr[9], inPtr[10], inPtr[11],
                inPtr[12], inPtr[13], inPtr[14], inPtr[15],
                outPtr[0], outPtr[1], outPtr[2], outPtr[3],
                outPtr[4], outPtr[5], outPtr[6], outPtr[7],
                outPtr[8], outPtr[9], outPtr[10], outPtr[11],
                outPtr[12], outPtr[13], outPtr[14], outPtr[15]);
        } else if (hasShaNi()) {
            sha256Shani16(inPtr, outPtr);
        } else {
          for(int blk=0; blk<HASH_BATCH_SIZE; blk+=8)
            sha256avx2_8B(inPtr[blk+0],inPtr[blk+1],inPtr[blk+2],inPtr[blk+3],
                          inPtr[blk+4],inPtr[blk+5],inPtr[blk+6],inPtr[blk+7],
                          outPtr[blk+0],outPtr[blk+1],outPtr[blk+2],outPtr[blk+3],
                          outPtr[blk+4],outPtr[blk+5],outPtr[blk+6],outPtr[blk+7]);
        }

        /* ── Prepare the 16 RIPEMD blocks ──────────────── */
        for(int i=0; i<bCount; ++i)
            prepareRipemdBlock(shaOut[i].data(), ripemdIn[i].data());
        for(int i=bCount; i<HASH_BATCH_SIZE; ++i)
            memcpy(ripemdIn[i].data(), ripemdIn[0].data(), 64);

        for(int i=0; i<HASH_BATCH_SIZE; ++i){
            inPtr[i]  = ripemdIn[i].data();
            outPtr[i] = reinterpret_cast<uint8_t*>(ripemdOut[i].data());
        }

        /* ── RIPEMD-160: match the selected SHA-256 backend ── */
        if (g_useAvx512) {
            ripemd160avx512::ripemd160avx512_32(
                (unsigned char*)inPtr[0], (unsigned char*)inPtr[1],
                (unsigned char*)inPtr[2], (unsigned char*)inPtr[3],
                (unsigned char*)inPtr[4], (unsigned char*)inPtr[5],
                (unsigned char*)inPtr[6], (unsigned char*)inPtr[7],
                (unsigned char*)inPtr[8], (unsigned char*)inPtr[9],
                (unsigned char*)inPtr[10], (unsigned char*)inPtr[11],
                (unsigned char*)inPtr[12], (unsigned char*)inPtr[13],
                (unsigned char*)inPtr[14], (unsigned char*)inPtr[15],
                outPtr[0], outPtr[1], outPtr[2], outPtr[3],
                outPtr[4], outPtr[5], outPtr[6], outPtr[7],
                outPtr[8], outPtr[9], outPtr[10], outPtr[11],
                outPtr[12], outPtr[13], outPtr[14], outPtr[15]);
        } else {
          for(int blk=0; blk<HASH_BATCH_SIZE; blk+=8)
            ripemd160avx2::ripemd160avx2_32(
                (unsigned char*)inPtr [blk+0],(unsigned char*)inPtr [blk+1],
                (unsigned char*)inPtr [blk+2],(unsigned char*)inPtr [blk+3],
                (unsigned char*)inPtr [blk+4],(unsigned char*)inPtr [blk+5],
                (unsigned char*)inPtr [blk+6],(unsigned char*)inPtr [blk+7],
                outPtr [blk+0], outPtr [blk+1], outPtr [blk+2], outPtr [blk+3],
                outPtr [blk+4], outPtr [blk+5], outPtr [blk+6], outPtr [blk+7]
            );
        }

        /* ── Copy to output ─────────────────────── */
        for(int i=0; i<bCount; ++i){
            int idx = b * HASH_BATCH_SIZE + i;
            memcpy(hashRes[idx], ripemdOut[i].data(), 20);
        }
    }
}

// -----------------------------------------------------------------------------
// Save the private key before any optional formatting, encryption or network I/O.
// -----------------------------------------------------------------------------
static bool writeAndSync(int fd, const std::string &line) {
    const char *data = line.data();
    size_t remaining = line.size();
    while (remaining) {
        ssize_t written = write(fd, data, remaining);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return false;
        data += written;
        remaining -= size_t(written);
    }
    return fsync(fd) == 0;
}

static bool syncResultDirectory() {
    int fd = open(".", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    bool ok = fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    return ok;
}

static std::string foundKeyLine(const std::string &key, double elapsed) {
    return "Found Key: " + key +
        " Time= " + formatElapsedTime(elapsed) + "\n";
}

static bool appendFoundKey(const std::string &line) {
    int fd = open("keyfound.txt", O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return false;
    bool ok = writeAndSync(fd, line);
    if (close(fd) != 0) ok = false;
    if (ok && !syncResultDirectory()) ok = false;
    return ok;
}

static std::string saveRecoveryKey(const std::string &line) {
    char name[] = "keyfound.recovery.XXXXXX";
    int fd = mkstemp(name);
    if (fd < 0) return {};
    bool ok = writeAndSync(fd, line);
    if (close(fd) != 0) ok = false;
    if (!ok) return {};
    if (!syncResultDirectory())
        std::cerr << "Warning: recovery directory sync failed.\n";
    return name;
}

// Email sending function
static void sendMatchEmail(const std::string &priv,
                           const std::string &pub,
                           const std::string &wif,
                           const std::string &addr,
                           unsigned long long totalChecked,
                           const std::string &elapsedTime,
                           double speed,
                           double pct,
                           const std::string &ip)
{
    const std::string mailFile = "match_email." +
        std::to_string(getpid()) + ".html";
    std::ofstream f(mailFile);
    if (!f) return;

    f <<
"From: "   << MAIL_FROM   << "\n"
"To: "     << MAIL_TO     << "\n"
"Subject: "<< MAIL_SUBJECT<< "\n"
"X-Priority: 1 (Highest)\n"
"X-MSMail-Priority: High\n"
"Importance: High\n"
"MIME-Version: 1.0\n"
"Content-Type: text/html; charset=utf-8\n"
"Content-Transfer-Encoding: 8bit\n\n"
"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
"<title>KeyQuest – Match Found</title>"
"<style>"
"body{background:#fff;font-family:Arial,sans-serif;padding:5px 0;}"
".card{max-width:960px;margin:60px auto;background:#fff;border:1px solid #ddd;"
"border-radius:12px;padding:40px;box-shadow:0 6px 14px rgba(0,0,0,.1);}"
"h1{color:#d93025;margin:0 0 30px;font-size:28px;text-align:center;}"
"table{width:100%;border-collapse:collapse;font-size:16px;}"
"th{padding:12px 0;text-align:left;color:#555;font-weight:600;width:190px;}"
"td{padding:12px 0;color:#222;}"
".val{font-family:'Courier New',monospace;background:#e7f5e9;"
"border:1px solid #c2e0c4;border-radius:4px;padding:8px 10px;"
"display:block;overflow-wrap:anywhere;}"
".small{font-size:14px;color:#666;margin-top:32px;text-align:center;}"
"</style></head><body>"
"<div class=\"card\">"
"<h1>🚀 Bitcoin Key Found! 🚀</h1>"
"<table>"
"<tr><th>Private Key</th><td><span class=\"val\">" << priv   << "</span></td></tr>"
"<tr><th>Public Key</th><td><span class=\"val\">"  << pub    << "</span></td></tr>"
"<tr><th>WIF</th><td><span class=\"val\">"         << wif    << "</span></td></tr>"
"<tr><th>Address</th><td><span class=\"val\">"     << addr   << "</span></td></tr>"
"<tr><th>Total Checked</th><td><span class=\"val\">"<< formatWithCommas(totalChecked) <<"</span></td></tr>"
"<tr><th>Elapsed Time</th><td><span class=\"val\">" << elapsedTime << "</span></td></tr>"
"<tr><th>Speed</th><td><span class=\"val\">"        << std::fixed << std::setprecision(2) << speed << " Mkeys/s</span></td></tr>"
"<tr><th>Progress</th><td><span class=\"val\">"     << std::fixed << std::setprecision(2) << pct   << "%</span></td></tr>"
"<tr><th>Server IP</th><td><span class=\"val\">"    << ip                                       << "</span></td></tr>"
"</table>"
"<p class=\"small\">Generated by KeyQuest V1.5 by <a href=\"https://github.com/Benjade\">Benjade</a></p>"
"</div></body></html>";

    f.close();

    // Sending email and capturing the return code
    int ret = system((MAIL_PROGRAM + " < " + mailFile).c_str());
    if (ret != 0) {
        std::cerr << "Error sending email (code " << ret << ")\n";
    }

    // Cleaning
    remove(mailFile.c_str());
}

// -----------------------------------------------------------------------------
// Encryption function
// -----------------------------------------------------------------------------
static bool encryptSystemTxt(const std::string &pass){
    char name[] = "keyfound.txt.enc.tmp.XXXXXX";
    int tempFd = mkstemp(name);
    if (tempFd < 0) return false;
    if (close(tempFd) != 0) return false;
    pid_t child = fork();
    if (child == 0) {
        if (setenv("KEYQUEST_ENCRYPT_PASS", pass.c_str(), 1) != 0) _exit(127);
        execlp("openssl", "openssl", "enc", "-aes-256-cbc", "-pbkdf2",
               "-salt", "-in", "keyfound.txt", "-out", name,
               "-pass", "env:KEYQUEST_ENCRYPT_PASS", (char*)nullptr);
        _exit(127);
    }
    int status = -1;
    if (child > 0) {
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    }
    if(child <= 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0){
        remove(name);
        std::cerr<<"Error encrypting keyfound.txt\n";
        return false;
    }
    int fd = open(name, O_RDONLY);
    bool durable = fd >= 0 && fsync(fd) == 0;
    if (fd >= 0 && close(fd) != 0) durable = false;
    if (!durable) return false;

    // Keep every previous encrypted result instead of overwriting it.
    if (access("keyfound.txt.enc", F_OK) == 0) {
        std::string archive;
        for (unsigned long long index = 1;; ++index) {
            archive = "keyfound.txt.enc." + std::to_string(index);
            if (access(archive.c_str(), F_OK) != 0) {
                if (errno != ENOENT) return false;
                break;
            }
        }
        if (rename("keyfound.txt.enc", archive.c_str()) != 0 ||
            !syncResultDirectory()) return false;
    }
    if (rename(name, "keyfound.txt.enc") != 0 ||
        !syncResultDirectory()) return false;
    if (remove("keyfound.txt") != 0 || !syncResultDirectory()) return false;
    std::cout<<"keyfound.txt.enc created.\n";
    return true;
}

// -----------------------------------------------------------------------------
// Config load/save functions
// -----------------------------------------------------------------------------
static bool loadConfig(Config &cfg){
    std::ifstream in(kConfigFile);
    if(!in) return false;
    bool haveThreads = false, haveAddress = false;
    bool haveRange = false, haveSuffix = false;
    std::string line;
    try { while(std::getline(in,line)){
        if(line.empty()) continue;
        auto pos=line.find('=');
        if(pos==std::string::npos) continue;
        auto key=line.substr(0,pos);
        auto val=line.substr(pos+1);
        if(key=="encryption")     cfg.encryption=(val=="1");
        else if(key=="numThreads") { cfg.numThreads=std::stoi(val); haveThreads=true; }
        else if(key=="address") { cfg.address=val; haveAddress=true; }
        else if(key=="range") { cfg.range=val; haveRange=true; }
        else if(key=="randomHexCount") { cfg.randomHexCount=std::stoi(val); haveSuffix=true; }
        else if(key=="fullRandomMode") {
            if (val != "0" && val != "1") return false;
            cfg.fullRandomMode=(val=="1" ? 1 : 0);
        }
    } } catch (const std::exception &) { return false; }
    cfg.loaded = haveThreads && haveAddress && haveRange && haveSuffix &&
        !cfg.address.empty() && !cfg.range.empty();
    return cfg.loaded;
}

static bool saveConfig(const Config &cfg){
    std::ofstream out(kConfigFile,std::ios::trunc);
    if(!out) return false;
    out<<"encryption="<<(cfg.encryption?"1":"0")<<"\n";
    out<<"numThreads="<<cfg.numThreads<<"\n";
    out<<"address="   <<cfg.address<<"\n";
    out<<"range="     <<cfg.range<<"\n";
    out<<"randomHexCount="<<cfg.randomHexCount<<"\n";
    out<<"fullRandomMode="<<(g_fullRandomMode ? 1 : 0)<<"\n";
    return true;
}

// -----------------------------------------------------------------------------
// ASCII-Box display functions
// -----------------------------------------------------------------------------
static int getTerminalWidth(){
    struct winsize ws;
    if(ioctl(STDOUT_FILENO,TIOCGWINSZ,&ws)==0)
        return (ws.ws_col < 40 ? 40 : ws.ws_col);
    return 80;
}

static int ansiVisibleLen(const std::string &s){
    bool esc=false; int len=0;
    for(char c:s){
        if(!esc){
            if(c=='\033') esc=true;
            else ++len;
        } else if(c=='m') esc=false;
    }
    return len;
}

static std::string fitAnsiWidth(const std::string &in,int width){
    std::string out; out.reserve(in.size()+16);
    bool esc=false; int vis=0;
    for(char c:in){
        if(!esc){
            if(c=='\033') esc=true;
            else if(vis==width) break;
            else ++vis;
        } else if(c=='m') esc=false;
        out.push_back(c);
    }
    if(esc || (!out.empty() && out.back()!='m'))
        out += COLOR_RESET;
    return out;
}

static std::string padAnsi(std::string s,int width){
    int vis=ansiVisibleLen(s);
    if(vis>width) s=fitAnsiWidth(s,width);
    else if(vis<width) s += std::string(width-vis,' ');
    return s;
}

static void displaySummaryBox(std::ostream &os,
                              const std::string &totalChecked,
                              double speed,
                              double elapsedTime,
                              const std::string &addr,
                              const std::string &rng,
                              unsigned long long totalRestarts,
                              unsigned long long completedPrefixes,
                              double pctProgress,
                              const std::string &eta,
                              const std::string &suffixCombosStr,
                              int numThreadsUsed,
                              unsigned long long /*dupCount*/,
                              const std::string &totalCombosStr)
{
    int termWidth = getTerminalWidth();
    int inner     = std::max(40, termWidth - 2);

    os << COLOR_FRAME << "+" << std::string(inner, '-') << "+" << COLOR_RESET << "\n";

    {
        std::string title = " Statistics - KeyQuest V1.5 by Benjade ";
        int padLeft  = (inner - (int)title.size()) / 2;
        int padRight = inner - (int)title.size() - padLeft;
        std::string line = std::string(padLeft,' ')
                         + COLOR_LABEL + title + COLOR_RESET
                         + std::string(padRight,' ');
        os << COLOR_FRAME << "|" << COLOR_RESET
           << line
           << COLOR_FRAME << "|" << COLOR_RESET << "\n";
    }

    os << COLOR_FRAME << "+" << std::string(inner, '-') << "+" << COLOR_RESET << "\n";

    {
        std::ostringstream tmp;
        tmp << COLOR_LABEL << "Target: "    << COLOR_VALUE << addr           << COLOR_RESET
            << COLOR_LABEL << "    Range: " << COLOR_VALUE << rng            << COLOR_RESET
            << COLOR_LABEL << "    Mode: "  << COLOR_VALUE
            << (g_fullRandomMode ? "Random" : "Hybrid")
            << COLOR_RESET
            << COLOR_LABEL << "    Threads: "<< COLOR_VALUE << numThreadsUsed << COLOR_RESET;
        auto content = padAnsi(tmp.str(), inner);
        os << COLOR_FRAME << "|" << COLOR_RESET
           << content
           << COLOR_FRAME << "|" << COLOR_RESET << "\n";
    }

{

    std::ostringstream tmp;
    tmp << COLOR_LABEL << "Speed: "  << COLOR_VALUE
        << std::fixed << std::setprecision(2) << speed << " Mkeys/s" << COLOR_RESET;
    tmp << COLOR_LABEL << "    Total: " << COLOR_VALUE
        << totalChecked << COLOR_RESET
        << COLOR_LABEL << " / " << COLOR_VALUE << totalCombosStr;
    if (totalChecked != "0" && pctProgress > 0 && pctProgress < 1e-10)
        tmp << " (<0.0000000001%";
    else
        tmp << " (" << std::fixed << std::setprecision(10) << pctProgress << "%";
    tmp << ")";
    tmp << COLOR_RESET
        << COLOR_LABEL << "    Prefix restarts: " << COLOR_VALUE << formatWithCommas(totalRestarts) << COLOR_RESET
        << COLOR_LABEL << "    Prefixes done: " << COLOR_VALUE << formatWithCommas(completedPrefixes) << COLOR_RESET
        << COLOR_LABEL << "    Elapsed time: "    << COLOR_VALUE << formatElapsedTime(elapsedTime) << COLOR_RESET;
    auto content = padAnsi(tmp.str(), inner);
    os << COLOR_FRAME << "|" << COLOR_RESET
       << content
       << COLOR_FRAME << "|" << COLOR_RESET << "\n";
}

    {
        std::string line = std::string(COLOR_LABEL) + "ETA: " +
            COLOR_VALUE + eta + COLOR_RESET;
        os << COLOR_FRAME << "|" << COLOR_RESET
           << padAnsi(line, inner)
           << COLOR_FRAME << "|" << COLOR_RESET << "\n";
    }

    {
        std::string line = std::string(COLOR_LABEL) + "Suffix combinations: " +
            COLOR_VALUE + suffixCombosStr + COLOR_RESET;
        os << COLOR_FRAME << "|" << COLOR_RESET
           << padAnsi(line, inner)
           << COLOR_FRAME << "|" << COLOR_RESET << "\n";
    }

    os << COLOR_FRAME << "+" << std::string(inner, '-') << "+" << COLOR_RESET << "\n";
}

static void displayThreadBox(std::ostream &os, int totalThreads){
    int termW  = getTerminalWidth();
    int inner  = std::max(40, termW - 2);
    std::string border(inner, '-');

    os << COLOR_FRAME << "+" << border << "+" << COLOR_RESET << "\n";

    {
        std::string hd = " Thread Progress ";
        int padLeft  = (inner - (int)hd.size()) / 2;
        int padRight = inner - (int)hd.size() - padLeft;
        std::string line = std::string(padLeft,' ')
                         + COLOR_LABEL + hd + COLOR_RESET
                         + std::string(padRight,' ');
        os << COLOR_FRAME << "|" << COLOR_RESET
           << padAnsi(line, inner)
           << COLOR_FRAME << "|" << COLOR_RESET << "\n";
    }

    os << COLOR_FRAME << "+" << border << "+" << COLOR_RESET << "\n";

    {
        std::lock_guard<std::mutex> lock(g_threadKeysMutex);
        if(totalThreads > 256){
            static std::atomic<size_t> cur{0};
            size_t idx = cur.fetch_add(1, std::memory_order_relaxed) % totalThreads;
            std::string cell = COLOR_LABEL + "[T" + std::to_string(idx) + "]: "
                             + COLOR_RESET + COLOR_VALUE + g_threadKeys[idx] + COLOR_RESET;
            os << COLOR_FRAME << "|" << COLOR_RESET
               << padAnsi(cell, inner)
               << COLOR_FRAME << "|" << COLOR_RESET << "\n";
        } else {
            int nbCols = (totalThreads + 31) / 32;
            int colWidth = inner / nbCols;
            for(int row=0; row<32; ++row){
                std::string rowLine;
                for(int col=0; col<nbCols; ++col){
                    int idx = col*32 + row;
                    std::string cell;
                    if(idx < totalThreads){
                        cell = COLOR_LABEL + "[T"+std::to_string(idx)+"]: "
                             + COLOR_RESET + COLOR_VALUE + g_threadKeys[idx] + COLOR_RESET;
                    }
                    rowLine += padAnsi(cell, colWidth);
                }
                os << COLOR_FRAME << "|" << COLOR_RESET
                   << padAnsi(rowLine, inner)
                   << COLOR_FRAME << "|" << COLOR_RESET << "\n";
            }
        }
    }

    os << COLOR_FRAME << "+" << border << "+" << COLOR_RESET << "\n";
}

static void displayFoundBox(const std::string &targetAddress){
    int termWidth = getTerminalWidth();
    int inner     = std::max(100, termWidth - 2);
    std::ostringstream oss;
    oss<<COLOR_FRAME<<"+"<<std::string(inner,'-')<<"+"<<COLOR_RESET<<"\n";
    {
        std::string title=" Bitcoin Key Found! ";
        int padL=(inner-(int)title.size())/2;
        int padR=inner-(int)title.size()-padL;
        std::string line=std::string(padL,' ')+COLOR_LABEL+title+COLOR_RESET+std::string(padR,' ');
        oss<<COLOR_FRAME<<"|"<<COLOR_RESET<<padAnsi(line,inner)<<COLOR_FRAME<<"|"<<COLOR_RESET<<"\n";
    }
    oss<<COLOR_FRAME<<"+"<<std::string(inner,'-')<<"+"<<COLOR_RESET<<"\n";
    {
        std::ostringstream line;
        line<<COLOR_LABEL<<" Private Key   : "<<COLOR_VALUE<<g_foundPriv<<COLOR_RESET;
        oss<<COLOR_FRAME<<"|"<<COLOR_RESET<<padAnsi(line.str(),inner)<<COLOR_FRAME<<"|"<<COLOR_RESET<<"\n";
    }
    {
        std::ostringstream line;
        line<<COLOR_LABEL<<" Public Key    : "<<COLOR_VALUE<<g_foundPub<<COLOR_RESET;
        oss<<COLOR_FRAME<<"|"<<COLOR_RESET<<padAnsi(line.str(),inner)<<COLOR_FRAME<<"|"<<COLOR_RESET<<"\n";
    }
    {
        std::ostringstream line;
        line<<COLOR_LABEL<<" WIF           : "<<COLOR_VALUE<<g_foundWIF<<COLOR_RESET;
        oss<<COLOR_FRAME<<"|"<<COLOR_RESET<<padAnsi(line.str(),inner)<<COLOR_FRAME<<"|"<<COLOR_RESET<<"\n";
    }
    {
        std::ostringstream line;
        line<<COLOR_LABEL<<" Address       : "<<COLOR_VALUE<<targetAddress<<COLOR_RESET;
        oss<<COLOR_FRAME<<"|"<<COLOR_RESET<<padAnsi(line.str(),inner)<<COLOR_FRAME<<"|"<<COLOR_RESET<<"\n";
    }
    {
        const auto tot = comparedSnapshot();
        std::ostringstream info;
        info<<COLOR_LABEL<<" Total Checked: "<<COLOR_VALUE<<comparedText(tot)<<COLOR_RESET
            <<COLOR_LABEL<<" | Elapsed: "<<COLOR_VALUE<<formatElapsedTime(g_finalElapsed)<<COLOR_RESET
            <<COLOR_LABEL<<" | Speed: "<<COLOR_VALUE<<std::fixed<<std::setprecision(2)<<g_finalSpeed<<" Mkeys/s"<<COLOR_RESET;
        oss<<COLOR_FRAME<<"|"<<COLOR_RESET<<padAnsi(info.str(),inner)<<COLOR_FRAME<<"|"<<COLOR_RESET<<"\n";
    }
    oss<<COLOR_FRAME<<"+"<<std::string(inner,'-')<<"+"<<COLOR_RESET<<"\n";
    std::cout<<oss.str();
}

static void statsLoop(int totalThreads,
                      const std::string &addr,
                      const std::string &rng,
                      long double totalRangeLD,
                      long double totalPrefixesLD,
                      std::chrono::time_point<std::chrono::high_resolution_clock> mainStart,
                      long double totalCombos,
                      const std::string &totalCombosStr,
                      const std::string &suffixCombosStr) {
    std::cout<<"\033[?1049h";
    while(!g_stopStats.load()){
        auto now = std::chrono::high_resolution_clock::now();
        double dt = std::chrono::duration<double>(now - mainStart).count();
        if(dt<1e-4) dt=1e-4;
        const auto cc = comparedSnapshot();
        const long double totalChecked = bigNumLongDouble(cc);
        const long double sessionChecked = bigNumLongDouble(
            bigNumSubtract(cc, g_sessionStartBN));
        double speed = double(sessionChecked / dt / 1e6L);
        long double pct = totalCombos > 0
            ? totalChecked / totalCombos * 100.0L : 0.0L;
        pct = std::min(100.0L, pct);
        std::string eta = "estimating";
        if (speed > 0 && totalCombos > 0) {
            long double rate = (long double)speed * 1e6L;
            long double remaining = std::max(0.0L,
                totalCombos - totalChecked);
            eta = "key ~" + formatEstimatedTime(remaining / (2 * rate)) +
                " (midpoint if present), full scan " +
                formatEstimatedTime(remaining / rate);
        }
        unsigned long long totalR = g_prefixRestarts.load(std::memory_order_relaxed);
        unsigned long long completed = g_prefixCompleted.load(std::memory_order_relaxed);

        std::ostringstream oss;
        oss<<"\033[H";
        int actualThreads = g_actualThreads.load(std::memory_order_relaxed);
        displaySummaryBox(oss, comparedText(cc), speed, g_elapsedBase + dt,
                          addr, rng, totalR, completed,
                          (double)pct, eta, suffixCombosStr, actualThreads,
                          0ULL, totalCombosStr);
        oss<<"\n";
        if(g_showThreadProgress)
            displayThreadBox(oss,actualThreads);
        std::cout<<oss.str()<<std::flush;
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    std::cout<<"\033[?1049l";
}

static std::string getHiddenPassword(const std::string &prompt){
    std::cout<<prompt<<std::flush;
    std::string pwd;
    termios oldt,newt;
    if (tcgetattr(STDIN_FILENO,&oldt) != 0) {
        std::getline(std::cin, pwd);
        return pwd;
    }
    newt=oldt;
    newt.c_lflag&=~(ECHO|ICANON);
    tcsetattr(STDIN_FILENO,TCSANOW,&newt);
    char ch;
    while(true){
        if(read(STDIN_FILENO,&ch,1)!=1) break;
        if(ch=='\n'||ch=='\r') break;
        if((ch==127||ch==8)&&!pwd.empty()){
            pwd.pop_back();
            std::cout<<"\b \b"<<std::flush;
        } else if(ch!=127&&ch!=8){
            pwd.push_back(ch);
            std::cout<<"*"<<std::flush;
        }
    }
    tcsetattr(STDIN_FILENO,TCSANOW,&oldt);
    std::cout<<"\n";
    return pwd;
}

// -----------------------------------------------------------------------------
// Main function
// -----------------------------------------------------------------------------
int main(int argc, char* argv[])
{
    g_useAvx512 = cpuHasAvx512();
    omp_set_dynamic(0);

    // The directory inode remains stable while the checkpoint is atomically
    // replaced. A second instance in this directory must use another folder.
    g_checkpointLockFd = open(".", O_RDONLY | O_CLOEXEC);
    if (g_checkpointLockFd < 0 ||
        flock(g_checkpointLockFd, LOCK_EX | LOCK_NB) != 0) {
        std::cerr << "Another KeyQuest instance is using this directory. "
                  << "Use a separate directory for a second search.\n";
        return 1;
    }

    Config cfg;
    bool askLoad = false;
    bool explicitBatch = false, resumeCheckpoint = false;
    SearchCheckpoint loadedCheckpoint;
    std::string checkpointLabel;

    // Parse command-line options -c (load config) and -b <batchSize>
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "-d")) {
            DEBUG_MODE = true;
        } else if (!strcmp(argv[i], "-c")) {
            askLoad = true;
        } else if (!strcmp(argv[i], "-b") && i+1 < argc) {
            int v = std::stoi(argv[i+1]);
            if (v > 0) g_pointsBatchSize = v;
            explicitBatch = true;
            ++i;
        }
    }

    std::vector<CheckpointMenuEntry> checkpoints;
    std::string checkpointListError;
    if (!listCheckpoints(checkpoints, checkpointListError)) {
        std::cerr << checkpointListError << "\n";
        return 1;
    }
    if (!checkpoints.empty()) {
        std::cout << "Saved searches (starting a new search keeps every checkpoint):\n";
        for (size_t i = 0; i < checkpoints.size(); ++i) {
            const auto &entry = checkpoints[i];
            std::cout << "  " << (i + 1) << ") " << entry.path << "\n      ";
            if (entry.error.empty()) std::cout << entry.description;
            else std::cout << "INVALID: " << entry.error;
            std::cout << "\n";
        }
        std::cout << "Choose 1-" << checkpoints.size()
                  << " to resume, Y for the newest, or 0/N for a new search: "
                  << std::flush;
        std::string answer;
        if (!std::getline(std::cin, answer)) {
            std::cerr << "Checkpoint menu choice is required.\n";
            return 1;
        }
        const auto first = answer.find_first_not_of(" \t\r\n");
        const auto last = answer.find_last_not_of(" \t\r\n");
        answer = first == std::string::npos ? "" :
            answer.substr(first, last - first + 1);
        size_t selected = checkpoints.size();
        if (answer == "Y" || answer == "y") selected = 0;
        else if (answer != "0" && answer != "N" && answer != "n") {
            if (answer.empty() || !std::all_of(answer.begin(), answer.end(),
                [](unsigned char ch) { return std::isdigit(ch) != 0; })) {
                std::cerr << "Invalid checkpoint menu choice.\n";
                return 1;
            }
            try {
                const unsigned long long number = std::stoull(answer);
                if (number == 0 || number > checkpoints.size()) {
                    std::cerr << "Invalid checkpoint menu choice.\n";
                    return 1;
                }
                selected = size_t(number - 1);
            } catch (const std::exception &) {
                std::cerr << "Invalid checkpoint menu choice.\n";
                return 1;
            }
        }
        if (selected < checkpoints.size()) {
            g_checkpointFilePath = checkpoints[selected].path;
            std::string error;
            if (!loadCheckpoint(g_checkpointFilePath, loadedCheckpoint, error)) {
                std::cerr << "Cannot resume checkpoint: " << error << "\n";
                return 1;
            }
            if (explicitBatch && g_pointsBatchSize != loadedCheckpoint.batch) {
                std::cerr << "Checkpoint batch size is " << loadedCheckpoint.batch
                          << "; the explicit -b value differs.\n";
                return 1;
            }
            g_pointsBatchSize = loadedCheckpoint.batch;
            cfg = loadedCheckpoint.cfg;
            checkpointLabel = loadedCheckpoint.label;
            g_fullRandomMode = loadedCheckpoint.randomMode;
            g_showThreadProgress = loadedCheckpoint.showProgress;
            resumeCheckpoint = true;
            std::cout << "Checkpoint loaded. Threads: " << cfg.numThreads
                      << ", batch: " << g_pointsBatchSize << ".\n";
            if (cfg.encryption) {
                g_passphrase = getHiddenPassword(
                    "Enter passphrase to encrypt results: ");
                if (g_passphrase.empty()) {
                    std::cerr << "Encryption passphrase cannot be empty.\n";
                    return 1;
                }
                g_encryptResult = true;
            }
            std::cout << "Checkpoint name ["
                      << (checkpointLabel.empty() ? "unnamed" : checkpointLabel)
                      << "] (Enter keeps it): " << std::flush;
            std::string renamed;
            if (std::getline(std::cin, renamed) && !renamed.empty()) {
                if (!validCheckpointLabel(renamed)) {
                    std::cerr << "Invalid checkpoint name (UTF-8 printable text, "
                              << "maximum 120 bytes).\n";
                    return 1;
                }
                checkpointLabel = renamed;
            }
        }
    }
    if (!resumeCheckpoint) {
        try {
            g_checkpointFilePath = newCheckpointName();
        } catch (const std::exception &exception) {
            std::cerr << "Cannot start a new checkpoint: "
                      << exception.what() << "\n";
            return 1;
        }
    }

    // Offer to load existing config file
    if (!resumeCheckpoint && std::ifstream(kConfigFile).good()) {
        std::cout << "A config file (" << kConfigFile << ") exists. Load it? (Y/N): ";
        std::string resp; std::getline(std::cin, resp);
        if (!resp.empty() && (resp[0]=='Y' || resp[0]=='y'))
            askLoad = true;
    }
    if (!resumeCheckpoint && askLoad) {
        if (loadConfig(cfg)) {
            std::cout << "Config loaded from " << kConfigFile << ".\n";
            auto posRange   = cfg.range.find(':');
            int len0 = cfg.range.substr(0,posRange).size();
            int len1 = cfg.range.substr(posRange+1).size();
            if (cfg.fullRandomMode >= 0) {
                g_fullRandomMode = cfg.fullRandomMode != 0;
            } else if (cfg.randomHexCount == std::max(len0, len1)) {
                // Older files stored the same suffix length for full Random
                // and full-width Hybrid, so the intended mode is unknowable.
                std::cout << "Old config: was this Random or Hybrid mode? (R/H): ";
                std::string mode;
                std::getline(std::cin, mode);
                if (mode == "R" || mode == "r") g_fullRandomMode = true;
                else if (mode == "H" || mode == "h") g_fullRandomMode = false;
                else {
                    std::cerr << "Mode required for this old config.\n";
                    return 1;
                }
            } else {
                g_fullRandomMode = false;
            }
            if (cfg.encryption) {
                std::string pwd = getHiddenPassword("Enter passphrase to encrypt results: ");
                if (pwd.empty()) {
                    std::cerr << "Encryption passphrase cannot be empty.\n";
                    return 1;
                }
                g_encryptResult = true;
                g_passphrase    = pwd;
            }
        } else {
            std::cout << "Error loading config.\n";
        }
    }

    bool requestedSave = false;
    // If no config was loaded, ask user for parameters
    if (!cfg.loaded) {
        std::cout << "Enable file encryption if key found? (Y/N): ";
        std::string e; std::getline(std::cin, e);
        if (!e.empty() && (e[0]=='Y'||e[0]=='y')) {
            cfg.encryption = true;
            std::string p1 = getHiddenPassword("Enter passphrase: ");
            std::string p2 = getHiddenPassword("Confirm passphrase: ");
            if (p1.empty() || p1 != p2) {
                std::cerr << "Passphrase is empty or does not match.\n";
                return 1;
            }
            g_encryptResult = true;
            g_passphrase    = p1;
        }

        // Number of threads
        int defC;
        #pragma omp parallel
        #pragma omp single
        defC = omp_get_num_procs();
        std::cout << "How many threads? [default=" << defC << "]: ";
        std::string th; std::getline(std::cin, th);
        cfg.numThreads = !th.empty() ? std::stoi(th) : defC;

        // Target address
        std::cout << "Enter BTC address (Base58 or raw hash160 hex): ";
        std::getline(std::cin, cfg.address);

        // Key range
        std::cout << "Enter range hex <start:end>: ";
        std::getline(std::cin, cfg.range);

        // Random-suffix length
        auto posRange = cfg.range.find(':');
        int len0 = cfg.range.substr(0,posRange).size();
        int len1 = cfg.range.substr(posRange+1).size();
        int fullLen = std::max(len0,len1);
        std::cout << "Enter random hex digits for suffix (0 = full random or >0 = Hybrid): ";
        std::getline(std::cin, th);
        if (!th.empty() && std::stoi(th) > 0) {
            cfg.randomHexCount = std::stoi(th);
            g_fullRandomMode   = false;
        } else {
            cfg.randomHexCount = fullLen;
            g_fullRandomMode   = true;
            std::cout << "→ Full-random mode: " << fullLen
                      << " hex, no repeated keys.\n";
        }

        // Thread-progress display?
        std::cout << "Display thread progress? (Y/N) [default=Y]: ";
        std::string disp; std::getline(std::cin, disp);
        if (!disp.empty() && (disp[0]=='N'||disp[0]=='n'))
            g_showThreadProgress = false;

        cfg.loaded = true;
        // Offer to save config
        std::cout << "Save configuration for future runs? (Y/N): ";
        std::string sv; std::getline(std::cin, sv);
        requestedSave = !sv.empty() && (sv[0]=='Y'||sv[0]=='y');
    }

    if (!resumeCheckpoint) {
        std::cout << "Checkpoint name (optional): " << std::flush;
        std::string name;
        if (std::getline(std::cin, name)) {
            if (!validCheckpointLabel(name)) {
                std::cerr << "Invalid checkpoint name (UTF-8 printable text, "
                          << "maximum 120 bytes).\n";
                return 1;
            }
            checkpointLabel = std::move(name);
        }
    }

    auto separator = cfg.range.find(':');
    auto isHex = [](const std::string& value) {
        return !value.empty() && std::all_of(value.begin(), value.end(),
            [](unsigned char ch) { return std::isxdigit(ch) != 0; });
    };
    if (separator == std::string::npos ||
        !isHex(cfg.range.substr(0, separator)) ||
        !isHex(cfg.range.substr(separator + 1)) ||
        cfg.range.size() - separator - 1 > 64 || separator > 64 ||
        cfg.numThreads < 1 || g_pointsBatchSize < 1 ||
        g_pointsBatchSize > (INT_MAX - HASH_BATCH_SIZE) / 2) {
        std::cerr << "Invalid range, thread count or batch size.\n";
        return 1;
    }
    int rangeDigits = int(std::max(separator,
        cfg.range.size() - separator - 1));
    if (cfg.randomHexCount < 0 || cfg.randomHexCount > rangeDigits) {
        std::cerr << "Suffix length exceeds the range width.\n";
        return 1;
    }
    if (cfg.randomHexCount == 0) {
        cfg.randomHexCount = rangeDigits;
        g_fullRandomMode = true;
    }

    // Decode the target address or raw hash160
    std::vector<uint8_t> targetHash(20);
    std::string targetAddress;
    try {
        std::string s = cfg.address;
        std::transform(s.begin(), s.end(), s.begin(),
            [](unsigned char ch) { return char(std::tolower(ch)); });
        bool isHash160 = (s.size()==40) && std::all_of(s.begin(), s.end(),
            [](unsigned char ch) { return std::isxdigit(ch) != 0; });
        if (isHash160) {
            for (int i=0; i<20; ++i) {
                int hi = std::isdigit(s[2*i])   ? s[2*i]-'0'   : s[2*i]-'a'+10;
                int lo = std::isdigit(s[2*i+1]) ? s[2*i+1]-'0' : s[2*i+1]-'a'+10;
                targetHash[i] = uint8_t((hi<<4)|lo);
            }
            std::cout << "Address interpreted as raw hash160.\n";
            targetAddress = encodeAddress(targetHash);
        } else {
            auto tmp = P2PKHDecoder::getHash160(cfg.address);
            if (tmp.size()!=20) {
                std::cerr << "Invalid address or hash160 mismatch.\n";
                return 1;
            }
            targetHash    = tmp;
            targetAddress = cfg.address;
        }
    } catch (const std::exception &e) {
        std::cerr << "Address parsing error: " << e.what() << "\n";
        return 1;
    }

    // Print configuration summary
    std::cout << "\nConfiguration:\n"
              << "  Threads:      " << cfg.numThreads << "\n"
              << "  Address:      " << targetAddress << "\n"
              << "  Range:        " << cfg.range << "\n"
              << "  Suffix digits:" << cfg.randomHexCount << "\n\n"
              << "\033[2J\033[H";

    // Parse & validate range
    auto pos = cfg.range.find(':');
    std::string r0 = cfg.range.substr(0,pos);
    std::string r1 = cfg.range.substr(pos+1);
    int w = std::max(r0.size(), r1.size());
    std::string rangeStart = padHex(r0, w);
    std::string rangeEnd   = padHex(r1, w);
    auto startBN = hexToBigNum(rangeStart);
    auto endBN   = hexToBigNum(rangeEnd);
    if (bigNumCompare(startBN, endBN) > 0) {
        std::cerr << "Range start > range end.\n";
        return 1;
    }
    const auto curveOrder = hexToBigNum(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
    if (bigNumCompare(startBN, singleElementVector(1ULL)) < 0 ||
        bigNumCompare(endBN, curveOrder) >= 0) {
        std::cerr << "Range must contain valid secp256k1 private keys (1..n-1).\n";
        return 1;
    }
    if (requestedSave) {
        if (saveConfig(cfg))
            std::cout << "Configuration saved to " << kConfigFile << ".\n";
        else
            std::cout << "Error saving configuration.\n";
    }
    auto rangeSize = bigNumAdd(bigNumSubtract(endBN, startBN), singleElementVector(1ULL));
    if (resumeCheckpoint) {
        if (loadedCheckpoint.startHex != bigNumToHex(startBN) ||
            loadedCheckpoint.endHex != bigNumToHex(endBN) ||
            loadedCheckpoint.targetHex != hashHex(targetHash) ||
            loadedCheckpoint.randomMode != g_fullRandomMode ||
            loadedCheckpoint.batch != g_pointsBatchSize ||
            loadedCheckpoint.cfg.randomHexCount != cfg.randomHexCount) {
            std::cerr << "Checkpoint configuration does not match the search.\n";
            return 1;
        }
        g_elapsedBase = loadedCheckpoint.elapsed;
        g_prefixRestarts.store(loadedCheckpoint.prefixRestarts,
                               std::memory_order_relaxed);
        g_prefixCompleted.store(loadedCheckpoint.prefixCompleted,
                                std::memory_order_relaxed);
        std::vector<uint64_t> checked{0};
        for (const auto &lane : loadedCheckpoint.lanes)
            checked = bigNumAdd(checked, lane.checked);
        if (bigNumCompare(checked, rangeSize) > 0) {
            std::cerr << "Checkpoint count exceeds the range.\n";
            return 1;
        }
        g_comparedCountBN = checked;
        g_sessionStartBN = checked;
    }
    long double totalRangeLD = hexStrToLongDouble(bigNumToHex(rangeSize));

    // Prepare thread structures
    auto sizeBN    = rangeSize;
    int numThreads = cfg.numThreads;
    if (!resumeCheckpoint) {
        // Respect an OpenMP thread limit before choosing the sweep partition.
        // The second team must have the same size or the search is refused.
#pragma omp parallel num_threads(numThreads)
        {
#pragma omp single
            numThreads = omp_get_num_threads();
        }
    }
    g_actualThreads.store(numThreads, std::memory_order_relaxed);
    g_threadKeys.assign(numThreads, "0");
    if (!resumeCheckpoint) {
        g_prefixRestarts.store(0ULL, std::memory_order_relaxed);
        g_prefixCompleted.store(0ULL, std::memory_order_relaxed);
    }
    std::string displayRange = rangeStart + ":" + rangeEnd;

    // The full inclusive range is the number of distinct keys to cover.
    long double totalCombosLD = totalRangeLD;
    g_totalCombosLD = totalCombosLD;
    std::string totalCombosStr = formatWithCommas128(bigNumToDecimal(rangeSize));
    std::string suffixCombosStr = "16^" + std::to_string(cfg.randomHexCount) +
        " = " + formatWithCommas128(bigNumToDecimal(hexToBigNum(
            "1" + std::string(cfg.randomHexCount, '0'))));
    suffixCombosStr += g_fullRandomMode
        ? " hex space (range: " + totalCombosStr + ")"
        : " per full prefix";

    std::cout << "\nConfiguration (Range = " << displayRange << ")\n";

    auto mainStart = std::chrono::high_resolution_clock::now();
    int fullBatch = 2 * g_pointsBatchSize;
    // The center and upper side provide b keys; the lower side provides b.
    const uint64_t blockWidth = 2ULL * uint64_t(g_pointsBatchSize);
    constexpr uint64_t randomChunkBlocks = 64;
    const int hybridPrefixDigits = int(rangeStart.size()) - cfg.randomHexCount;
    const auto hybridFirstPrefix = hexToBigNum(
        rangeStart.substr(0, hybridPrefixDigits));
    const auto hybridLastPrefix = hexToBigNum(
        rangeEnd.substr(0, hybridPrefixDigits));
    const auto hybridPrefixCount = bigNumAdd(bigNumSubtract(
        hybridLastPrefix, hybridFirstPrefix), singleElementVector(1));
    const bool sharedSmallPrefixes = !g_fullRandomMode &&
        hybridPrefixCount.size() == 1 &&
        hybridPrefixCount[0] < uint64_t(numThreads);
    const auto randomBlockCount = bigNumDivide(
        bigNumAdd(rangeSize, singleElementVector(blockWidth - 1)),
        blockWidth).first;
    const auto randomChunkCount = bigNumDivide(
        bigNumAdd(randomBlockCount,
                  singleElementVector(randomChunkBlocks - 1)),
        randomChunkBlocks).first;
    RandomIndexPermutation randomOrder(g_fullRandomMode
        ? randomChunkCount : singleElementVector(1));
    if (resumeCheckpoint) randomOrder.roundKeys = loadedCheckpoint.roundKeys;
    if (!g_fullRandomMode && (!resumeCheckpoint ||
        loadedCheckpoint.formatVersion < 3))
        randomOrder.roundKeys =
            RandomIndexPermutation(singleElementVector(2)).roundKeys;
    const char schedule = g_fullRandomMode ? 'R' :
        (resumeCheckpoint ? loadedCheckpoint.schedule : 'S');
    if (resumeCheckpoint) {
        bool valid = true;
        std::set<std::string> activePrefixIds;
        const int prefixDigits = hybridPrefixDigits;
        const auto &firstPrefix = hybridFirstPrefix;
        const auto &lastPrefix = hybridLastPrefix;
        const auto suffixMaximum = hexToBigNum(
            std::string(cfg.randomHexCount, 'f'));
        for (size_t tid = 0; tid < loadedCheckpoint.lanes.size() && valid; ++tid) {
            const auto &lane = loadedCheckpoint.lanes[tid];
            if (bigNumCompare(lane.checked, rangeSize) > 0) { valid = false; break; }
            const auto firstForLane = bigNumAdd(firstPrefix,
                singleElementVector(uint64_t(tid)));
            if (bigNumCompare(lane.nextPrefix, firstForLane) < 0 ||
                bigNumDivide(bigNumSubtract(lane.nextPrefix, firstForLane),
                             uint64_t(numThreads)).second != 0) {
                valid = false; break;
            }
            if (g_fullRandomMode) {
                if (!lane.activePrefixes.empty() || lane.activePrefix != 0 ||
                    bigNumCompare(lane.randomOrdinal,
                        singleElementVector(uint64_t(tid))) < 0 ||
                    bigNumDivide(bigNumSubtract(lane.randomOrdinal,
                        singleElementVector(uint64_t(tid))),
                        uint64_t(numThreads)).second != 0) {
                    valid = false; break;
                }
                if (bigNumCompare(lane.randomOrdinal, randomChunkCount) < 0) {
                    const auto chunkStart = bigNumMultiply(
                        randomOrder(lane.randomOrdinal), randomChunkBlocks);
                    const auto remaining = bigNumSubtract(randomBlockCount, chunkStart);
                    const uint64_t length = remaining.size() == 1
                        ? std::min(randomChunkBlocks, remaining[0]) : randomChunkBlocks;
                    if (lane.randomChunkPosition >= length) valid = false;
                } else if (lane.randomChunkPosition > randomChunkBlocks) {
                    valid = false;
                }
            } else {
                if (lane.randomChunkPosition != 0) { valid = false; break; }
                if ((!lane.activePrefixes.empty() &&
                        lane.activePrefix >= lane.activePrefixes.size()) ||
                    (loadedCheckpoint.formatVersion == 3 &&
                        lane.activePrefixes.empty() && lane.activePrefix != 0)) {
                    valid = false; break;
                }
                for (const auto &prefix : lane.activePrefixes) {
                    if (bigNumCompare(prefix.begin, startBN) < 0 ||
                        bigNumCompare(prefix.end, endBN) > 0 ||
                        bigNumCompare(prefix.begin, prefix.end) > 0) {
                        valid = false; break;
                    }
                    std::string beginHex = bigNumToHex(prefix.begin);
                    if (beginHex.size() < rangeStart.size())
                        beginHex.insert(0, rangeStart.size() - beginHex.size(), '0');
                    const auto prefixId = hexToBigNum(beginHex.substr(0, prefixDigits));
                    const auto firstId = bigNumAdd(firstPrefix,
                        singleElementVector(uint64_t(tid)));
                    if (bigNumCompare(prefixId, firstId) < 0 ||
                        bigNumCompare(prefixId, lastPrefix) > 0 ||
                        bigNumCompare(prefixId, lane.nextPrefix) >= 0 ||
                        bigNumDivide(bigNumSubtract(prefixId, firstId),
                            uint64_t(numThreads)).second != 0 ||
                        !activePrefixIds.insert(bigNumToHex(prefixId)).second) {
                        valid = false; break;
                    }
                    const auto prefixBase = hexToBigNum(
                        beginHex.substr(0, prefixDigits) +
                        std::string(cfg.randomHexCount, '0'));
                    const auto prefixEnd = bigNumAdd(prefixBase, suffixMaximum);
                    const auto expectedBegin = bigNumCompare(prefixBase, startBN) < 0
                        ? startBN : prefixBase;
                    const auto expectedEnd = bigNumCompare(prefixEnd, endBN) > 0
                        ? endBN : prefixEnd;
                    const auto prefixSize = bigNumAdd(bigNumSubtract(
                        expectedEnd, expectedBegin), singleElementVector(1));
                    const auto blockCount = bigNumDivide(bigNumAdd(prefixSize,
                        singleElementVector(blockWidth - 1)), blockWidth).first;
                    const uint64_t blocks = blockCount.size() == 1
                        ? blockCount[0] : UINT64_MAX;
                    const uint64_t chunkSize = std::min<uint64_t>(64,
                        std::max<uint64_t>(1, blocks / 16));
                    const auto chunkCount = bigNumDivide(bigNumAdd(blockCount,
                        singleElementVector(chunkSize - 1)), chunkSize).first;
                    if (bigNumCompare(prefix.begin, expectedBegin) != 0 ||
                        bigNumCompare(prefix.end, expectedEnd) != 0 ||
                        bigNumCompare(prefix.blockCount, blockCount) != 0 ||
                        prefix.chunkSize != chunkSize ||
                        bigNumCompare(prefix.chunkCount, chunkCount) != 0 ||
                        bigNumCompare(prefix.chunkIndex, chunkCount) >= 0 ||
                        bigNumCompare(prefix.visitedChunks, chunkCount) >= 0 ||
                        prefix.chunkStep.size() != 1 ||
                        prefix.chunkStep[0] == 0) {
                        valid = false; break;
                    }
                    const uint64_t step = prefix.chunkStep[0];
                    if (std::gcd(step, bigNumDivide(chunkCount, step).second) != 1) {
                        valid = false; break;
                    }
                    const auto chunkStart = bigNumMultiply(prefix.chunkIndex, chunkSize);
                    const auto remaining = bigNumSubtract(blockCount, chunkStart);
                    const uint64_t chunkLength = remaining.size() == 1
                        ? std::min(chunkSize, remaining[0]) : chunkSize;
                    if (prefix.chunkLength != chunkLength ||
                        prefix.chunkPosition >= chunkLength ||
                        bigNumCompare(prefix.blockIndex,
                            bigNumAdd(chunkStart,
                                singleElementVector(prefix.chunkPosition))) != 0) {
                        valid = false; break;
                    }
                }
                if (valid && loadedCheckpoint.formatVersion == 3) {
                    const bool bridge = loadedCheckpoint.schedule == 'B';
                    const auto expectedFirst = bridge ? lane.nextPrefix :
                        (sharedSmallPrefixes ? firstPrefix : firstForLane);
                    const uint64_t step = bridge || !sharedSmallPrefixes
                        ? uint64_t(numThreads) : 1;
                    if (bigNumCompare(lane.sweepFirst, expectedFirst) != 0 ||
                        (bridge && bigNumCompare(lane.sweepFirst,
                            firstForLane) < 0) ||
                        (!bridge && (!lane.activePrefixes.empty() ||
                            lane.sweepNextLegacy))) {
                        valid = false; break;
                    }
                    if (bigNumCompare(lane.sweepFirst, lastPrefix) > 0) {
                        if (bigNumCompare(lane.sweepPrefix,
                                lane.sweepFirst) != 0 ||
                            bigNumCompare(lane.sweepRound,
                                singleElementVector(0)) != 0 ||
                            lane.sweepBlockPosition != 0) {
                            valid = false; break;
                        }
                        continue;
                    }
                    if (bigNumCompare(lane.sweepPrefix,
                            lane.sweepFirst) < 0 ||
                        bigNumCompare(lane.sweepPrefix, lastPrefix) > 0 ||
                        bigNumDivide(bigNumSubtract(lane.sweepPrefix,
                            lane.sweepFirst), step).second != 0) {
                        valid = false; break;
                    }
                    const auto maxRounds = hybridMaxRounds(lane.sweepFirst,
                        lastPrefix, step, prefixDigits, cfg.randomHexCount,
                        startBN, endBN, blockWidth);
                    const auto terminalLimit = bridge || !sharedSmallPrefixes
                        ? maxRounds :
                        bigNumAdd(maxRounds,
                            singleElementVector(uint64_t(numThreads)));
                    if (bigNumCompare(lane.sweepRound, terminalLimit) > 0) {
                        valid = false; break;
                    }
                    if (!bridge && sharedSmallPrefixes) {
                        const auto prefixCount = bigNumAdd(bigNumSubtract(
                            lastPrefix, firstPrefix), singleElementVector(1));
                        const uint64_t modulus = uint64_t(numThreads);
                        const uint64_t prefixMod = bigNumDivide(
                            bigNumSubtract(lane.sweepPrefix, firstPrefix),
                            modulus).second;
                        const uint64_t roundMod = bigNumDivide(
                            lane.sweepRound, modulus).second;
                        const uint64_t countMod = bigNumDivide(
                            prefixCount, modulus).second;
                        if (uint64_t((__uint128_t(roundMod) * countMod +
                            prefixMod) % modulus) != tid) {
                            valid = false; break;
                        }
                    }
                    if (bigNumCompare(lane.sweepRound, maxRounds) >= 0) {
                        if (lane.sweepBlockPosition != 0) valid = false;
                        continue;
                    }
                    const auto bounds = hybridPrefixBounds(lane.sweepPrefix,
                        prefixDigits, cfg.randomHexCount, startBN, endBN,
                        blockWidth);
                    if (bigNumCompare(lane.sweepRound,
                            bounds.chunkCount) >= 0) {
                        if (lane.sweepBlockPosition != 0) valid = false;
                        continue;
                    }
                    const RandomIndexPermutation order(bounds.chunkCount,
                        hybridPrefixKeys(randomOrder.roundKeys,
                            lane.sweepPrefix));
                    const auto chunkStart = bigNumMultiply(
                        order(lane.sweepRound), bounds.chunkSize);
                    const auto remaining = bigNumSubtract(bounds.blockCount,
                        chunkStart);
                    const uint64_t length = remaining.size() == 1
                        ? std::min(bounds.chunkSize, remaining[0]) :
                          bounds.chunkSize;
                    if (lane.sweepBlockPosition >= length) {
                        valid = false; break;
                    }
                }
            }
        }
        if (valid && loadedCheckpoint.formatVersion == 3) {
            const bool small = loadedCheckpoint.schedule == 'S' &&
                sharedSmallPrefixes;
            const uint64_t expected = small ? hybridPrefixCount[0] : 0;
            if (loadedCheckpoint.smallChunks.size() != expected) valid = false;
            uint64_t completed = 0;
            for (uint64_t i = 0; i < expected && valid; ++i) {
                const auto prefix = bigNumAdd(hybridFirstPrefix,
                    singleElementVector(i));
                const auto bounds = hybridPrefixBounds(prefix,
                    hybridPrefixDigits, cfg.randomHexCount,
                    startBN, endBN, blockWidth);
                const auto &count = loadedCheckpoint.smallChunks[size_t(i)];
                if (bigNumCompare(count, bounds.chunkCount) > 0)
                    valid = false;
                else if (bigNumCompare(count, bounds.chunkCount) == 0)
                    ++completed;
            }
            if (small && completed != loadedCheckpoint.prefixCompleted)
                valid = false;
        }
        if (!valid) {
            std::cerr << "Checkpoint search state is inconsistent; refusing resume.\n";
            return 1;
        }
    }

    g_stopStats.store(false);
    std::thread statsThread;
    if (!DEBUG_MODE) {
        statsThread = std::thread([&] {
            statsLoop(numThreads, targetAddress, displayRange,
                      totalRangeLD, 0.0L, mainStart,
                      totalCombosLD, totalCombosStr, suffixCombosStr);
        });
    }

    Secp256K1 secp; secp.Init();
    Int stepKey; stepKey.SetInt32(0);
    stepKey.SetQWord(0, blockWidth);
    Point stepPoint = secp.ComputePublicKey(&stepKey);
    std::vector<Point> plusP(g_pointsBatchSize), minusP(g_pointsBatchSize + 1);
    for (int i=1; i<=g_pointsBatchSize; ++i) {
        Int tmp; tmp.SetInt32(i);
        Point p = secp.ComputePublicKey(&tmp);
        if (i < g_pointsBatchSize) plusP[i] = p;
        p.y.ModNeg();
        minusP[i] = p;
    }

    std::vector<CheckpointLane> laneStates(static_cast<size_t>(numThreads));
    if (resumeCheckpoint) laneStates = loadedCheckpoint.lanes;
    std::vector<std::mutex> laneMutexes(static_cast<size_t>(numThreads));
    std::vector<std::vector<uint64_t>> smallChunks;
    if (schedule == 'S' && sharedSmallPrefixes) {
        smallChunks = resumeCheckpoint ? loadedCheckpoint.smallChunks :
            std::vector<std::vector<uint64_t>>(
                size_t(hybridPrefixCount[0]), singleElementVector(0));
    }
    std::mutex smallChunkMutex;
    std::mutex checkpointFileMutex;
    std::atomic<bool> teamMismatch(false), stopCheckpointWriter(false);
    std::thread checkpointWriter;
    auto captureCheckpoint = [&]() {
        SearchCheckpoint snapshot;
        snapshot.cfg = cfg;
        const int actual = g_actualThreads.load(std::memory_order_relaxed);
        snapshot.cfg.numThreads = actual;
        snapshot.batch = g_pointsBatchSize;
        snapshot.randomMode = g_fullRandomMode;
        snapshot.showProgress = g_showThreadProgress;
        snapshot.startHex = bigNumToHex(startBN);
        snapshot.endHex = bigNumToHex(endBN);
        snapshot.targetHex = hashHex(targetHash);
        snapshot.label = checkpointLabel;
        snapshot.elapsed = g_elapsedBase +
            std::chrono::duration<double>(
                std::chrono::high_resolution_clock::now() - mainStart).count();
        snapshot.roundKeys = randomOrder.roundKeys;
        snapshot.schedule = schedule;
        snapshot.lanes.reserve(size_t(actual));
        // All lane locks are acquired in one order. The counters and cursors
        // then describe exactly the same completed-block boundary.
        std::vector<std::unique_lock<std::mutex>> laneLocks;
        laneLocks.reserve(size_t(actual));
        for (int i = 0; i < actual; ++i)
            laneLocks.emplace_back(laneMutexes[size_t(i)]);
        snapshot.prefixRestarts = g_prefixRestarts.load(std::memory_order_relaxed);
        snapshot.prefixCompleted = g_prefixCompleted.load(std::memory_order_relaxed);
        for (int i = 0; i < actual; ++i)
            snapshot.lanes.push_back(laneStates[size_t(i)]);
        {
            std::lock_guard<std::mutex> lock(smallChunkMutex);
            snapshot.smallChunks = smallChunks;
        }
        return snapshot;
    };
    std::signal(SIGINT, checkpointSignalHandler);
    std::signal(SIGTERM, checkpointSignalHandler);

#pragma omp parallel num_threads(numThreads) shared(targetHash,plusP,minusP,stepPoint)
    {
        int tid = omp_get_thread_num();
        const int teamSize = omp_get_num_threads();
        if (tid == 0)
            g_actualThreads.store(teamSize, std::memory_order_relaxed);
        thread_local auto lastUpd = std::chrono::steady_clock::now();
        constexpr auto kREFRESH_DELAY = std::chrono::milliseconds(200);

        // A sweep visits every untouched prefix once per round.  A resumed
        // legacy search also keeps its already allocated prefix states.
        const int prefixDigits = int(rangeStart.size()) - cfg.randomHexCount;
        const auto firstPrefix = hexToBigNum(rangeStart.substr(0, prefixDigits));
        const auto lastPrefix = hexToBigNum(rangeEnd.substr(0, prefixDigits));
        CheckpointLane &lane = laneStates[size_t(tid)];
        if (!resumeCheckpoint) {
            lane.nextPrefix = bigNumAdd(
                firstPrefix,
                singleElementVector(uint64_t(tid)));
            lane.randomOrdinal = singleElementVector(uint64_t(tid));
        }
        if (teamSize != numThreads) {
            teamMismatch.store(true, std::memory_order_relaxed);
        }
        auto &nextPrefix = lane.nextPrefix;
        auto &randomOrdinal = lane.randomOrdinal;
        const auto randomStride = singleElementVector(uint64_t(teamSize));
        std::vector<uint64_t> randomChunkStart;
        auto &randomChunkPosition = lane.randomChunkPosition;
        uint64_t randomChunkLength = 0;
        auto selectRandomChunk = [&](bool resetPosition = true) {
            if (bigNumCompare(randomOrdinal, randomChunkCount) >= 0)
                return false;
            randomChunkStart = bigNumMultiply(
                randomOrder(randomOrdinal), randomChunkBlocks);
            auto remaining = bigNumSubtract(randomBlockCount, randomChunkStart);
            randomChunkLength = remaining.size() == 1
                ? std::min(randomChunkBlocks, remaining[0]) : randomChunkBlocks;
            if (resetPosition) randomChunkPosition = 0;
            return true;
        };
        bool randomActive = g_fullRandomMode &&
            selectRandomChunk(!resumeCheckpoint);
        auto &activePrefixes = lane.activePrefixes;
        auto &activePrefix = lane.activePrefix;
        std::vector<uint64_t> blockStart;
        if (!g_fullRandomMode && (!resumeCheckpoint ||
            loadedCheckpoint.formatVersion < 3)) {
            if (schedule == 'B') {
                lane.sweepFirst = nextPrefix;
                lane.sweepPrefix = nextPrefix;
                lane.sweepRound = singleElementVector(0);
                lane.sweepNextLegacy = !activePrefixes.empty();
            } else if (sharedSmallPrefixes) {
                lane.sweepFirst = firstPrefix;
                uint64_t offset = uint64_t(tid), rounds = 0;
                if (hybridPrefixCount[0] <= offset) {
                    rounds = offset / hybridPrefixCount[0];
                    offset %= hybridPrefixCount[0];
                }
                lane.sweepPrefix = bigNumAdd(firstPrefix,
                    singleElementVector(offset));
                lane.sweepRound = singleElementVector(rounds);
            } else {
                lane.sweepFirst = nextPrefix;
                lane.sweepPrefix = nextPrefix;
                lane.sweepRound = singleElementVector(0);
            }
            lane.sweepBlockPosition = 0;
        }
        const uint64_t sweepStep = schedule == 'B' ||
            !sharedSmallPrefixes ? uint64_t(teamSize) : 1;
        const auto sweepMax = g_fullRandomMode ? singleElementVector(0) :
            hybridMaxRounds(lane.sweepFirst, lastPrefix, sweepStep,
                prefixDigits, cfg.randomHexCount, startBN, endBN,
                blockWidth);
        HybridPrefixBounds sweepBounds;
        std::vector<uint64_t> sweepChunkStart;
        uint64_t sweepChunkLength = 0;
        bool sweepLoaded = false;
        auto advanceSweep = [&]() {
            const uint64_t advance = schedule == 'B' ||
                !sharedSmallPrefixes ? 1 : uint64_t(teamSize);
            const uint64_t step = sweepStep;
            const auto count = bigNumAdd(bigNumDivide(bigNumSubtract(
                lastPrefix, lane.sweepFirst), step).first,
                singleElementVector(1));
            auto index = bigNumDivide(bigNumSubtract(lane.sweepPrefix,
                lane.sweepFirst), step).first;
            index = bigNumAdd(index, singleElementVector(advance));
            uint64_t wraps = 0;
            if (bigNumCompare(index, count) >= 0) {
                if (count.size() == 1 && count[0] <= advance) {
                    wraps = uint64_t(index[0] / count[0]);
                    index = singleElementVector(index[0] % count[0]);
                } else {
                    index = bigNumSubtract(index, count);
                    wraps = 1;
                }
            }
            lane.sweepPrefix = bigNumAdd(lane.sweepFirst,
                bigNumMultiply(index, step));
            lane.sweepRound = bigNumAdd(lane.sweepRound,
                singleElementVector(wraps));
            lane.sweepBlockPosition = 0;
            if (wraps) g_prefixRestarts.fetch_add(wraps,
                std::memory_order_relaxed);
        };
        auto loadSweepChunk = [&]() {
            if (bigNumCompare(lane.sweepFirst, lastPrefix) > 0) return false;
            while (bigNumCompare(lane.sweepRound, sweepMax) < 0) {
                sweepBounds = hybridPrefixBounds(lane.sweepPrefix,
                    prefixDigits, cfg.randomHexCount, startBN, endBN,
                    blockWidth);
                if (bigNumCompare(lane.sweepRound,
                        sweepBounds.chunkCount) >= 0) {
                    std::lock_guard<std::mutex> stateLock(
                        laneMutexes[size_t(tid)]);
                    advanceSweep();
                    continue;
                }
                const RandomIndexPermutation order(sweepBounds.chunkCount,
                    hybridPrefixKeys(randomOrder.roundKeys,
                        lane.sweepPrefix));
                sweepChunkStart = bigNumMultiply(order(lane.sweepRound),
                    sweepBounds.chunkSize);
                const auto remaining = bigNumSubtract(sweepBounds.blockCount,
                    sweepChunkStart);
                sweepChunkLength = remaining.size() == 1
                    ? std::min(sweepBounds.chunkSize, remaining[0]) :
                      sweepBounds.chunkSize;
                sweepLoaded = true;
                return true;
            }
            return false;
        };

#pragma omp barrier
#pragma omp single
        {
            if (!teamMismatch.load(std::memory_order_relaxed)) {
                if ((!resumeCheckpoint ||
                     checkpointLabel != loadedCheckpoint.label ||
                     (!g_fullRandomMode &&
                      loadedCheckpoint.formatVersion < 3)) &&
                    !saveCheckpointAtomic(captureCheckpoint())) {
                    std::cerr << "ERROR: cannot save initial checkpoint.\n";
                    g_checkpointError.store(true, std::memory_order_relaxed);
                }
                if (!g_checkpointError.load(std::memory_order_relaxed)) {
                    checkpointWriter = std::thread([&] {
                        while (!stopCheckpointWriter.load(std::memory_order_relaxed) &&
                               !g_found.load(std::memory_order_relaxed)) {
                            for (int tick = 0; tick < 50 &&
                                 !stopCheckpointWriter.load(std::memory_order_relaxed) &&
                                 !g_found.load(std::memory_order_relaxed); ++tick)
                                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                            if (stopCheckpointWriter.load(std::memory_order_relaxed) ||
                                g_found.load(std::memory_order_relaxed)) break;
                            auto snapshot = captureCheckpoint();
                            std::lock_guard<std::mutex> fileLock(checkpointFileMutex);
                            if (g_found.load(std::memory_order_relaxed) ||
                                stopCheckpointWriter.load(std::memory_order_relaxed))
                                break;
                            if (!saveCheckpointAtomic(snapshot)) {
                                std::cerr << "ERROR: cannot update checkpoint.\n";
                                g_checkpointError.store(true, std::memory_order_relaxed);
                                break;
                            }
                        }
                    });
                }
            }
        }
#pragma omp barrier

        // Offset zero is the base point itself; ComputePublicKey(0) is invalid.
        std::vector<Int> deltaX(g_pointsBatchSize + 1);
        IntGroup modGroup(g_pointsBatchSize + 1);
        uint8_t pubKeys[HASH_BATCH_SIZE][33];
        uint8_t hashOut[HASH_BATCH_SIZE][20];
        std::vector<uint8_t> exceptional(g_pointsBatchSize + 1);
        std::vector<Point> pBatch(fullBatch);
        unsigned long long pendingCompared = 0;
        const uint64_t counterFlushThreshold =
            g_fullRandomMode && sizeBN.size() == 1
                ? std::min<uint64_t>(65536,
                    std::max<uint64_t>(1024, sizeBN[0]))
                : 65536;
        std::vector<uint64_t> previousScalar;
        Point previousPoint;
        bool havePreviousPoint = false;

        // Main search loop
        while (!g_found.load() && !g_stopSignal &&
               !g_checkpointError.load(std::memory_order_relaxed) &&
               !teamMismatch.load(std::memory_order_relaxed)) {
            PrefixState *currentPrefix = nullptr;
            const bool sweepActive = !g_fullRandomMode &&
                (sweepLoaded || loadSweepChunk());
            const bool useLegacy = schedule == 'B' &&
                !activePrefixes.empty() &&
                (!sweepActive || lane.sweepNextLegacy);
            if (g_fullRandomMode) {
                if (!randomActive) break;
                auto blockIndex = bigNumAdd(randomChunkStart,
                    singleElementVector(randomChunkPosition));
                blockStart = bigNumAdd(startBN,
                    bigNumMultiply(blockIndex, blockWidth));
            } else if (useLegacy) {
                currentPrefix = &activePrefixes[activePrefix];
                blockStart = bigNumAdd(currentPrefix->begin,
                    bigNumMultiply(currentPrefix->blockIndex, blockWidth));
            } else {
                if (!sweepActive) break;
                const auto blockIndex = bigNumAdd(sweepChunkStart,
                    singleElementVector(lane.sweepBlockPosition));
                blockStart = bigNumAdd(sweepBounds.begin,
                    bigNumMultiply(blockIndex, blockWidth));
            }

            // The final batch may contain points beyond the requested range.
            uint64_t validCount = blockWidth;
            const auto &blockEnd = g_fullRandomMode ? endBN :
                (useLegacy ? currentPrefix->end : sweepBounds.end);
            auto remaining = bigNumSubtract(blockEnd, blockStart);
            if (remaining.size() == 1 && remaining[0] < blockWidth - 1)
                validCount = remaining[0] + 1;
            const uint64_t centerOffset =
                std::min(uint64_t(g_pointsBatchSize), validCount - 1);

            // Both modes cover the same disjoint ECC blocks. Only their order
            // differs: Hybrid permutes chunks per prefix; Random permutes
            // chunks over the complete range.
            std::vector<uint64_t> absBN = bigNumAdd(
                blockStart, singleElementVector(centerOffset));

                // 2) Fill the 32-byte privBin
                uint8_t privBin[32] = {0};
                for (size_t limb=0; limb<absBN.size(); ++limb) {
                    uint64_t v = absBN[limb];
                    for (int b=0; b<8; ++b) {
                        size_t idx = limb*8 + b;
                        if (idx < 32) privBin[31-idx] = uint8_t(v >> (b*8));
                    }
                }

                // Update the display only when it is due.
                auto now = std::chrono::steady_clock::now();
                if (now - lastUpd >= kREFRESH_DELAY) {
                    // Show an actual key in this batch, not its aligned center.
                    auto displayKey = bigNumAdd(blockStart,
                        bigNumRandom(singleElementVector(validCount)));
                    std::string fullHex = bigNumToHex(displayKey);
                    if (fullHex.size() < 64)
                        fullHex.insert(0, 64 - fullHex.size(), '0');
                    std::string suffix = fullHex.substr(
                        64 - cfg.randomHexCount, cfg.randomHexCount);
                    std::string displayText = suffix;
                    if (!g_fullRandomMode && cfg.randomHexCount < 64) {
                        std::string prefix = fullHex.substr(
                            0, 64 - cfg.randomHexCount);
                        const auto firstDigit = prefix.find_first_not_of('0');
                        prefix = firstDigit == std::string::npos
                            ? "0" : prefix.substr(firstDigit);
                        displayText = prefix + " " + suffix;
                    }
                    std::lock_guard<std::mutex> lk(g_threadKeysMutex);
                    g_threadKeys[tid] = std::move(displayText);
                    lastUpd = now;
                }

                // Compute ECC + batch hash + comparison.
                Int batchKey; batchKey.Set32Bytes(privBin);
                if (DEBUG_MODE) {
                    std::lock_guard<std::mutex> lk(debugMutex);
                    std::cout << "\033[H\033[J";
                    std::cout << "=== DEBUG: clés privées (batch "
                              << g_pointsBatchSize << ") ===\n";
                    for (int off=0; off<fullBatch; ++off) {
                        int64_t position = off < g_pointsBatchSize
                            ? int64_t(centerOffset) + off
                            : int64_t(centerOffset) -
                              (off - g_pointsBatchSize + 1);
                        if (position < 0 || uint64_t(position) >= validCount) {
                            continue;
                        }
                        Int key; key.Set(&batchKey);
                        Int delta;
                        if (off < g_pointsBatchSize) {
                            delta.SetInt32(off);
                            key.Add(&delta);
                        } else {
                            delta.SetInt32(off - g_pointsBatchSize + 1);
                            key.Sub(&delta);
                        }
                        std::string hex = intToHex(key);
                        if (hex.size() < 64)
                            hex.insert(0, 64 - hex.size(), '0');
                        std::cout << "[" << std::setw(3) << off << "] "
                                  << hex << "\n";
                    }
                    std::cout << "===========================\n";
                    if (isatty(STDOUT_FILENO))
                        std::this_thread::sleep_for(std::chrono::milliseconds(200));
                }
                Point startP;
                if (havePreviousPoint &&
                    bigNumCompare(absBN, bigNumAdd(previousScalar,
                        singleElementVector(blockWidth))) == 0 &&
                    !previousPoint.x.IsEqual(&stepPoint.x)) {
                    startP = secp.AddDirect(previousPoint, stepPoint);
                } else {
                    startP = secp.ComputePublicKey(&batchKey);
                }
                previousScalar = absBN;
                previousPoint = startP;
                havePreviousPoint = true;

                deltaX[0].SetInt32(1); // neutral value for the base point
                for (int j=1; j<=g_pointsBatchSize; ++j) {
                    deltaX[j].ModSub(&minusP[j].x, &startP.x);
                    exceptional[j] = deltaX[j].IsZero();
                    if (exceptional[j]) deltaX[j].SetInt32(1);
                }
                modGroup.Set(deltaX.data());
                modGroup.ModInv();

                pBatch[0] = startP;
                for (int j=1; j<=g_pointsBatchSize; ++j) {
                    Int xsum;
                    xsum.ModAdd(&startP.x, &minusP[j].x);
                    auto makePoint = [&](Point &result, Point &offset) {
                        Int dY; dY.ModSub(&offset.y, &startP.y);
                        Int slope; slope.ModMulK1(&dY, &deltaX[j]);
                        Int slopeSq; slopeSq.ModSquareK1(&slope);
                        result.x.ModSub(&slopeSq, &xsum);
                        Int dfX; dfX.ModSub(&startP.x, &result.x);
                        dfX.ModMulK1(&slope);
                        result.y.ModSub(&dfX, &startP.y);
                        result.z.Set(&startP.z);
                    };
                    if (j < g_pointsBatchSize)
                        makePoint(pBatch[j], plusP[j]);
                    makePoint(pBatch[g_pointsBatchSize + j - 1], minusP[j]);
                }
                for (int j=1; j<=g_pointsBatchSize; ++j) {
                    if (!exceptional[j]) continue;
                    if (j < g_pointsBatchSize) {
                        pBatch[j] = secp.Add(startP, plusP[j]);
                        if (!pBatch[j].z.IsZero()) pBatch[j].Reduce();
                        else pBatch[j] = startP; // invalid scalar, excluded by range
                    }
                    pBatch[g_pointsBatchSize + j - 1] = secp.Add(startP, minusP[j]);
                    if (!pBatch[g_pointsBatchSize + j - 1].z.IsZero())
                        pBatch[g_pointsBatchSize + j - 1].Reduce();
                    else pBatch[g_pointsBatchSize + j - 1] = startP;
                }

                int localBatch=0, idxBuf[HASH_BATCH_SIZE];
                unsigned long long batchCountLocal=0;
                const int paddedBatch = (fullBatch + HASH_BATCH_SIZE - 1) /
                                        HASH_BATCH_SIZE * HASH_BATCH_SIZE;
                for (int j=0; j<paddedBatch; ++j) {
                    pointToCompressedBin(pBatch[j < fullBatch ? j : 0],
                                         pubKeys[localBatch]);
                    idxBuf[localBatch++] = j;
                    if (localBatch == HASH_BATCH_SIZE) {
                        computeHash160BatchBinSingle(localBatch, pubKeys, hashOut);
                        if (validCount == blockWidth) {
                            batchCountLocal = std::min(localBatch,
                                                       fullBatch - idxBuf[0]);
                        } else {
                            for (int k=0; k<localBatch; ++k) {
                                int candidate = idxBuf[k];
                                int64_t position = candidate < g_pointsBatchSize
                                    ? int64_t(centerOffset) + candidate
                                    : int64_t(centerOffset) -
                                      (candidate - g_pointsBatchSize + 1);
                                if (candidate < fullBatch && position >= 0 &&
                                    uint64_t(position) < validCount)
                                    ++batchCountLocal;
                            }
                        }
                        for (int k=0; k<localBatch; ++k) {
                            if (std::memcmp(hashOut[k],
                                            targetHash.data(), 20) != 0) continue;
                            int candidate = idxBuf[k];
                            int64_t position = candidate < g_pointsBatchSize
                                ? int64_t(centerOffset) + candidate
                                : int64_t(centerOffset) - (candidate - g_pointsBatchSize + 1);
                            bool inRange = candidate < fullBatch &&
                                position >= 0 && uint64_t(position) < validCount;
                            if (inRange) {
                                Int finalPriv; finalPriv.Set(&batchKey);
                                if (candidate < g_pointsBatchSize) {
                                    Int off; off.SetInt32(candidate);
                                    finalPriv.Add(&off);
                                } else {
                                    Int off; off.SetInt32(candidate - g_pointsBatchSize + 1);
                                    finalPriv.Sub(&off);
                                }
                                auto candidateBN = hexToBigNum(intToHex(finalPriv));
                                if (bigNumCompare(candidateBN, startBN) < 0 ||
                                    bigNumCompare(candidateBN, endBN) > 0) continue;
                                Point directPoint = secp.ComputePublicKey(&finalPriv);
                                uint8_t directPub[33];
                                pointToCompressedBin(directPoint, directPub);
                                if (std::memcmp(directPub, pubKeys[k], 33) != 0)
                                    continue;
                                pendingCompared += batchCountLocal;
                                batchCountLocal = 0;
                                addCompared(pendingCompared);
                                pendingCompared = 0;
                                #pragma omp critical
                                if (!g_found.load()) {
                                    g_found.store(true);
                                    auto tEnd = std::chrono::high_resolution_clock::now();
                                    double dt = std::chrono::duration<double>(tEnd - mainStart).count();
                                    const auto checkedNow = comparedSnapshot();
                                    g_finalElapsed = g_elapsedBase + dt;
                                    g_finalSpeed = double(bigNumLongDouble(
                                        bigNumSubtract(checkedNow, g_sessionStartBN)) /
                                        std::max(dt, 1e-4) / 1e6L);
                                    g_foundPriv = intToHex(finalPriv);
                                    if (g_foundPriv.size()<64)
                                        g_foundPriv.insert(0, 64-g_foundPriv.size(), '0');
                                    const std::string record = foundKeyLine(
                                        g_foundPriv, g_finalElapsed);
                                    if (g_encryptResult) {
                                        // A separate durable copy survives interruption
                                        // while another process encrypts the shared file.
                                        g_recoveryPath = saveRecoveryKey(record);
                                        // The directory lock is already held for
                                        // the whole search, including result I/O.
                                        g_resultLockFd = g_checkpointLockFd;
                                        if (g_resultLockFd >= 0)
                                            g_mainPersisted = appendFoundKey(record);
                                    } else {
                                        g_mainPersisted = appendFoundKey(record);
                                    }
                                    g_resultPersisted = g_mainPersisted ||
                                        !g_recoveryPath.empty();
                                    if (g_resultPersisted) {
                                        std::lock_guard<std::mutex> fileLock(
                                            checkpointFileMutex);
                                        if (!removeCheckpoint())
                                            std::cerr << "Warning: found-key checkpoint "
                                                      << "could not be removed.\n";
                                    }
                                    g_foundPub = pointToCompressedHex(directPoint);
                                    g_foundWIF = P2PKHDecoder::compute_wif(g_foundPriv, true);
                                }
                                break;
                            }
                        }
                        pendingCompared += batchCountLocal;
                        if (pendingCompared >= counterFlushThreshold) {
                            addCompared(pendingCompared);
                            pendingCompared = 0;
                        }
                        localBatch = 0;
                        batchCountLocal = 0;
                    }
                    if (g_found.load()) break;
                }
            if (g_found.load()) break;
            {
            std::lock_guard<std::mutex> stateLock(laneMutexes[size_t(tid)]);
            if (g_fullRandomMode) {
                if (++randomChunkPosition == randomChunkLength) {
                    randomOrdinal = bigNumAdd(randomOrdinal, randomStride);
                    randomActive = selectRandomChunk();
                }
            } else if (useLegacy) {
                PrefixState &state = *currentPrefix;
                if (++state.chunkPosition == state.chunkLength) {
                    state.visitedChunks = bigNumAdd(state.visitedChunks,
                        singleElementVector(1ULL));
                    bool removed = false;
                    if (bigNumCompare(state.visitedChunks, state.chunkCount) >= 0) {
                        g_prefixCompleted.fetch_add(1, std::memory_order_relaxed);
                        activePrefixes.erase(activePrefixes.begin() + activePrefix);
                        removed = true;
                    } else {
                        state.chunkIndex = bigNumAdd(state.chunkIndex, state.chunkStep);
                        if (bigNumCompare(state.chunkIndex, state.chunkCount) >= 0)
                            state.chunkIndex = bigNumSubtract(state.chunkIndex,
                                                              state.chunkCount);
                        state.blockIndex = bigNumMultiply(state.chunkIndex,
                            state.chunkSize);
                        const auto remaining = bigNumSubtract(state.blockCount,
                            state.blockIndex);
                        state.chunkLength = remaining.size() == 1
                            ? std::min(state.chunkSize, remaining[0]) : state.chunkSize;
                        state.chunkPosition = 0;
                    }
                    if (!removed) ++activePrefix;
                    if (!activePrefixes.empty() && activePrefix >= activePrefixes.size()) {
                        activePrefix = 0;
                        g_prefixRestarts.fetch_add(1, std::memory_order_relaxed);
                    }
                    if (activePrefixes.empty()) activePrefix = 0;
                    lane.sweepNextLegacy = false;
                } else {
                    state.blockIndex = bigNumAdd(state.blockIndex,
                                                 singleElementVector(1ULL));
                }
            } else {
                if (++lane.sweepBlockPosition == sweepChunkLength) {
                    if (schedule == 'S' && sharedSmallPrefixes) {
                        const auto index = bigNumSubtract(lane.sweepPrefix,
                            firstPrefix)[0];
                        std::lock_guard<std::mutex> countLock(smallChunkMutex);
                        auto &count = smallChunks[size_t(index)];
                        count = bigNumAdd(count, singleElementVector(1));
                        if (bigNumCompare(count,
                                sweepBounds.chunkCount) == 0)
                            g_prefixCompleted.fetch_add(1,
                                std::memory_order_relaxed);
                    } else {
                        const auto nextRound = bigNumAdd(lane.sweepRound,
                            singleElementVector(1));
                        if (bigNumCompare(nextRound,
                                sweepBounds.chunkCount) == 0)
                            g_prefixCompleted.fetch_add(1,
                                std::memory_order_relaxed);
                    }
                    advanceSweep();
                    sweepLoaded = false;
                    lane.sweepNextLegacy = schedule == 'B' &&
                        !activePrefixes.empty();
                }
            }
            lane.checked = bigNumAdd(lane.checked,
                                     singleElementVector(validCount));
            }
        } // end while !g_found

        if (pendingCompared)
            addCompared(pendingCompared);
    } // end omp parallel

    stopCheckpointWriter.store(true, std::memory_order_relaxed);
    if (checkpointWriter.joinable()) checkpointWriter.join();
    // Stop stats thread
    g_stopStats.store(true);
    if (statsThread.joinable()) statsThread.join();
    if (teamMismatch.load(std::memory_order_relaxed)) {
        if (resumeCheckpoint)
            std::cerr << "Checkpoint requires " << numThreads
                      << " actual threads, but OpenMP provided "
                      << g_actualThreads.load(std::memory_order_relaxed) << ".\n";
        else
            std::cerr << "OpenMP thread count changed during startup; "
                         "search refused to preserve coverage.\n";
        return 1;
    }
    if (!g_found.load() && g_stopSignal) {
        const bool checkpointSaved = saveCheckpointAtomic(captureCheckpoint());
        if (g_stopSignal == SIGINT && !DEBUG_MODE) {
            // The stats thread has restored the normal terminal buffer. Draw
            // its final state there so Ctrl-C leaves the statistics visible.
            const auto checked = comparedSnapshot();
            const double sessionTime = std::max(1e-4,
                std::chrono::duration<double>(
                    std::chrono::high_resolution_clock::now() - mainStart).count());
            const long double totalChecked = bigNumLongDouble(checked);
            const long double sessionChecked = bigNumLongDouble(
                bigNumSubtract(checked, g_sessionStartBN));
            const double speed = double(sessionChecked / sessionTime / 1e6L);
            const long double progress = totalCombosLD > 0
                ? std::min(100.0L, totalChecked / totalCombosLD * 100.0L)
                : 0.0L;
            std::string eta = "estimating";
            if (speed > 0 && totalCombosLD > 0) {
                const long double rate = (long double)speed * 1e6L;
                const long double remaining = std::max(0.0L,
                    totalCombosLD - totalChecked);
                eta = "key ~" + formatEstimatedTime(remaining / (2 * rate)) +
                    " (midpoint if present), full scan " +
                    formatEstimatedTime(remaining / rate);
            }
            std::ostringstream finalScreen;
            finalScreen << "\n";
            displaySummaryBox(finalScreen, comparedText(checked), speed,
                              g_elapsedBase + sessionTime, targetAddress,
                              displayRange,
                              g_prefixRestarts.load(std::memory_order_relaxed),
                              g_prefixCompleted.load(std::memory_order_relaxed),
                              (double)progress, eta, suffixCombosStr,
                              g_actualThreads.load(std::memory_order_relaxed),
                              0ULL, totalCombosStr);
            if (g_showThreadProgress) {
                finalScreen << "\n";
                displayThreadBox(finalScreen,
                    g_actualThreads.load(std::memory_order_relaxed));
            }
            std::cout << finalScreen.str() << std::flush;
        }
        if (!checkpointSaved) {
            std::cerr << "ERROR: could not save checkpoint on exit. "
                      << "The previous checkpoint remains available.\n";
            return 1;
        }
        std::cout << "\nCheckpoint saved to " << g_checkpointFilePath
                  << ".\n" << std::flush;
        return 128 + int(g_stopSignal);
    }
    if (!g_found.load() && g_checkpointError.load(std::memory_order_relaxed)) {
        std::cerr << "ERROR: checkpoint update failed; search stopped.\n";
        return 1;
    }
    if (!g_found.load()) {
        const auto finalState = captureCheckpoint();
        std::vector<uint64_t> completed{0};
        for (const auto &lane : finalState.lanes)
            completed = bigNumAdd(completed, lane.checked);
        if (bigNumCompare(completed, rangeSize) != 0) {
            std::cerr << "ERROR: search ended before covering the whole range; "
                      << "checkpoint retained.\n";
            return 1;
        }
        if (!removeCheckpoint())
            std::cerr << "Warning: completed checkpoint could not be removed.\n";
    } else if (g_resultPersisted && !removeCheckpoint()) {
        std::cerr << "Warning: found-key checkpoint could not be removed.\n";
    }

    if (!g_found.load()) {
        auto tEnd = std::chrono::high_resolution_clock::now();
        double dt = std::chrono::duration<double>(tEnd - mainStart).count();
        std::cerr << "\nNo match found.\n";
        const auto tot = comparedSnapshot();
        double spd = double(bigNumLongDouble(bigNumSubtract(
            tot, g_sessionStartBN)) / std::max(dt, 1e-4) / 1e6L);
        std::cout << "Total Checked : " << comparedText(tot) << "\n"
                  << "Prefixes completed : "
                  << formatWithCommas(g_prefixCompleted.load(std::memory_order_relaxed)) << "\n"
                  << "Elapsed Time  : " << formatElapsedTime(g_elapsedBase + dt) << "\n"
                  << "Speed         : " << std::fixed << std::setprecision(2) << spd << " Mkeys/s\n";
        return 0;
    }

    // Show the result immediately below the final statistics. The private key
    // was saved by the winning thread before reaching this point.
    const auto checkedNow = comparedSnapshot();
    unsigned long long tot = bigNumU64Saturating(checkedNow);
    long double ldPct = g_totalCombosLD > 0.0L
        ? bigNumLongDouble(checkedNow) / g_totalCombosLD * 100.0L : 0.0L;
    displaySummaryBox(std::cout, comparedText(checkedNow), g_finalSpeed, g_finalElapsed,
                      targetAddress, displayRange,
                      g_prefixRestarts.load(std::memory_order_relaxed),
                      g_prefixCompleted.load(std::memory_order_relaxed),
                      (double)ldPct, "key found", suffixCombosStr,
                      g_actualThreads.load(std::memory_order_relaxed),
                      0ULL, totalCombosStr);
    displayFoundBox(targetAddress);
    std::cout << std::flush;

    // Encrypt only after the result is visible; a recovery copy is already on
    // disk when encryption is enabled.
    bool encryptionOk = !g_encryptResult;
    if (g_encryptResult) {
        if (g_mainPersisted && g_resultLockFd >= 0)
            encryptionOk = encryptSystemTxt(g_passphrase);
        if (encryptionOk && !g_recoveryPath.empty()) {
            if (remove(g_recoveryPath.c_str()) != 0 || !syncResultDirectory())
                std::cerr << "Warning: recovery copy remains at "
                          << g_recoveryPath << "\n";
        }
    }
    if (!g_mainPersisted) {
        std::cerr << "ERROR: could not save keyfound.txt. Found Key: "
                  << g_foundPriv << "\n";
        if (!g_recoveryPath.empty())
            std::cerr << "Recovery copy: " << g_recoveryPath << "\n";
    }
    if (g_encryptResult && !encryptionOk)
        std::cerr << "ERROR: encryption incomplete; plaintext/recovery copy retained.\n";

    // Notification follows the saved result and the final on-screen display.
    std::string ip = getPublicIP();
    sendMatchEmail(g_foundPriv, g_foundPub, g_foundWIF,
                   targetAddress, tot, formatElapsedTime(g_finalElapsed),
                   g_finalSpeed, (double)ldPct, ip);

    return g_resultPersisted && g_mainPersisted && encryptionOk ? 0 : 1;
}
