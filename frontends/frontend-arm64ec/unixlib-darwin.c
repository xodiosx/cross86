// Darwin unix library for the ARM64EC frontend under Wine.
//
// Wine maps ARM64EC code (MEM_EXTENDED_PARAMETER_EC_CODE) with MAP_JIT. A
// MAP_JIT page is writable only on a thread that has disabled JIT write
// protection, and Wine's fault handler does not flip such pages, so every
// code heap write must run inside a begin/end pair on the writing thread.
//
// XNU also traps EL0 reads of CTR_EL0, so the cache-line-size query in the
// generic AArch64 cache maintenance sequence cannot run here.

#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/ucontext.h>

typedef int32_t NTSTATUS;
typedef NTSTATUS (*unixlib_entry_t)(void *);

#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BB)

// Write windows can nest; only the outermost pair toggles the thread state.
static __thread unsigned int jit_write_depth;

static NTSTATUS jit_write_begin(void *args)
{
    (void)args;
    if (!pthread_jit_write_protect_supported_np()) return STATUS_NOT_SUPPORTED;
    if (jit_write_depth++ == 0) pthread_jit_write_protect_np(0);
    return STATUS_SUCCESS;
}

static NTSTATUS jit_write_end(void *args)
{
    (void)args;
    if (!pthread_jit_write_protect_supported_np()) return STATUS_NOT_SUPPORTED;
    if (jit_write_depth != 0 && --jit_write_depth == 0) pthread_jit_write_protect_np(1);
    return STATUS_SUCCESS;
}

// Layout must match `SyncInstructionCacheArgs` in src/ntdll.rs.
struct sync_icache_args
{
    uint64_t address;
    uint64_t size;
};

static NTSTATUS sync_icache(void *args)
{
    const struct sync_icache_args *params = args;
    sys_icache_invalidate((void *)(uintptr_t)params->address, (size_t)params->size);
    return STATUS_SUCCESS;
}

// Layout must match `AppleApflgProbeResult` in src/ntdll.rs.
struct apple_apflg_probe_result
{
    uint32_t gates_passed;
    uint32_t active;
    uint32_t pf_bit_is_even;
    uint32_t reserved;
    uint64_t gate1_a;
    uint64_t gate1_b;
    uint64_t gate1_c;
    uint64_t gate4_handler;
    uint64_t gate4_after;
};

// Layout must match `AppleAfpProbeResult` in src/ntdll.rs.
struct apple_afp_probe_result
{
    uint32_t active;
    uint32_t reserved;
    uint64_t fpcr_roundtrip;
    uint64_t fpcr_handler;
    uint64_t fpcr_after;
};

#if defined(__aarch64__)
static volatile sig_atomic_t g_apflg_gate4_fired;
static volatile uint64_t g_apflg_gate4_cpsr;
static volatile sig_atomic_t g_afp_sig_fired;
static volatile uint64_t g_afp_sig_fpcr;

static void afp_sig_handler(int sig, siginfo_t *info, void *uctx)
{
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
    if (uc && uc->uc_mcontext)
    {
        g_afp_sig_fpcr = (uint64_t)uc->uc_mcontext->__ns.__fpcr;
    }
    g_afp_sig_fired = 1;
}

static void apflg_gate4_handler(int sig, siginfo_t *info, void *uctx)
{
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
    if (uc && uc->uc_mcontext)
    {
        g_apflg_gate4_cpsr = (uint64_t)uc->uc_mcontext->__ss.__cpsr;
    }
    g_apflg_gate4_fired = 1;
}

static uint64_t read_nzcv_after_adds(uint32_t a, uint32_t b)
{
    uint64_t nzcv = 0;
    uint32_t tmp = 0;
    __asm__ volatile(
        "msr nzcv, xzr\n"
        "adds %w[tmp], %w[a], %w[b]\n"
        "mrs %[nzcv], nzcv\n"
        : [tmp] "=&r"(tmp), [nzcv] "=&r"(nzcv)
        : [a] "r"(a), [b] "r"(b)
        : "cc");
    return nzcv;
}

static uint64_t read_nzcv_after_subs(uint32_t a, uint32_t b)
{
    uint64_t nzcv = 0;
    uint32_t tmp = 0;
    __asm__ volatile(
        "msr nzcv, xzr\n"
        "subs %w[tmp], %w[a], %w[b]\n"
        "mrs %[nzcv], nzcv\n"
        : [tmp] "=&r"(tmp), [nzcv] "=&r"(nzcv)
        : [a] "r"(a), [b] "r"(b)
        : "cc");
    return nzcv;
}

static uint64_t nzcv_roundtrip(uint64_t value)
{
    uint64_t out = 0;
    __asm__ volatile(
        "msr nzcv, %[val]\n"
        "mrs %[out], nzcv\n"
        : [out] "=&r"(out)
        : [val] "r"(value)
        : "cc");
    return out;
}

static NTSTATUS probe_apple_apflg(void *args)
{
    struct apple_apflg_probe_result *res = (struct apple_apflg_probe_result *)args;
    if (!res) return STATUS_NOT_SUPPORTED;
    memset(res, 0, sizeof(*res));

    // Gate 1: hardware AF (NZCV[27]) & PF (NZCV[26], even=1) computation + polarity.
    uint64_t nzcv_a = read_nzcv_after_adds(0x0f, 0x01); // 0x10: AF=1, PF=0 (odd)
    uint64_t nzcv_b = read_nzcv_after_adds(0x01, 0x02); // 0x03: AF=0, PF=1 (even)
    uint64_t nzcv_c = read_nzcv_after_subs(0x10, 0x01); // 0x0f: AF=1 (borrow), PF=1 (even)
    res->gate1_a = nzcv_a;
    res->gate1_b = nzcv_b;
    res->gate1_c = nzcv_c;

    uint32_t af_a = (uint32_t)((nzcv_a >> 27) & 1);
    uint32_t af_b = (uint32_t)((nzcv_b >> 27) & 1);
    uint32_t af_c = (uint32_t)((nzcv_c >> 27) & 1);
    uint32_t pf_a = (uint32_t)((nzcv_a >> 26) & 1);
    uint32_t pf_b = (uint32_t)((nzcv_b >> 26) & 1);
    uint32_t pf_c = (uint32_t)((nzcv_c >> 26) & 1);
    uint32_t pf_even = (pf_b == 1 && pf_a == 0 && pf_c == 1) ? 1U : 0U;
    res->pf_bit_is_even = pf_even;

    if (af_a == 1 && af_b == 0 && af_c == 1 && pf_even == 1)
    {
        res->gates_passed |= (1U << 0);
    }
    else
    {
        return STATUS_SUCCESS;
    }

    // Gate 2: MSR/MRS NZCV[27:26] write-back retention.
    if ((nzcv_roundtrip(0x0c000000ULL) & 0x0c000000ULL) == 0x0c000000ULL &&
        (nzcv_roundtrip(0x08000000ULL) & 0x0c000000ULL) == 0x08000000ULL &&
        (nzcv_roundtrip(0x04000000ULL) & 0x0c000000ULL) == 0x04000000ULL)
    {
        res->gates_passed |= (1U << 1);
    }
    else
    {
        return STATUS_SUCCESS;
    }

    // Gate 3: verify FEAT_FlagM & FEAT_FlagM2 via sysctl before executing instructions,
    // then empirically profile ANDS, SETF8, SETF16, RMIF, CFINV, AXFLAG.
    int feat_flagm = 0, feat_flagm2 = 0;
    size_t sz = sizeof(feat_flagm);
    if (sysctlbyname("hw.optional.arm.FEAT_FlagM", &feat_flagm, &sz, NULL, 0) != 0 || !feat_flagm)
    {
        return STATUS_SUCCESS;
    }
    sz = sizeof(feat_flagm2);
    if (sysctlbyname("hw.optional.arm.FEAT_FlagM2", &feat_flagm2, &sz, NULL, 0) != 0 || !feat_flagm2)
    {
        return STATUS_SUCCESS;
    }
    uint64_t g3_ands = 0, g3_setf8 = 0, g3_setf16 = 0, g3_rmif = 0, g3_cfinv = 0;
    uint64_t g3_ax_ord = 0, g3_ax_nan = 0;
    uint32_t tmp = 0;
    uint32_t v_0f = 0x0f, v_03 = 0x03, v_0103 = 0x0103;
    uint64_t m_af = 0x08000000ULL, m_both = 0x0c000000ULL;
    uint64_t m_ord = 0x60000000ULL, m_nan = 0x30000000ULL;

    __asm__ volatile(
        "ands %w[tmp], %w[a], %w[b]\n"
        "mrs %[out], nzcv\n"
        : [tmp] "=&r"(tmp), [out] "=&r"(g3_ands)
        : [a] "r"(v_0f), [b] "r"(v_03)
        : "cc");
    __asm__ volatile(
        "msr nzcv, %[init]\n"
        "setf8 %w[val]\n"
        "mrs %[out], nzcv\n"
        : [out] "=&r"(g3_setf8)
        : [init] "r"(m_af), [val] "r"(v_03)
        : "cc");
    __asm__ volatile(
        "msr nzcv, %[init]\n"
        "setf16 %w[val]\n"
        "mrs %[out], nzcv\n"
        : [out] "=&r"(g3_setf16)
        : [init] "r"(m_af), [val] "r"(v_0103)
        : "cc");
    __asm__ volatile(
        "msr nzcv, %[init]\n"
        "rmif xzr, #0, #0xf\n"
        "mrs %[out], nzcv\n"
        : [out] "=&r"(g3_rmif)
        : [init] "r"(m_both)
        : "cc");
    __asm__ volatile(
        "msr nzcv, %[init]\n"
        "cfinv\n"
        "mrs %[out], nzcv\n"
        : [out] "=&r"(g3_cfinv)
        : [init] "r"(m_both)
        : "cc");
    __asm__ volatile(
        "msr nzcv, %[init]\n"
        "axflag\n"
        "mrs %[out], nzcv\n"
        : [out] "=&r"(g3_ax_ord)
        : [init] "r"(m_ord)
        : "cc");
    __asm__ volatile(
        "msr nzcv, %[init]\n"
        "axflag\n"
        "mrs %[out], nzcv\n"
        : [out] "=&r"(g3_ax_nan)
        : [init] "r"(m_nan)
        : "cc");

    if ((g3_ands & 0x0c000000ULL) == 0x04000000ULL &&
        (g3_setf8 & 0x0c000000ULL) == 0x0c000000ULL &&
        (g3_setf16 & 0x0c000000ULL) == 0x0c000000ULL &&
        (g3_rmif & 0x0c000000ULL) == 0x0c000000ULL &&
        (g3_cfinv & 0x0c000000ULL) == 0x0c000000ULL &&
        (g3_ax_ord & 0x0c000000ULL) == 0x00000000ULL &&
        (g3_ax_nan & 0x0c000000ULL) == 0x04000000ULL)
    {
        res->gates_passed |= (1U << 2);
    }
    else
    {
        return STATUS_SUCCESS;
    }

    // Gate 4: cross-signal SPSR_EL1[27:26] preservation using SIGURG (unused by Wine).
    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = apflg_gate4_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);

    sigset_t unblock, old_mask;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGURG);

    g_apflg_gate4_fired = 0;
    g_apflg_gate4_cpsr = 0;

    if (sigaction(SIGURG, &sa, &old_sa) == 0)
    {
        pthread_sigmask(SIG_UNBLOCK, &unblock, &old_mask);
        uint64_t self_port = (uint64_t)pthread_mach_thread_np(pthread_self());
        register uint64_t x0 __asm__("x0") = self_port;
        register uint64_t x1 __asm__("x1") = (uint64_t)SIGURG;
        register uint64_t x16 __asm__("x16") = (uint64_t)SYS___pthread_kill;
        uint64_t after = 0;
        __asm__ volatile(
            "movz x9, #0x0c00, lsl #16\n"
            "msr nzcv, x9\n"
            "svc #0x80\n"
            "mrs %[after], nzcv\n"
            : [after] "=&r"(after), "+r"(x0), "+r"(x1), "+r"(x16)
            :
            : "x9", "cc", "memory");
        pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
        sigaction(SIGURG, &old_sa, NULL);

        res->gate4_handler = g_apflg_gate4_cpsr;
        res->gate4_after = after;

        if (g_apflg_gate4_fired == 1 &&
            (g_apflg_gate4_cpsr & 0x0c000000ULL) == 0x0c000000ULL &&
            (after & 0x0c000000ULL) == 0x0c000000ULL)
        {
            res->gates_passed |= (1U << 3);
            res->active = 1;
        }
    }

    return STATUS_SUCCESS;
}

static NTSTATUS probe_apple_afp(void *args)
{
    struct apple_afp_probe_result *res = (struct apple_afp_probe_result *)args;
    if (!res) return STATUS_NOT_SUPPORTED;
    memset(res, 0, sizeof(*res));

    int feat_afp = 0;
    size_t sz = sizeof(feat_afp);
    if (sysctlbyname("hw.optional.arm.FEAT_AFP", &feat_afp, &sz, NULL, 0) != 0 || !feat_afp)
    {
        return STATUS_SUCCESS;
    }

    uint64_t orig_fpcr = 0;
    uint64_t roundtrip = 0;
    __asm__ volatile("mrs %[v], fpcr" : [v] "=r"(orig_fpcr));
    uint64_t test_fpcr = orig_fpcr | 0x7ULL; // FIZ (0) | AH (1) | NEP (2)
    __asm__ volatile(
        "msr fpcr, %[v]\n"
        "mrs %[out], fpcr\n"
        : [out] "=&r"(roundtrip)
        : [v] "r"(test_fpcr));
    res->fpcr_roundtrip = roundtrip;
    if ((roundtrip & 0x7ULL) != 0x7ULL)
    {
        __asm__ volatile("msr fpcr, %[v]" :: [v] "r"(orig_fpcr));
        return STATUS_SUCCESS;
    }

    // Verify XNU preserves FPCR[2:0] (FIZ|AH|NEP) across signal delivery/return.
    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = afp_sig_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);

    sigset_t unblock, old_mask;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGURG);

    g_afp_sig_fired = 0;
    g_afp_sig_fpcr = 0;

    if (sigaction(SIGURG, &sa, &old_sa) == 0)
    {
        pthread_sigmask(SIG_UNBLOCK, &unblock, &old_mask);
        uint64_t self_port = (uint64_t)pthread_mach_thread_np(pthread_self());
        register uint64_t x0 __asm__("x0") = self_port;
        register uint64_t x1 __asm__("x1") = (uint64_t)SIGURG;
        register uint64_t x16 __asm__("x16") = (uint64_t)SYS___pthread_kill;
        uint64_t after = 0;
        __asm__ volatile(
            "msr fpcr, %[val]\n"
            "svc #0x80\n"
            "mrs %[after], fpcr\n"
            : [after] "=&r"(after), "+r"(x0), "+r"(x1), "+r"(x16)
            : [val] "r"(test_fpcr)
            : "memory");
        __asm__ volatile("msr fpcr, %[v]" :: [v] "r"(orig_fpcr));
        pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
        sigaction(SIGURG, &old_sa, NULL);

        res->fpcr_handler = g_afp_sig_fpcr;
        res->fpcr_after = after;

        if (g_afp_sig_fired == 1 &&
            (g_afp_sig_fpcr & 0x7ULL) == 0x7ULL &&
            (after & 0x7ULL) == 0x7ULL)
        {
            res->active = 1;
        }
    }
    else
    {
        __asm__ volatile("msr fpcr, %[v]" :: [v] "r"(orig_fpcr));
    }

    return STATUS_SUCCESS;
}
#else
static NTSTATUS probe_apple_apflg(void *args)
{
    (void)args;
    return STATUS_NOT_SUPPORTED;
}

static NTSTATUS probe_apple_afp(void *args)
{
    (void)args;
    return STATUS_NOT_SUPPORTED;
}
#endif

// Order must match UNIX_CALL_* in src/ntdll.rs.
__attribute__((visibility("default"), used))
const unixlib_entry_t __wine_unix_call_funcs[] = {
    jit_write_begin,
    jit_write_end,
    sync_icache,
    probe_apple_apflg,
    probe_apple_afp,
};
