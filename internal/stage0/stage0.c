// malasada stage0 loader
//
// This is a small freestanding ELF runner used as "shellcode". It expects the
// output format produced by the malasada CLI:
//   [stage0 .text blob (this file)] [msda header] [ELF payload bytes]
//
// At runtime it:
//  1) maps the embedded ELF payload into memory
//  2) maps the system dynamic loader (ld-linux) from disk
//  3) builds a new initial stack + auxv
//  4) jumps to the dynamic loader entrypoint with the new stack
//
// It intentionally avoids memfd.

#include <stddef.h>
#include <stdint.h>

// -----------------------------
// Minimal Linux constants/types
// -----------------------------

#define EI_NIDENT 16

// ELF constants (subset)
#define ELFMAG0 0x7f
#define ELFMAG1 'E'
#define ELFMAG2 'L'
#define ELFMAG3 'F'

#define ELFCLASS32 1
#define ELFCLASS64 2
#define ELFDATA2LSB 1

#define ET_DYN 3

#define PT_NULL 0
#define PT_LOAD 1
#define PT_DYNAMIC 2
#define PT_INTERP 3

#define PF_X 0x1
#define PF_W 0x2
#define PF_R 0x4

// auxv tags (subset)
#define AT_NULL 0
#define AT_PHDR 3
#define AT_PHENT 4
#define AT_PHNUM 5
#define AT_PAGESZ 6
#define AT_BASE 7
#define AT_ENTRY 9
#define AT_SECURE 23
#define AT_SYSINFO_EHDR 33

// openat(2)
#define AT_FDCWD -100

// mmap(2)
#define PROT_READ  0x1
#define PROT_WRITE 0x2
#define PROT_EXEC  0x4
#define PROT_NONE  0x0

#define MAP_PRIVATE   0x02
#define MAP_FIXED     0x10
#define MAP_ANONYMOUS 0x20
#define MAP_GROWSDOWN 0x0100

// lseek(2)
#define SEEK_SET 0
#define SEEK_END 2

// fcntl(2)
#define O_RDONLY 0

// Hardcode the page size to keep stage0 small.
#define PAGE_SIZE 0x1000u

static inline int is_syscall_err_ptr(const void *p);

#if defined(__i386__) || defined(__arm__)
typedef uint32_t Elf_Addr;
typedef uint32_t Elf_Off;
typedef uint16_t Elf_Half;
typedef uint32_t Elf_Word;

typedef struct {
  unsigned char e_ident[EI_NIDENT];
  Elf_Half e_type;
  Elf_Half e_machine;
  Elf_Word e_version;
  Elf_Addr e_entry;
  Elf_Off e_phoff;
  Elf_Off e_shoff;
  Elf_Word e_flags;
  Elf_Half e_ehsize;
  Elf_Half e_phentsize;
  Elf_Half e_phnum;
  Elf_Half e_shentsize;
  Elf_Half e_shnum;
  Elf_Half e_shstrndx;
} Elf_Ehdr;

typedef struct {
  Elf_Word p_type;
  Elf_Off p_offset;
  Elf_Addr p_vaddr;
  Elf_Addr p_paddr;
  Elf_Word p_filesz;
  Elf_Word p_memsz;
  Elf_Word p_flags;
  Elf_Word p_align;
} Elf_Phdr;

#define ELFCLASS_NATIVE ELFCLASS32

#else

typedef uint64_t Elf_Addr;
typedef uint64_t Elf_Off;
typedef uint16_t Elf_Half;
typedef uint32_t Elf_Word;
typedef uint64_t Elf_Xword;

typedef struct {
  unsigned char e_ident[EI_NIDENT];
  Elf_Half e_type;
  Elf_Half e_machine;
  Elf_Word e_version;
  Elf_Addr e_entry;
  Elf_Off e_phoff;
  Elf_Off e_shoff;
  Elf_Word e_flags;
  Elf_Half e_ehsize;
  Elf_Half e_phentsize;
  Elf_Half e_phnum;
  Elf_Half e_shentsize;
  Elf_Half e_shnum;
  Elf_Half e_shstrndx;
} Elf_Ehdr;

typedef struct {
  Elf_Word p_type;
  Elf_Word p_flags;
  Elf_Off p_offset;
  Elf_Addr p_vaddr;
  Elf_Addr p_paddr;
  Elf_Xword p_filesz;
  Elf_Xword p_memsz;
  Elf_Xword p_align;
} Elf_Phdr;

#define ELFCLASS_NATIVE ELFCLASS64

#endif

// -----------------------------
// arch-specific syscall glue
// -----------------------------

#if defined(__x86_64__)
#define MSDA_ARCH_ID 1u

static inline long sys_call6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
  long ret;
  register long r10 __asm__("r10") = a4;
  register long r8 __asm__("r8") = a5;
  register long r9 __asm__("r9") = a6;
  __asm__ volatile(
      "syscall"
      : "=a"(ret)
      : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
      : "rcx", "r11", "memory");
  return ret;
}

static inline long sys_call4(long n, long a1, long a2, long a3, long a4) {
  return sys_call6(n, a1, a2, a3, a4, 0, 0);
}

static inline long sys_call3(long n, long a1, long a2, long a3) {
  return sys_call6(n, a1, a2, a3, 0, 0, 0);
}

static inline long sys_call2(long n, long a1, long a2) { return sys_call6(n, a1, a2, 0, 0, 0, 0); }
static inline long sys_call1(long n, long a1) { return sys_call6(n, a1, 0, 0, 0, 0, 0); }

// syscall numbers (x86_64)
#define __NR_read       0
#define __NR_write      1
#define __NR_close      3
#define __NR_lseek      8
#define __NR_mmap       9
#define __NR_mprotect   10
#define __NR_munmap     11
#define __NR_mincore    27
#define __NR_openat     257
#define __NR_exit_group 231

static inline void *sys_mmap(void *addr, size_t len, int prot, int flags, int fd, uint64_t off) {
  return (void *)sys_call6(__NR_mmap, (long)addr, (long)len, prot, flags, fd, (long)off);
}

static inline long sys_mprotect(void *addr, size_t len, int prot) {
  return sys_call3(__NR_mprotect, (long)addr, (long)len, prot);
}

static inline long sys_munmap(void *addr, size_t len) { return sys_call2(__NR_munmap, (long)addr, (long)len); }

static inline long sys_mincore(void *addr, size_t len, unsigned char *vec) {
  return sys_call3(__NR_mincore, (long)addr, (long)len, (long)vec);
}

static inline long sys_openat(int dirfd, const char *path, int flags, int mode) {
  return sys_call4(__NR_openat, (long)dirfd, (long)path, flags, mode);
}

static inline long sys_read(int fd, void *buf, size_t len) { return sys_call3(__NR_read, fd, (long)buf, (long)len); }
static inline long sys_write(int fd, const void *buf, size_t len) { return sys_call3(__NR_write, fd, (long)buf, (long)len); }
static inline long sys_close(int fd) { return sys_call1(__NR_close, fd); }
static inline long sys_lseek(int fd, long off, int whence) { return sys_call3(__NR_lseek, fd, off, whence); }

__attribute__((noreturn)) static inline void sys_exit_group(int code) {
  (void)sys_call1(__NR_exit_group, code);
  for (;;) {
  }
}

static inline void jump_with_stack(uintptr_t dest, uintptr_t *new_stack) {
  __asm__ volatile(
      "movq %[stack], %%rsp\n"
      "movq %[stack], %%rdi\n"
      "xor %%rdx, %%rdx\n"
      "jmp *%[entry]\n"
      :
      : [stack] "r"(new_stack), [entry] "r"(dest)
      : "rdi", "rdx", "memory");
}

#elif defined(__i386__)
#define MSDA_ARCH_ID 3u

static inline long sys_call1(long n, long a1) {
  long ret;
  __asm__ volatile("int $0x80" : "=a"(ret) : "a"(n), "b"(a1) : "cc", "memory");
  return ret;
}

static inline long sys_call2(long n, long a1, long a2) {
  long ret;
  __asm__ volatile("int $0x80" : "=a"(ret) : "a"(n), "b"(a1), "c"(a2) : "cc", "memory");
  return ret;
}

static inline long sys_call3(long n, long a1, long a2, long a3) {
  long ret;
  __asm__ volatile("int $0x80" : "=a"(ret) : "a"(n), "b"(a1), "c"(a2), "d"(a3) : "cc", "memory");
  return ret;
}

static inline long sys_call4(long n, long a1, long a2, long a3, long a4) {
  long ret;
  __asm__ volatile("int $0x80" : "=a"(ret) : "a"(n), "b"(a1), "c"(a2), "d"(a3), "S"(a4) : "cc", "memory");
  return ret;
}

// syscall numbers (i386)
#define __NR_read       3
#define __NR_write      4
#define __NR_close      6
#define __NR_lseek      19
#define __NR_mmap       90
#define __NR_mprotect   125
#define __NR_munmap     91
#define __NR_mincore    218
#define __NR_openat     295
#define __NR_exit_group 252

struct mmap_arg_struct {
  unsigned long addr;
  unsigned long len;
  unsigned long prot;
  unsigned long flags;
  unsigned long fd;
  unsigned long offset;
};

static inline void *sys_mmap(void *addr, size_t len, int prot, int flags, int fd, uint64_t off) {
  // i386 __NR_mmap takes a pointer to mmap_arg_struct.
  if (off > 0xffffffffull) {
    return (void *)(long)-22; // -EINVAL
  }
  struct mmap_arg_struct args = {
      .addr = (unsigned long)addr,
      .len = (unsigned long)len,
      .prot = (unsigned long)prot,
      .flags = (unsigned long)flags,
      .fd = (unsigned long)fd,
      .offset = (unsigned long)off,
  };
  return (void *)sys_call1(__NR_mmap, (long)&args);
}

static inline long sys_mprotect(void *addr, size_t len, int prot) { return sys_call3(__NR_mprotect, (long)addr, (long)len, prot); }
static inline long sys_munmap(void *addr, size_t len) { return sys_call2(__NR_munmap, (long)addr, (long)len); }
static inline long sys_mincore(void *addr, size_t len, unsigned char *vec) {
  return sys_call3(__NR_mincore, (long)addr, (long)len, (long)vec);
}

static inline long sys_openat(int dirfd, const char *path, int flags, int mode) {
  return sys_call4(__NR_openat, (long)dirfd, (long)path, flags, mode);
}
static inline long sys_read(int fd, void *buf, size_t len) { return sys_call3(__NR_read, fd, (long)buf, (long)len); }
static inline long sys_write(int fd, const void *buf, size_t len) { return sys_call3(__NR_write, fd, (long)buf, (long)len); }
static inline long sys_close(int fd) { return sys_call1(__NR_close, fd); }
static inline long sys_lseek(int fd, long off, int whence) { return sys_call3(__NR_lseek, fd, off, whence); }

__attribute__((noreturn)) static inline void sys_exit_group(int code) {
  (void)sys_call1(__NR_exit_group, code);
  for (;;) {
  }
}

static inline void jump_with_stack(uintptr_t dest, uintptr_t *new_stack) {
  __asm__ volatile(
      "movl %[stack], %%esp\n"
      "xorl %%edx, %%edx\n"
      "jmp *%[entry]\n"
      :
      : [stack] "r"(new_stack), [entry] "r"(dest)
      : "edx", "memory");
}

#elif defined(__arm__)
#define MSDA_ARCH_ID 4u

static inline long sys_call1(long n, long a1) {
  register long r7 __asm__("r7") = n;
  register long r0 __asm__("r0") = a1;
  __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7) : "memory");
  return r0;
}

static inline long sys_call2(long n, long a1, long a2) {
  register long r7 __asm__("r7") = n;
  register long r0 __asm__("r0") = a1;
  register long r1 __asm__("r1") = a2;
  __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7), "r"(r1) : "memory");
  return r0;
}

static inline long sys_call3(long n, long a1, long a2, long a3) {
  register long r7 __asm__("r7") = n;
  register long r0 __asm__("r0") = a1;
  register long r1 __asm__("r1") = a2;
  register long r2 __asm__("r2") = a3;
  __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2) : "memory");
  return r0;
}

static inline long sys_call4(long n, long a1, long a2, long a3, long a4) {
  register long r7 __asm__("r7") = n;
  register long r0 __asm__("r0") = a1;
  register long r1 __asm__("r1") = a2;
  register long r2 __asm__("r2") = a3;
  register long r3 __asm__("r3") = a4;
  __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3) : "memory");
  return r0;
}

static inline long sys_call6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
  register long r7 __asm__("r7") = n;
  register long r0 __asm__("r0") = a1;
  register long r1 __asm__("r1") = a2;
  register long r2 __asm__("r2") = a3;
  register long r3 __asm__("r3") = a4;
  register long r4 __asm__("r4") = a5;
  register long r5 __asm__("r5") = a6;
  __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5) : "memory");
  return r0;
}

// syscall numbers (arm EABI)
#define __NR_read       3
#define __NR_write      4
#define __NR_close      6
#define __NR_lseek      19
#define __NR_mprotect   125
#define __NR_munmap     91
#define __NR_mincore    219
#define __NR_openat     322
#define __NR_exit_group 248

// ARM uses __NR_mmap2 (192) which takes a page-offset, not a byte offset.
#define __NR_mmap2 192

static inline void *sys_mmap(void *addr, size_t len, int prot, int flags, int fd, uint64_t off) {
  if (off & (PAGE_SIZE - 1)) {
    return (void *)(long)-22; // -EINVAL: offset must be page-aligned
  }
  unsigned long pgoff = (unsigned long)(off / PAGE_SIZE);
  return (void *)sys_call6(__NR_mmap2, (long)addr, (long)len, prot, flags, fd, (long)pgoff);
}

static inline long sys_mprotect(void *addr, size_t len, int prot) { return sys_call3(__NR_mprotect, (long)addr, (long)len, prot); }
static inline long sys_munmap(void *addr, size_t len) { return sys_call2(__NR_munmap, (long)addr, (long)len); }
static inline long sys_mincore(void *addr, size_t len, unsigned char *vec) {
  return sys_call3(__NR_mincore, (long)addr, (long)len, (long)vec);
}
static inline long sys_openat(int dirfd, const char *path, int flags, int mode) {
  return sys_call4(__NR_openat, (long)dirfd, (long)path, flags, mode);
}
static inline long sys_read(int fd, void *buf, size_t len) { return sys_call3(__NR_read, fd, (long)buf, (long)len); }
static inline long sys_write(int fd, const void *buf, size_t len) { return sys_call3(__NR_write, fd, (long)buf, (long)len); }
static inline long sys_close(int fd) { return sys_call1(__NR_close, fd); }
static inline long sys_lseek(int fd, long off, int whence) { return sys_call3(__NR_lseek, fd, off, whence); }

__attribute__((noreturn)) static inline void sys_exit_group(int code) {
  (void)sys_call1(__NR_exit_group, code);
  for (;;) {
  }
}

static inline void jump_with_stack(uintptr_t dest, uintptr_t *new_stack) {
  __asm__ volatile(
      "mov sp, %[stack]\n"
      "mov r0, #0\n"
      "bx %[entry]\n"
      :
      : [stack] "r"(new_stack), [entry] "r"(dest)
      : "r0", "memory");
}

static inline void clear_cache(void *start, void *end) {
  register long r0 __asm__("r0") = (long)start;
  register long r1 __asm__("r1") = (long)end;
  register long r2 __asm__("r2") = 0;
  register long r7 __asm__("r7") = 0xf0002; // __ARM_NR_cacheflush
  __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
}

#elif defined(__aarch64__)
#define MSDA_ARCH_ID 2u

static inline long sys_call6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0") = a1;
  register long x1 __asm__("x1") = a2;
  register long x2 __asm__("x2") = a3;
  register long x3 __asm__("x3") = a4;
  register long x4 __asm__("x4") = a5;
  register long x5 __asm__("x5") = a6;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
  return x0;
}

static inline long sys_call4(long n, long a1, long a2, long a3, long a4) {
  return sys_call6(n, a1, a2, a3, a4, 0, 0);
}

static inline long sys_call3(long n, long a1, long a2, long a3) { return sys_call6(n, a1, a2, a3, 0, 0, 0); }
static inline long sys_call2(long n, long a1, long a2) { return sys_call6(n, a1, a2, 0, 0, 0, 0); }
static inline long sys_call1(long n, long a1) { return sys_call6(n, a1, 0, 0, 0, 0, 0); }

// syscall numbers (aarch64)
#define __NR_read       63
#define __NR_write      64
#define __NR_close      57
#define __NR_lseek      62
#define __NR_mmap       222
#define __NR_mprotect   226
#define __NR_munmap     215
#define __NR_mincore    232
#define __NR_openat     56
#define __NR_exit_group 94

static inline void *sys_mmap(void *addr, size_t len, int prot, int flags, int fd, uint64_t off) {
  return (void *)sys_call6(__NR_mmap, (long)addr, (long)len, prot, flags, fd, (long)off);
}
static inline long sys_mprotect(void *addr, size_t len, int prot) { return sys_call3(__NR_mprotect, (long)addr, (long)len, prot); }
static inline long sys_munmap(void *addr, size_t len) { return sys_call2(__NR_munmap, (long)addr, (long)len); }
static inline long sys_mincore(void *addr, size_t len, unsigned char *vec) {
  return sys_call3(__NR_mincore, (long)addr, (long)len, (long)vec);
}

static inline long sys_openat(int dirfd, const char *path, int flags, int mode) {
  return sys_call4(__NR_openat, (long)dirfd, (long)path, flags, mode);
}
static inline long sys_read(int fd, void *buf, size_t len) { return sys_call3(__NR_read, fd, (long)buf, (long)len); }
static inline long sys_write(int fd, const void *buf, size_t len) { return sys_call3(__NR_write, fd, (long)buf, (long)len); }
static inline long sys_close(int fd) { return sys_call1(__NR_close, fd); }
static inline long sys_lseek(int fd, long off, int whence) { return sys_call3(__NR_lseek, fd, off, whence); }

__attribute__((noreturn)) static inline void sys_exit_group(int code) {
  (void)sys_call1(__NR_exit_group, code);
  for (;;) {
  }
}

static inline void jump_with_stack(uintptr_t dest, uintptr_t *new_stack) {
  __asm__ volatile(
      "mov sp, %[stack]\n"
      "mov x0, %[stack]\n"
      "br %[entry]\n"
      :
      : [stack] "r"(new_stack), [entry] "r"(dest)
      : "x0", "memory");
}

static inline void clear_cache(void *start, void *end) {
  // Flush both I-cache and D-cache for the range, like compiler-rt's
  // __clear_cache, but without pulling in compiler-rt (nostdlib build).
  // The blob may be mapped at any alignment (shellcode encoders pre-pend
  // decoder stubs), so round down to a cacheline: some cores/hypervisors
  // fault with SIGBUS on misaligned dc cvau/ic ivau.
  uintptr_t lo = (uintptr_t)start & ~63ull;
  uintptr_t hi = (uintptr_t)end;
  for (uintptr_t p = lo; p < hi; p += 64) {
    __asm__ volatile("dc cvau, %0" ::"r"(p) : "memory");
  }
  __asm__ volatile("dsb ish" ::: "memory");
  for (uintptr_t p = lo; p < hi; p += 64) {
    __asm__ volatile("ic ivau, %0" ::"r"(p) : "memory");
  }
  __asm__ volatile("dsb ish\n"
                   "isb\n" ::: "memory");
}

#else
#error "Unsupported architecture (stage0 supports linux amd64, arm64, arm, and 386 only)"
#endif

// -----------------------------
// Tiny debug print helper
// -----------------------------

#if defined(MALASADA_STAGE0_DEBUG)
static inline size_t cstrlen(const char *s) {
  size_t n = 0;
  while (s[n]) n++;
  return n;
}

static inline void dbg(const char *s) {
  (void)sys_write(2, s, cstrlen(s));
}

#define DBG(msg) dbg(msg)
#else
#define DBG(msg) ((void)0)
#endif

// -----------------------------
// Embedded constants (.text)
// -----------------------------

static inline void keep_ptr(const volatile void *p) { __asm__ volatile("" ::"r"(p)); }

#if defined(__x86_64__)
__attribute__((section(".text"), aligned(1))) static const char path_ld_linux[] = "/lib64/ld-linux-x86-64.so.2";
__attribute__((section(".text"), aligned(1))) static const char path_ld_linux_alt[] = "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
#elif defined(__aarch64__)
__attribute__((section(".text"), aligned(1))) static const char path_ld_linux[] = "/lib/ld-linux-aarch64.so.1";
__attribute__((section(".text"), aligned(1))) static const char path_ld_linux_alt[] = "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1";
#elif defined(__i386__)
__attribute__((section(".text"), aligned(1))) static const char path_ld_linux[] = "/lib/ld-linux.so.2";
__attribute__((section(".text"), aligned(1))) static const char path_ld_linux_alt[] = "/lib/i386-linux-gnu/ld-linux.so.2";
#elif defined(__arm__)
__attribute__((section(".text"), aligned(1))) static const char path_ld_linux[] = "/lib/ld-linux-armhf.so.3";
__attribute__((section(".text"), aligned(1))) static const char path_ld_linux_alt[] = "/lib/arm-linux-gnueabihf/ld-linux-armhf.so.3";
#endif

// -----------------------------
// MSDA header (must be last)
// -----------------------------

struct msda_header {
  char magic[8]; // "MALASADA"
  uint32_t version;
  uint32_t arch;
  uint64_t payload_len; // patched by the Go CLI
};

// Place in its own input section so the linker script can force it last.
//
// NOTE: This header is patched by the Go CLI before execution, so it must not
// be treated as a compile-time constant. Marking it volatile prevents the
// compiler from constant-folding checks like `payload_len == 0` (which would
// otherwise dead-code-eliminate the actual loader).
__attribute__((section(".msda"), used, aligned(1))) static volatile struct msda_header g_msda = {
    .magic = {'M', 'A', 'L', 'A', 'S', 'A', 'D', 'A'},
    .version = 1,
    .arch = MSDA_ARCH_ID,
    .payload_len = 0,
};

// -----------------------------
// Optional aPLib depacker (AP32 safe header)
// -----------------------------

#define AP32_SAFE_TAG0 'A'
#define AP32_SAFE_TAG1 'P'
#define AP32_SAFE_TAG2 '3'
#define AP32_SAFE_TAG3 '2'
#define AP32_SAFE_HEADER_SIZE 24u

#ifndef APLIB_ERROR
#define APLIB_ERROR ((unsigned int)(-1))
#endif

static inline uint32_t u32le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline int is_ap32_safe(const uint8_t *p, uint64_t n) {
  if (n < 4) return 0;
  return p[0] == AP32_SAFE_TAG0 && p[1] == AP32_SAFE_TAG1 && p[2] == AP32_SAFE_TAG2 && p[3] == AP32_SAFE_TAG3;
}

/* aPLib "safe" depacker (bounds-checked), adapted from Joergen Ibsen's depacks.c. */
struct APDSSTATE {
  const unsigned char *source;
  unsigned int srclen;
  unsigned char *destination;
  unsigned int dstlen;
  unsigned int tag;
  unsigned int bitcount;
};

static int aP_getbit_safe(struct APDSSTATE *ud, unsigned int *result) {
  unsigned int bit;
  if (!ud->bitcount--) {
    if (!ud->srclen--) {
      return 0;
    }
    ud->tag = *ud->source++;
    ud->bitcount = 7;
  }
  bit = (ud->tag >> 7) & 0x01;
  ud->tag <<= 1;
  *result = bit;
  return 1;
}

static int aP_getgamma_safe(struct APDSSTATE *ud, unsigned int *result) {
  unsigned int bit;
  unsigned int v = 1;
  do {
    if (!aP_getbit_safe(ud, &bit)) {
      return 0;
    }
    if (v & 0x80000000) {
      return 0;
    }
    v = (v << 1) + bit;
    if (!aP_getbit_safe(ud, &bit)) {
      return 0;
    }
  } while (bit);
  *result = v;
  return 1;
}

static unsigned int aP_depack_safe(const void *source, unsigned int srclen, void *destination, unsigned int dstlen) {
  struct APDSSTATE ud;
  unsigned int offs, len, R0, LWM, bit;
  int done;
  int i;

  if (!source || !destination) {
    return APLIB_ERROR;
  }

  ud.source = (const unsigned char *)source;
  ud.srclen = srclen;
  ud.destination = (unsigned char *)destination;
  ud.dstlen = dstlen;
  ud.bitcount = 0;

  R0 = (unsigned int)-1;
  LWM = 0;
  done = 0;

  if (!ud.srclen-- || !ud.dstlen--) {
    return APLIB_ERROR;
  }
  *ud.destination++ = *ud.source++;

  while (!done) {
    if (!aP_getbit_safe(&ud, &bit)) {
      return APLIB_ERROR;
    }

    if (bit) {
      if (!aP_getbit_safe(&ud, &bit)) {
        return APLIB_ERROR;
      }

      if (bit) {
        if (!aP_getbit_safe(&ud, &bit)) {
          return APLIB_ERROR;
        }

        if (bit) {
          offs = 0;

          for (i = 4; i; i--) {
            if (!aP_getbit_safe(&ud, &bit)) {
              return APLIB_ERROR;
            }
            offs = (offs << 1) + bit;
          }

          if (offs) {
            if (offs > (dstlen - ud.dstlen)) {
              return APLIB_ERROR;
            }

            if (!ud.dstlen--) {
              return APLIB_ERROR;
            }

            *ud.destination = *(ud.destination - offs);
            ud.destination++;
          } else {
            if (!ud.dstlen--) {
              return APLIB_ERROR;
            }

            *ud.destination++ = 0x00;
          }

          LWM = 0;
        } else {
          if (!ud.srclen--) {
            return APLIB_ERROR;
          }

          offs = *ud.source++;

          len = 2 + (offs & 0x0001);

          offs >>= 1;

          if (offs) {
            if (offs > (dstlen - ud.dstlen)) {
              return APLIB_ERROR;
            }

            if (len > ud.dstlen) {
              return APLIB_ERROR;
            }

            ud.dstlen -= len;

            for (; len; len--) {
              *ud.destination = *(ud.destination - offs);
              ud.destination++;
            }
          } else {
            done = 1;
          }

          R0 = offs;
          LWM = 1;
        }
      } else {
        if (!aP_getgamma_safe(&ud, &offs)) {
          return APLIB_ERROR;
        }

        if ((LWM == 0) && (offs == 2)) {
          offs = R0;

          if (!aP_getgamma_safe(&ud, &len)) {
            return APLIB_ERROR;
          }

          if (offs > (dstlen - ud.dstlen)) {
            return APLIB_ERROR;
          }

          if (len > ud.dstlen) {
            return APLIB_ERROR;
          }

          ud.dstlen -= len;

          for (; len; len--) {
            *ud.destination = *(ud.destination - offs);
            ud.destination++;
          }
        } else {
          if (LWM == 0) {
            offs -= 3;
          } else {
            offs -= 2;
          }

          if (offs > 0x00fffffe) {
            return APLIB_ERROR;
          }

          if (!ud.srclen--) {
            return APLIB_ERROR;
          }

          offs <<= 8;
          offs += *ud.source++;

          if (!aP_getgamma_safe(&ud, &len)) {
            return APLIB_ERROR;
          }

          if (offs >= 32000) {
            len++;
          }
          if (offs >= 1280) {
            len++;
          }
          if (offs < 128) {
            len += 2;
          }

          if (offs > (dstlen - ud.dstlen)) {
            return APLIB_ERROR;
          }

          if (len > ud.dstlen) {
            return APLIB_ERROR;
          }

          ud.dstlen -= len;

          for (; len; len--) {
            *ud.destination = *(ud.destination - offs);
            ud.destination++;
          }

          R0 = offs;
        }

        LWM = 1;
      }
    } else {
      if (!ud.srclen-- || !ud.dstlen--) {
        return APLIB_ERROR;
      }
      *ud.destination++ = *ud.source++;
      LWM = 0;
    }
  }

  return (unsigned int)(ud.destination - (unsigned char *)destination);
}

static int depack_ap32_safe(const uint8_t *src, uint64_t src_len, uint8_t **out_buf, uint64_t *out_len) {
  if (src_len < AP32_SAFE_HEADER_SIZE) {
    return 0;
  }

  uint32_t header_size = u32le(src + 4);
  uint32_t packed_size = u32le(src + 8);
  uint32_t orig_size = u32le(src + 16);

  if (header_size < AP32_SAFE_HEADER_SIZE || (uint64_t)header_size > src_len) {
    return 0;
  }
  if ((uint64_t)header_size + (uint64_t)packed_size > src_len) {
    return 0;
  }
  if (orig_size == 0 || orig_size > (256u * 1024u * 1024u)) {
    return 0;
  }

  uint8_t *dst = (uint8_t *)sys_mmap(NULL, (size_t)orig_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (is_syscall_err_ptr(dst)) {
    return 0;
  }

  const uint8_t *body = src + header_size;
  unsigned int dec_sz = aP_depack_safe(body, packed_size, dst, orig_size);
  if (dec_sz == APLIB_ERROR || dec_sz != orig_size) {
    (void)sys_munmap(dst, (size_t)orig_size);
    return 0;
  }

  *out_buf = dst;
  *out_len = (uint64_t)orig_size;
  return 1;
}

// -----------------------------
// tiny libc replacements
// -----------------------------

static void *memcpy8(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  // The blob may be mapped at any alignment (shellcode encoders pre-pend
  // decoder stubs), so never let the compiler widen these accesses.
  // Vectorized loads/stores fault with SIGBUS (BUS_ADRALN) when the
  // pointers are not naturally aligned for the wider access.
#ifdef __clang__
#pragma clang loop vectorize(disable) unroll(disable)
#endif
  for (size_t i = 0; i < n; i++) {
    d[i] = s[i];
  }
  return dst;
}

static void *memset8(void *dst, int c, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  uint8_t v = (uint8_t)c;
#ifdef __clang__
#pragma clang loop vectorize(disable) unroll(disable)
#endif
  for (size_t i = 0; i < n; i++) {
    d[i] = v;
  }
  return dst;
}

static inline uint64_t page_floor(uint64_t x) { return x & ~(uint64_t)(PAGE_SIZE - 1); }
static inline uint64_t page_ceil(uint64_t x) { return (x + (PAGE_SIZE - 1)) & ~(uint64_t)(PAGE_SIZE - 1); }
static inline int is_syscall_err_ptr(const void *p) { return (uintptr_t)p >= (uintptr_t)-4095; }

// Exit with a single code on any loader failure. 127 is what a shell
// reports for "command not found", and one code keeps error handling simple.
#define MSDA_EXIT 127

// Bounds for the stack scan in read_auxv_from_stack.
#define STACK_SCAN_PAGES 1
#define STACK_SCAN_LIMIT (64ull * 1024ull * 1024ull)

// Wipe the resident blob (MSDA header + embedded payload, compressed or
// not) once the payload ELF has been mapped elsewhere, so the loader's
// copy is not needed. The blob is mapped R+X by the runner, so make the
// pages writable first, then restore. Called on success *and* failure
// paths so nothing keeps referencing stale header data.
//
// The wipe code itself may share the page that holds g_msda when the blob
// does not start page-aligned at offset 0 of its mapping (e.g. when a
// shellcode encoder pre-pends a decoder stub). Skipping that page keeps
// PROT_EXEC on the code we are running; the residue it leaves behind is
// only non-code bytes of stage0's tail, and the payload ELF has already
// been copied elsewhere by the time the wipe runs.
static void wipe_resident_blob(volatile uint8_t *wipe_start, uint64_t wipe_len) {
  uintptr_t code_page = page_floor((uintptr_t)wipe_resident_blob);
  uintptr_t wipe_lo = page_floor((uintptr_t)wipe_start);
  uintptr_t wipe_end = (uintptr_t)wipe_start + (uintptr_t)wipe_len;
  // First byte that is safe to zero: never before wipe_start (stage0 keeps
  // strings in .text right before g_msda), and past the code page when the
  // wipe code shares the page that g_msda lands on.
  uintptr_t zero_from = (uintptr_t)wipe_start;
  if (wipe_lo == code_page) {
    zero_from = page_ceil((uintptr_t)wipe_start);
    wipe_lo = zero_from;
  }
  if (zero_from >= wipe_end) {
    return;
  }
  size_t prot_len = (size_t)(wipe_end - wipe_lo);
  if (sys_mprotect((void *)wipe_lo, prot_len, PROT_READ | PROT_WRITE) == 0) {
    memset8((void *)zero_from, 0, (size_t)(wipe_end - zero_from));
    (void)sys_mprotect((void *)wipe_lo, prot_len, PROT_READ | PROT_EXEC);
  }
}

static int is_compatible_elf(const uint8_t *data, uint16_t want_machine) {
  const Elf_Ehdr *eh = (const Elf_Ehdr *)data;
  if (eh->e_ident[0] != ELFMAG0 || eh->e_ident[1] != ELFMAG1 || eh->e_ident[2] != ELFMAG2 || eh->e_ident[3] != ELFMAG3) {
    return 0;
  }
  if (eh->e_ident[4] != ELFCLASS_NATIVE || eh->e_ident[5] != ELFDATA2LSB) {
    return 0;
  }
  // Only ET_DYN payloads are supported here.
  if (eh->e_type != ET_DYN) {
    return 0;
  }
  if (want_machine != 0 && eh->e_machine != want_machine) {
    return 0;
  }
  return 1;
}

struct mapped_elf {
  uint8_t *base;
  uint16_t machine;
  uint16_t phentsize;
  uint16_t phnum;
  uintptr_t phdr;  // runtime address of the program header table
  uintptr_t entry; // runtime entry address (base + e_entry)
};

static int map_elf(const uint8_t *data, uint64_t data_len, struct mapped_elf *out) {
  const Elf_Ehdr *eh = (const Elf_Ehdr *)data;
  if (eh->e_phoff == 0 || eh->e_phentsize != sizeof(Elf_Phdr) || eh->e_phnum == 0) {
    return 0;
  }
  if ((uint64_t)eh->e_phoff + (uint64_t)eh->e_phnum * sizeof(Elf_Phdr) > data_len) {
    return 0;
  }

  const Elf_Phdr *ph = (const Elf_Phdr *)(data + (size_t)eh->e_phoff);
  uint64_t min_vaddr = UINT64_MAX;
  uint64_t max_vaddr_end = 0;
  const Elf_Phdr *ph_off0 = NULL;

  for (uint16_t i = 0; i < eh->e_phnum; i++) {
    if (ph[i].p_type != PT_LOAD) {
      continue;
    }
    if (ph[i].p_offset == 0) {
      ph_off0 = &ph[i];
    }
    if (ph[i].p_vaddr < min_vaddr) {
      min_vaddr = ph[i].p_vaddr;
    }
    uint64_t end = (uint64_t)ph[i].p_vaddr + (uint64_t)ph[i].p_memsz;
    if (end > max_vaddr_end) {
      max_vaddr_end = end;
    }
  }
  if (min_vaddr == UINT64_MAX || max_vaddr_end == 0) {
    return 0;
  }

  uint64_t map_lo = page_floor(min_vaddr);
  uint64_t map_hi = page_ceil(max_vaddr_end);
  uint64_t map_sz = map_hi - map_lo;
  if (map_hi > (uint64_t)UINTPTR_MAX || map_sz > (uint64_t)SIZE_MAX) {
    return 0;
  }

  uint8_t *mapping = (uint8_t *)sys_mmap(NULL, (size_t)map_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (is_syscall_err_ptr(mapping)) {
    return 0;
  }
  memset8(mapping, 0, (size_t)map_sz);

  uint8_t *base = mapping - (uintptr_t)map_lo;

  for (uint16_t i = 0; i < eh->e_phnum; i++) {
    if (ph[i].p_type != PT_LOAD) {
      continue;
    }
    if ((uint64_t)ph[i].p_offset + (uint64_t)ph[i].p_filesz > data_len) {
      return 0;
    }
    uint8_t *dest = base + (uintptr_t)ph[i].p_vaddr;
    const uint8_t *src = data + (size_t)ph[i].p_offset;
    if (ph[i].p_filesz) {
      memcpy8(dest, src, (size_t)ph[i].p_filesz);
    }

    int prot = 0;
    if (ph[i].p_flags & PF_R) prot |= PROT_READ;
    if (ph[i].p_flags & PF_W) prot |= PROT_WRITE;
    if (ph[i].p_flags & PF_X) prot |= PROT_EXEC;

    uint64_t prot_addr = page_floor((uint64_t)(uintptr_t)dest);
    // p_vaddr is not guaranteed to be page-aligned (only congruent with
    // p_offset modulo the page size). mprotect needs a page-aligned address
    // and a length that covers the entire segment range.
    uint64_t prot_end = page_ceil((uint64_t)(uintptr_t)dest + (uint64_t)ph[i].p_memsz);
    uint64_t prot_len = prot_end - prot_addr;
    if (sys_mprotect((void *)prot_addr, (size_t)prot_len, prot) != 0) {
      return 0;
    }
  }

#if defined(__aarch64__) || defined(__arm__)
  // We wrote instructions into memory; make sure I-cache sees it.
  clear_cache(mapping, mapping + map_sz);
#endif

  // We need to populate auxv with AT_PHDR/AT_PHENT/AT_PHNUM/AT_ENTRY. Those
  // values should describe the *mapped* image. The program headers live within
  // the PT_LOAD that maps file offset 0 (typically the first segment).
  if (!ph_off0) {
    return 0;
  }

  out->base = base;
  out->machine = eh->e_machine;
  out->phentsize = eh->e_phentsize;
  out->phnum = eh->e_phnum;
  out->phdr = (uintptr_t)(base + (uintptr_t)ph_off0->p_vaddr + (uintptr_t)eh->e_phoff);
  out->entry = (uintptr_t)(base + (uintptr_t)eh->e_entry);
  return 1;
}

static int map_elf_file_backed(int fd, const uint8_t *hdr, uint64_t data_len, struct mapped_elf *out) {
  const Elf_Ehdr *eh = (const Elf_Ehdr *)hdr;
  if (eh->e_phoff == 0 || eh->e_phentsize != sizeof(Elf_Phdr) || eh->e_phnum == 0) {
    return 0;
  }
  if ((uint64_t)eh->e_phoff + (uint64_t)eh->e_phnum * sizeof(Elf_Phdr) > data_len) {
    return 0;
  }

  const Elf_Phdr *ph = (const Elf_Phdr *)(hdr + (size_t)eh->e_phoff);
  uint64_t min_vaddr = UINT64_MAX;
  uint64_t max_vaddr_end = 0;
  const Elf_Phdr *ph_off0 = NULL;

  for (uint16_t i = 0; i < eh->e_phnum; i++) {
    if (ph[i].p_type != PT_LOAD) {
      continue;
    }
    if (ph[i].p_offset == 0) {
      ph_off0 = &ph[i];
    }
    if (ph[i].p_vaddr < min_vaddr) {
      min_vaddr = ph[i].p_vaddr;
    }
    uint64_t end = (uint64_t)ph[i].p_vaddr + (uint64_t)ph[i].p_memsz;
    if (end > max_vaddr_end) {
      max_vaddr_end = end;
    }
  }
  if (min_vaddr == UINT64_MAX || max_vaddr_end == 0 || !ph_off0) {
    return 0;
  }

  uint64_t map_lo = page_floor(min_vaddr);
  uint64_t map_hi = page_ceil(max_vaddr_end);
  uint64_t map_sz = map_hi - map_lo;
  if (map_hi > (uint64_t)UINTPTR_MAX || map_sz > (uint64_t)SIZE_MAX) {
    return 0;
  }

  // Reserve the address range with a whole-file PROT_NONE mapping, the way
  // the kernel does for ET_DYN images. Segment mappings then replace parts
  // of it with MAP_FIXED; the gaps stay file-backed and PROT_NONE, exactly
  // like a normally-executed interpreter. /proc/pid/maps shows the ld-linux
  // path instead of anonymous memory.
  uint8_t *mapping = (uint8_t *)sys_mmap(NULL, (size_t)map_sz, PROT_NONE, MAP_PRIVATE, fd, 0);
  if (is_syscall_err_ptr(mapping)) {
    return 0;
  }

  uint8_t *base = mapping - (uintptr_t)map_lo;

  for (uint16_t i = 0; i < eh->e_phnum; i++) {
    if (ph[i].p_type != PT_LOAD) {
      continue;
    }
    if ((uint64_t)ph[i].p_offset + (uint64_t)ph[i].p_filesz > data_len) {
      return 0;
    }

    int prot = 0;
    if (ph[i].p_flags & PF_R) prot |= PROT_READ;
    if (ph[i].p_flags & PF_W) prot |= PROT_WRITE;
    if (ph[i].p_flags & PF_X) prot |= PROT_EXEC;

    uint64_t seg_page = page_floor((uint64_t)ph[i].p_vaddr);
    // p_vaddr is congruent to p_offset modulo the page size, so this file
    // offset is page-aligned.
    uint64_t off_page = (uint64_t)ph[i].p_offset - ((uint64_t)ph[i].p_vaddr - seg_page);

    // Map the file-backed portion covering p_filesz (rounded up to a page
    // boundary), replacing the reservation.
    uint64_t file_end = (uint64_t)ph[i].p_vaddr + (uint64_t)ph[i].p_filesz;
    uint64_t file_map_end = page_ceil(file_end);
    uint64_t file_map_len = file_map_end - seg_page;
    if (file_map_len) {
      void *seg = sys_mmap(base + (uintptr_t)seg_page, (size_t)file_map_len, prot, MAP_PRIVATE | MAP_FIXED, fd, off_page);
      if (is_syscall_err_ptr(seg)) {
        return 0;
      }
    }

    // Flush caches only over the mapped segment pages: the PROT_NONE gap
    // pages between segments fault on dc cvau on some cores/hypervisors.
#if defined(__aarch64__)
    clear_cache(base + (uintptr_t)seg_page, base + (uintptr_t)file_map_end);
#endif
    if ((uint64_t)ph[i].p_memsz > (uint64_t)ph[i].p_filesz) {
      // Zero the tail of the partial page after p_filesz, like the kernel's
      // padzero(). The mapping is private, so this is a COW write.
      if (file_end != file_map_end && file_map_len) {
        uint8_t *bss = base + (uintptr_t)file_end;
        uint64_t bss_len = file_map_end - file_end;
        if (sys_mprotect(base + (uintptr_t)seg_page, (size_t)file_map_len, prot | PROT_WRITE) != 0) {
          return 0;
        }
        memset8(bss, 0, (size_t)bss_len);
        if (sys_mprotect(base + (uintptr_t)seg_page, (size_t)file_map_len, prot) != 0) {
          return 0;
        }
      }
      // Anonymous zero pages for the rest of the BSS, like set_brk().
      uint64_t mem_end = page_ceil((uint64_t)ph[i].p_vaddr + (uint64_t)ph[i].p_memsz);
      if (mem_end > file_map_end) {
        void *bss = sys_mmap(base + (uintptr_t)file_map_end, (size_t)(mem_end - file_map_end), prot,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (is_syscall_err_ptr(bss)) {
          return 0;
        }
      }
    }
  }

  out->base = base;
  out->machine = eh->e_machine;
  out->phentsize = eh->e_phentsize;
  out->phnum = eh->e_phnum;
  out->phdr = (uintptr_t)(base + (uintptr_t)ph_off0->p_vaddr + (uintptr_t)eh->e_phoff);
  out->entry = (uintptr_t)(base + (uintptr_t)eh->e_entry);
  return 1;
}

static int mmap_file_ro_fd(const char *path, int *fd_out, uint8_t **data, uint64_t *data_len) {
  long fd = sys_openat(AT_FDCWD, path, O_RDONLY, 0);
  if (fd < 0) {
    return 0;
  }

  long sz = sys_lseek((int)fd, 0, SEEK_END);
  if (sz <= 0) {
    (void)sys_close((int)fd);
    return 0;
  }
  (void)sys_lseek((int)fd, 0, SEEK_SET);

  uint8_t *mapping = (uint8_t *)sys_mmap(NULL, (size_t)sz, PROT_READ, MAP_PRIVATE, (int)fd, 0);
  if (is_syscall_err_ptr(mapping)) {
    (void)sys_close((int)fd);
    return 0;
  }

  *fd_out = (int)fd;
  *data = mapping;
  *data_len = (uint64_t)sz;
  return 1;
}

// Walk the current stack to locate the kernel-built auxv (no file reads).
// sp_at_entry is the stack pointer captured at entry. When stage0 is entered
// as raw shellcode (kernel entry), the initial stack (argc/argv/envp/auxv)
// is live at sp. When a host program calls stage0 as a normal C function, sp
// sits deep inside the same stack with the initial stack still mapped above.
// The kernel-built auxv lives near the TOP of the stack (above env strings).
// Scan direction matters: scanning up from sp can stop at stale auxv copies
// that glibc/bash leave inside environment data (they validate perfectly but
// carry wrong addresses). So first probe upward with mincore to find the end
// of the stack mapping, then scan downward from the stack top: the first
// well-formed auxv found (AT_PHDR present, AT_PHENT == sizeof(Elf_Phdr),
// sane AT_PAGESZ, at least 8 pairs) is the kernel's original, which is also
// the highest copy on the stack. Probing stops at the first unmapped page,
// so emulation layers (e.g. Rosetta) that map extra regions elsewhere never
// confuse the scan.
static int read_auxv_from_stack(const uintptr_t *sp_at_entry, uint8_t *buf, size_t buf_len, size_t *out_len) {
  uintptr_t sp = (uintptr_t)sp_at_entry;
  uintptr_t probe = page_floor(sp);
  unsigned char vec[STACK_SCAN_PAGES];
  for (;;) {
    if (sys_mincore((void *)probe, PAGE_SIZE, vec) != 0) {
      break;
    }
    probe += PAGE_SIZE;
    if (probe - sp > STACK_SCAN_LIMIT) {
      break;
    }
  }
  if (probe <= sp + 2 * sizeof(uintptr_t)) {
    return 0;
  }
  uintptr_t stack_hi = probe; // first unmapped page above sp

  size_t max_pairs = buf_len / (2 * sizeof(uintptr_t));
  if (max_pairs > 64) {
    max_pairs = 64;
  }
  size_t word = sizeof(uintptr_t);
  for (uintptr_t p = stack_hi - 2 * word; p >= sp; p -= word) {
    const uintptr_t *q = (const uintptr_t *)(const void *)p;
    if (q[0] != AT_NULL || q[1] != 0) {
      continue;
    }
    uintptr_t pairs_addr = p;
    size_t count = 0;
    int have_phdr = 0;
    uintptr_t pagesz = 0;
    uintptr_t phent = 0;
    while (count < max_pairs && pairs_addr >= sp + 2 * word) {
      const uintptr_t *t = (const uintptr_t *)(const void *)(pairs_addr - 2 * word);
      uintptr_t tag = t[0];
      if (tag > 64) {
        break;
      }
      if (tag == AT_PHDR) {
        have_phdr = 1;
      } else if (tag == AT_PHENT) {
        phent = t[1];
      } else if (tag == AT_PAGESZ) {
        pagesz = t[1];
      }
      pairs_addr -= 2 * word;
      count++;
    }
    if (count < 8 || !have_phdr) {
      continue;
    }
    if (phent != sizeof(Elf_Phdr)) {
      continue;
    }
    if (pagesz != 4096 && pagesz != 16384 && pagesz != 65536) {
      continue;
    }
    const uintptr_t *src = (const uintptr_t *)(const void *)pairs_addr;
    uintptr_t *dst = (uintptr_t *)(void *)buf;
    for (size_t i = 0; i < count; i++) {
      dst[i * 2 + 0] = src[i * 2 + 0];
      dst[i * 2 + 1] = src[i * 2 + 1];
    }
    dst[count * 2 + 0] = AT_NULL;
    dst[count * 2 + 1] = 0;
    *out_len = (count + 1) * 2 * sizeof(uintptr_t);
    return 1;
  }
  return 0;
}

static uintptr_t *build_stack(uintptr_t stack_top, const struct mapped_elf *exe, const struct mapped_elf *interp, const uint8_t *auxv_buf,
                              size_t auxv_len) {
  // Place the initial stack words at stack_top. The stack grows down; we only
  // need a single page above the pivot for argv/env/auxv.
  uintptr_t *sp = (uintptr_t *)stack_top;

  // argv[0] can be any readable string. Use a pointer into stage0's .text.
  __attribute__((section(".text"), aligned(1))) static const char argv0[] = "payload";
  keep_ptr(argv0);

  // argc
  sp[0] = 1;
  // argv
  sp[1] = (uintptr_t)argv0;
  sp[2] = 0;
  // envp (empty)
  sp[3] = 0;

  // auxv starts after: argc + argv pointers + NULL + envp NULL
  uintptr_t *auxv_out = &sp[4];

  // Copy auxv from /proc/self/auxv but override the program-info entries.
  // Format is pairs of (tag, val) terminated by AT_NULL.
  const uintptr_t *auxv_in = (const uintptr_t *)(const void *)auxv_buf;
  size_t pairs = auxv_len / (sizeof(uintptr_t) * 2);
  size_t out_i = 0;
  int have_base = 0, have_phdr = 0, have_phent = 0, have_phnum = 0, have_entry = 0, have_pagesz = 0;
  for (size_t i = 0; i < pairs; i++) {
    uintptr_t tag = auxv_in[i * 2 + 0];
    uintptr_t val = auxv_in[i * 2 + 1];
    if (tag == AT_NULL) {
      break;
    }
    switch (tag) {
      case AT_BASE:
        have_base = 1;
        val = (uintptr_t)interp->base;
        break;
      case AT_SECURE:
        // Never inherit AT_SECURE=1 from the host (e.g. when the runner is a
        // setuid binary); glibc's rtld scrubbing would crash the payload.
        val = 0;
        break;
      case AT_PHDR:
        have_phdr = 1;
        val = exe->phdr;
        break;
      case AT_PHENT:
        have_phent = 1;
        val = (uintptr_t)exe->phentsize;
        break;
      case AT_PHNUM:
        have_phnum = 1;
        val = (uintptr_t)exe->phnum;
        break;
      case AT_ENTRY:
        have_entry = 1;
        val = exe->entry;
        break;
      case AT_PAGESZ:
        have_pagesz = 1;
        // Keep the host page size, but fall back to our constant if it is 0.
        if (val == 0) val = PAGE_SIZE;
        break;
      case AT_SYSINFO_EHDR:
        // Keep the host vDSO pointer for now (bisect).
        break;
      default:
        break;
    }
    auxv_out[out_i++] = tag;
    auxv_out[out_i++] = val;
  }

  // Ensure required entries exist even if the process auxv didn't have them.
  // Keep this small; the dynamic loader needs these at minimum.
  if (!have_base) {
    auxv_out[out_i++] = AT_BASE;
    auxv_out[out_i++] = (uintptr_t)interp->base;
  }
  if (!have_phdr) {
    auxv_out[out_i++] = AT_PHDR;
    auxv_out[out_i++] = exe->phdr;
  }
  if (!have_phent) {
    auxv_out[out_i++] = AT_PHENT;
    auxv_out[out_i++] = (uintptr_t)exe->phentsize;
  }
  if (!have_phnum) {
    auxv_out[out_i++] = AT_PHNUM;
    auxv_out[out_i++] = (uintptr_t)exe->phnum;
  }
  if (!have_entry) {
    auxv_out[out_i++] = AT_ENTRY;
    auxv_out[out_i++] = exe->entry;
  }
  if (!have_pagesz) {
    auxv_out[out_i++] = AT_PAGESZ;
    auxv_out[out_i++] = PAGE_SIZE;
  }

  auxv_out[out_i++] = AT_NULL;
  auxv_out[out_i++] = 0;

  return sp;
}

// Capture the current stack pointer and pass it to the loader. stage0
// is entered as raw shellcode, so the kernel-built stack (argc/argv/envp/auxv
// of the host) is still mapped above us; read_auxv_from_stack scans it for
// auxv instead of reading /proc/self/auxv. The captured sp does not need to
// be the exact entry sp: any sp on the same stack works.
#if defined(__x86_64__)
static inline uintptr_t current_sp(void) {
  uintptr_t sp;
  __asm__ volatile("movq %%rsp, %0" : "=r"(sp)::"memory");
  return sp;
}
#elif defined(__aarch64__) || defined(__arm__)
static inline uintptr_t current_sp(void) {
  uintptr_t sp;
  __asm__ volatile("mov %0, sp" : "=r"(sp)::"memory");
  return sp;
}
#elif defined(__i386__)
static inline uintptr_t current_sp(void) {
  uintptr_t sp;
  __asm__ volatile("movl %%esp, %0" : "=r"(sp)::"memory");
  return sp;
}
#endif

__attribute__((noreturn)) static void stage0_main(const uintptr_t *sp_at_entry) {
  // Ensure the embedded header and string constants are kept.
  keep_ptr(&g_msda);
  keep_ptr(path_ld_linux);
  keep_ptr(path_ld_linux_alt);

  DBG("stage0: enter\n");

  if (g_msda.arch != MSDA_ARCH_ID || g_msda.version != 1) {
    sys_exit_group(MSDA_EXIT);
  }
  if (g_msda.payload_len == 0 || g_msda.payload_len > (uint64_t)(256ull * 1024ull * 1024ull)) {
    sys_exit_group(MSDA_EXIT);
  }

  const uint8_t *payload = (const uint8_t *)(&g_msda + 1);
  uint64_t payload_len = g_msda.payload_len;
  // Capture the embedded blob range before anything reassigns payload/payload_len,
  // so the wipe below always covers the resident copy regardless of compression.
  volatile uint8_t *wipe_start = (volatile uint8_t *)&g_msda;
  uint64_t wipe_len = sizeof(g_msda) + payload_len;
  uint8_t *depacked = NULL;
  uint64_t depacked_len = 0;

  // If the payload starts with an AP32 safe header, depack it before mapping as an ELF.
  if (is_ap32_safe(payload, payload_len)) {
    if (!depack_ap32_safe(payload, payload_len, &depacked, &depacked_len)) {
      wipe_resident_blob(wipe_start, wipe_len);
      sys_exit_group(MSDA_EXIT);
    }
    payload = depacked;
    payload_len = depacked_len;
  }

  // Sanity: payload must start with an ELF header.
  if (!is_compatible_elf(payload, 0)) {
    wipe_resident_blob(wipe_start, wipe_len);
    sys_exit_group(MSDA_EXIT);
  }

  DBG("stage0: payload ok\n");

  struct mapped_elf exe = {0};
  if (!map_elf(payload, payload_len, &exe)) {
    wipe_resident_blob(wipe_start, wipe_len);
    sys_exit_group(MSDA_EXIT);
  }

  if (depacked) {
    (void)sys_munmap(depacked, (size_t)depacked_len);
  }

  // Wipe the resident blob now that the payload ELF is mapped elsewhere.
  // The wipe starts at g_msda, which the linker script places last;
  // stage0's own .text and strings stay live.
  wipe_resident_blob(wipe_start, wipe_len);

  DBG("stage0: exe mapped\n");

  // Map the system dynamic loader into memory.
  uint8_t *ld_file = NULL;
  uint64_t ld_file_len = 0;
  long fd_ld = -1;
  int have_ld = 0;
  if (mmap_file_ro_fd(path_ld_linux, (int *)&fd_ld, &ld_file, &ld_file_len)) {
    have_ld = 1;
  } else if (mmap_file_ro_fd(path_ld_linux_alt, (int *)&fd_ld, &ld_file, &ld_file_len)) {
    have_ld = 1;
  }
  if (!have_ld) {
    sys_exit_group(MSDA_EXIT);
  }

  if (!is_compatible_elf(ld_file, exe.machine)) {
    (void)sys_munmap(ld_file, (size_t)ld_file_len);
    (void)sys_close((int)fd_ld);
    sys_exit_group(MSDA_EXIT);
  }

  struct mapped_elf interp = {0};
  if (!map_elf_file_backed((int)fd_ld, ld_file, ld_file_len, &interp)) {
    (void)sys_munmap(ld_file, (size_t)ld_file_len);
    (void)sys_close((int)fd_ld);
    sys_exit_group(MSDA_EXIT);
  }
  (void)sys_munmap(ld_file, (size_t)ld_file_len);
  (void)sys_close((int)fd_ld);
  // The interpreter is now mapped file-backed from its ld-linux path, so
  // /proc/pid/maps looks like a normally-executed interpreter.

  DBG("stage0: ld mapped\n");

  // Read auxv by walking the initial (kernel-built) stack. No /proc reads,
  // so no openat("/proc/self/auxv") in strace.
  uint8_t auxv_buf[4096];
  size_t auxv_len = 0;
  if (!read_auxv_from_stack(sp_at_entry, auxv_buf, sizeof(auxv_buf), &auxv_len)) {
    sys_exit_group(MSDA_EXIT);
  }

  DBG("stage0: auxv ok\n");

  // Allocate a fresh stack with plenty of room to grow.
  size_t stack_sz = 2048u * PAGE_SIZE;
  uint8_t *stack_mapping = (uint8_t *)sys_mmap(NULL, stack_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN, -1, 0);
  if (is_syscall_err_ptr(stack_mapping)) {
    sys_exit_group(MSDA_EXIT);
  }

  uintptr_t stack_top = (uintptr_t)stack_mapping + (uintptr_t)stack_sz - PAGE_SIZE;
  // ABI alignment at program entry differs by arch.
#if defined(__x86_64__)
  // The kernel enters the program/loader with a 16-byte aligned stack. Keep
  // that invariant so ld-linux and later calls see ABI-correct alignment.
  stack_top &= ~0xfull; // rsp % 16 == 0
#else
  stack_top &= ~0xfull; // sp % 16 == 0
#endif

  uintptr_t *new_sp = build_stack(stack_top, &exe, &interp, auxv_buf, auxv_len);

  DBG("stage0: jumping to ld\n");
  jump_with_stack(interp.entry, new_sp);
  sys_exit_group(MSDA_EXIT);
}

__attribute__((section(".text._start"), noreturn)) void _start(void) {
  stage0_main((const uintptr_t *)current_sp());
}
