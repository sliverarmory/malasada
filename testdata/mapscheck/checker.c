// maps-check: e2e stealth verifier for the stage0 changes.
//
// Usage: checker <runner> <payload.bin>
//
// Forks the runner on the payload (the payload never exits), waits for the
// stage0 to finish mapping, then inspects /proc/<pid>/maps and /proc/<pid>/mem:
//
//  1. PASS ld-linux file-backed mapping: an executable (x) mapping whose
//     pathname contains "ld-linux" must exist.
//  2. PASS blob wipe: the runner's anonymous executable region holding the
//     stage0 blob (identified by page-rounded size matching the .bin file,
//     and by the stage0 string "/proc/self/auxv" in .text) must contain
//     no \x7fELF magic (payload bytes are zeroed after mapping).
//
// Prints the full maps output for the record. Exits nonzero on failure.

#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE_SIZE_ 4096ULL

static int fail(const char *msg) {
  fprintf(stderr, "FAIL: %s\n", msg);
  return 1;
}

static void *read_region(int memfd, unsigned long lo, unsigned long len, size_t *out_done) {
  unsigned char *buf = calloc(1, len ? len : 1);
  if (!buf) return NULL;
  size_t done = 0;
  while (done < len) {
    ssize_t n = pread(memfd, buf + done, len - done, (off_t)(lo + done));
    if (n <= 0) break;
    done += (size_t)n;
  }
  *out_done = done;
  return buf;
}

int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: checker <runner> <payload.bin>\n");
    return 2;
  }
  const char *runner = argv[1];
  const char *binpath = argv[2];

  struct stat st;
  if (stat(binpath, &st) != 0) return fail("stat(payload.bin)");

  pid_t pid = fork();
  if (pid == 0) {
    // Quiet the payload's own output; we only care about /proc.
    int devnull = open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      dup2(devnull, 1);
      dup2(devnull, 2);
    }
    execl(runner, "runner", binpath, (char *)NULL);
    _exit(127);
  }
  if (pid < 0) return fail("fork");

  // Give stage0 time to map everything and enter the payload.
  for (int i = 0; i < 40; i++) {
    int status = 0;
    if (waitpid(pid, &status, WNOHANG) == pid) {
      fprintf(stderr, "FAIL: runner/payload exited early (status 0x%x)\n", status);
      return 1;
    }
    usleep(100 * 1000); // total ~4s
  }
  if (kill(pid, 0) != 0) return fail("payload process died");

  char mapspath[64], mempath[64];
  snprintf(mapspath, sizeof(mapspath), "/proc/%d/maps", pid);
  snprintf(mempath, sizeof(mempath), "/proc/%d/mem", pid);

  FILE *mf = fopen(mapspath, "r");
  if (!mf) {
    kill(pid, SIGKILL);
    return fail("open /proc/pid/maps");
  }
  int memfd = open(mempath, O_RDONLY);
  if (memfd < 0) {
    kill(pid, SIGKILL);
    return fail("open /proc/pid/mem");
  }

  printf("---- /proc/%d/maps ----\n", pid);
  char line[512];
  int rc = 0;
  int ld_ok = 0;
  int blob_found = 0;
  int blob_elf_magic = 0;
  int blob_msda_magic = 0;
  int blob_auxv_string = 0;
  unsigned long blob_lo = 0, blob_len = 0;
  while (fgets(line, sizeof(line), mf)) {
    fputs(line, stdout);
    unsigned long lo, hi, off;
    unsigned devmaj, devmin;
    unsigned long ino;
    char perms[8];
    if (sscanf(line, "%lx-%lx %7s %lx %x:%x %lu", &lo, &hi, perms, &off, &devmaj, &devmin, &ino) != 7) {
      continue;
    }
    // Pathname: skip the 5 whitespace-separated fields of the maps format
    // (addr-range, perms, offset, dev:ino, inode); the rest is the path.
    char *p = line;
    for (int f = 0; f < 5; f++) {
      p += strspn(p, " \t");
      p += strcspn(p, " \t\n");
    }
    p += strspn(p, " \t");
    char *eol = strpbrk(p, "\n");
    if (eol) *eol = 0;
    int executable = (strchr(perms, 'x') != NULL);
    int file_backed = (*p == '/');

    if (executable && file_backed && strstr(p, "ld-linux")) {
      ld_ok = 1; // executable file-backed ld-linux mapping
    }

    if (executable && !file_backed && *p == 0) {
      // Anonymous executable region. Candidate for the runner blob.
      unsigned long len = hi - lo;
      size_t done = 0;
      void *buf = read_region(memfd, lo, len, &done);
      if (!buf) continue;
      if (done != len) {
        printf("(warning: partial read 0x%lx-0x%lx got %lu/%lu bytes)\n", lo, hi, (unsigned long)done, len);
      }
      // stage0's .text contains these strings; the payload ELF itself does
      // not (verified for SUBSTANTIAL_INDUSTRY.so), so this identifies the
      // runner's blob region even though the payload bytes are wiped.
      int has_stage0 = (memmem(buf, done, "ld-linux-x86-64", strlen("ld-linux-x86-64")) != NULL);
      int has_auxv = (memmem(buf, done, "/proc/self/auxv", strlen("/proc/self/auxv")) != NULL);
      int has_elf = (memmem(buf, done, "\x7f" "ELF", 4) != NULL);
      int has_msda = (memmem(buf, done, "MALASADA", strlen("MALASADA")) != NULL);
      if (has_stage0) {
        printf("(stage0 blob candidate: 0x%lx-0x%lx len=%lu auxv=%d elf=%d msda=%d)\n", lo, hi, len, has_auxv, has_elf, has_msda);
      }
      if (has_stage0) {
        blob_found = 1;
        blob_lo = lo;
        blob_len = len;
        if (has_elf) blob_elf_magic = 1;
        if (has_msda) blob_msda_magic = 1;
        if (has_auxv) blob_auxv_string = 1;
      }
      free(buf);
    }
  }
  printf("---- end maps ----\n");

  if (ld_ok) {
    printf("PASS: file-backed executable ld-linux mapping present in maps\n");
  } else {
    printf("FAIL: no file-backed executable ld-linux mapping found\n");
    rc = 1;
  }

  if (!blob_found) {
    printf("FAIL: could not locate the runner's anonymous executable blob region\n");
    rc = 1;
  } else {
    printf("blob region: 0x%lx-0x%lx (%lu bytes, .bin is %lld bytes)\n", blob_lo, blob_lo + blob_len, blob_len,
           (long long)st.st_size);
    if (blob_elf_magic) {
      printf("FAIL: blob region still contains \\x7fELF magic (wipe did not work)\n");
      rc = 1;
    } else {
      printf("PASS: blob region contains no \\x7fELF magic (payload bytes wiped)\n");
    }
    if (blob_msda_magic) {
      printf("FAIL: blob region still contains the msda header magic (header not wiped)\n");
      rc = 1;
    } else {
      printf("PASS: blob region contains no msda header magic (header wiped)\n");
    }
    if (blob_auxv_string) {
      printf("FAIL: blob region still contains the /proc/self/auxv path string\n");
      rc = 1;
    } else {
      printf("PASS: blob region contains no /proc/self/auxv path string\n");
    }
  }

  kill(pid, SIGKILL);
  waitpid(pid, NULL, 0);
  printf(rc == 0 ? "ALL CHECKS PASSED\n" : "CHECKS FAILED\n");
  return rc;
}
