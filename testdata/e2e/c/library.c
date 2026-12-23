#include <stdio.h>
#include <stdlib.h>

static volatile int initialized;

__attribute__((constructor)) static void initialize(void) {
  initialized = 6;
}

void StartW(void) {
  if (initialized * 7 != 42) {
    fputs("C fixture: constructor or arithmetic check failed\n", stderr);
    exit(1);
  }

  if (puts("MALASADA_E2E_C_OK") == EOF || fflush(stdout) != 0) {
    exit(1);
  }
}
