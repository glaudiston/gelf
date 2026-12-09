#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

uint32_t ilog10(uint64_t v) {
  uint32_t lz = 63 ^ __builtin_clzll(v);
  char digits[64] = { 0,  0,  0,  1,  1,  1,  2,  2,  2,  3,
                                3,  3,  3,  4,  4,  4,  5,  5,  5,  6,
                                6,  6,  6,  7,  7,  7,  8,  8,  8,  9,
                                9,  9,  9, 10, 10, 10, 11, 11, 11, 12,
                               12, 12, 12, 13, 13, 13, 14, 14, 14, 15,
                               15, 15, 15, 16, 16, 16, 17, 17, 17, 18,
                               18, 18, 18, 19};
  uint32_t guess = digits[lz];
  uint64_t powers[21] = {1ULL,
                                   10ULL,
                                   100ULL,
                                   1000ULL,   
                                   10000ULL,
                                   100000ULL,
                                   1000000ULL,
                                   10000000ULL,
                                   100000000ULL,
                                   1000000000ULL,
                                   10000000000ULL,
                                   100000000000ULL,
                                   1000000000000ULL,
                                   10000000000000ULL,
                                   100000000000000ULL,
                                   1000000000000000ULL,
                                   10000000000000000ULL,
                                   100000000000000000ULL,
                                   1000000000000000000ULL,
                                   10000000000000000000ULL};
  return guess - (v < powers[guess]);
}



// constexpr means "inline", so in order to see generated code, we have to make a separate routine that calls ilog10c.
uint32_t call_ilog10(uint64_t v) {
  return ilog10(v);
}

int main(int argc, char ** argv){
	printf("%i\n", ilog10(atoi(argv[1])));
}
