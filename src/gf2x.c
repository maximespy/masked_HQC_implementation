#include "gf2x.h"
#include <string.h>

/*
 * In HQC, every call to MSK_vect_mul multiplies a secret (masked) polynomial
 * by a PUBLIC one:
 *   keygen  : y * h        (h from the public seed)
 *   encrypt : r2 * h, r2 * s  (h, s from the public key)
 *   decrypt : y * u        (u from the ciphertext)
 * The product is then GF(2)-linear in the secret operand, so it is computed
 * share-wise with an unmasked Karatsuba: no AND, no randomness. The secret
 * operand is only processed with XORs and shifts, and branches only depend on
 * bits of the public operand (constant time w.r.t. secret data).
 */

/**
 * @brief 64-bits x 64-bits carryless product, a secret share, b public
 *
 * Constant time w.r.t. a: the branch only depends on bits of b.
 *
 * @param[out] c Product, array of two 64-bits values (c[0] low, c[1] high)
 * @param[in] a Secret operand (one share)
 * @param[in] b Public operand
 */
static void base_mul_pub(uint64_t c[2], const uint64_t a, const uint64_t b) {
  uint64_t lo = a & (0 - (b & 1));
  uint64_t hi = 0;

  for (size_t i = 1; i < 64; i++) {
    if ((b >> i) & 1) { // public
      lo ^= a << i;
      hi ^= a >> (64 - i);
    }
  }
  c[0] = lo;
  c[1] = hi;
}

/**
 * @brief Karatsuba addition of halves (unmasked, one share)
 *
 * @param[out] alh Sum of low and high halves of a, array of size_l 64-bits
 * values
 * @param[in] a Input polynomial, array of size_h + size_l 64-bits values
 * @param[in] size_l Size of low half of Karatsuba multiplication operands
 * ((size + 1) / 2)
 * @param[in] size_h Size of high half of Karatsuba multiplication operands
 * (size / 2)
 */
static void karatsuba_add_halves(uint64_t alh[], const uint64_t a[],
                                 const size_t size_l, const size_t size_h) {
  for (size_t i = 0; i < size_h; i++) {
    alh[i] = a[i] ^ a[i + size_l];
  }

  if (size_h < size_l) {
    alh[size_h] = a[size_h];
  }
}

/**
 * @brief Karatsuba final addition (unmasked, one share)
 *
 * Compute o = o + tmp1 * (1 + 2^size_l) + tmp2
 *
 * @param[inout] o Final sum, array of 3 * size_l 64-bits values
 * @param[inout] tmp1 First partial sum, array of 2 * size_l 64-bits values
 * @param[in] tmp2 Second partial sum, array of 2 * size_h 64-bits values
 * @param[in] size_l Size of low half of Karatsuba multiplication operands
 * ((size + 1) / 2)
 * @param[in] size_h Size of high half of Karatsuba multiplication operands
 * (size / 2)
 */
static void karatsuba_add_final(uint64_t o[], uint64_t tmp1[],
                                const uint64_t tmp2[], const size_t size_l,
                                const size_t size_h) {
  for (size_t i = 0; i < (2 * size_l); i++) {
    tmp1[i] ^= o[i];
  }

  for (size_t i = 0; i < (2 * size_h); i++) {
    tmp1[i] ^= tmp2[i];
  }

  for (size_t i = 0; i < (2 * size_l); i++) {
    o[i + size_l] ^= tmp1[i];
  }
}

/**
 * @brief Karatsuba multiplication of a secret share a by a public b
 *
 * Implementation inspired from the NTL library.
 *
 * @param[out] o Product polynomial (a * b), array of 2*size 64-bits values
 * @param[in] a Secret polynomial (one share), array of size 64-bits values
 * @param[in] b Public polynomial, array of size 64-bits values
 * @param[inout] stack Temporary storage, array of 8*size 64-bits values
 * @param[in] size Length of polynomials in 64-bits dwords
 */
static void karatsuba_pub(uint64_t o[], const uint64_t a[], const uint64_t b[],
                          uint64_t stack[], const size_t size) {
  // Stop recurse case
  if (size == 1) {
    base_mul_pub(o, a[0], b[0]);
    return;
  }

  size_t size_h = size / 2;
  size_t size_l = (size + 1) / 2;

  // High halves
  const uint64_t *ah = a + size_l;
  const uint64_t *bh = b + size_l;

  // Temporary
  uint64_t *alh = stack;
  uint64_t *blh = alh + size_l;
  uint64_t *tmp1 = blh + size_l;
  uint64_t *tmp2 = o + 2 * size_l;
  uint64_t *new_stack = stack + 4 * size_l;

  // Product of low halves (al * bl)
  karatsuba_pub(o, a, b, new_stack, size_l);

  // Product of high halves (ah * bh)
  karatsuba_pub(tmp2, ah, bh, new_stack, size_h);

  // Additions of halves (alh = ah + al, blh = bh + bl)
  karatsuba_add_halves(alh, a, size_l, size_h);
  karatsuba_add_halves(blh, b, size_l, size_h);

  // Product of sums of halves ((ah + al) * (bh + bl))
  karatsuba_pub(tmp1, alh, blh, new_stack, size_l);

  // Final additions
  karatsuba_add_final(o, tmp1, tmp2, size_l, size_h);
}

/**
 * @brief Masked modular reduction
 *
 * @param[out] [out] Reduced vector, array of VEC_N_SIZE_64 64-bits
 * N_SHARES-shares boolean-masked values
 * @param[in] [x] Raw vector, array of 2*VEC_N_SIZE_64 64-bits N_SHARES-shares
 * boolean-masked values
 */
void MSK_reduce(MSK_uint64_t out[VEC_N_SIZE_64],
                MSK_uint64_t x[2 * VEC_N_SIZE_64]) {
  uint8_t s = PARAM_N & 0x3F;

  MSK_64b_to_64b_copy_array(out, x, VEC_N_SIZE_64);

  for (int d = 0; d < N_SHARES; d++) {
    for (int i = 0; i < VEC_N_SIZE_64; i++) {
      out[i][d] ^= x[i + VEC_N_SIZE_64 - 1][d] >> s;
      out[i][d] ^= x[i + VEC_N_SIZE_64][d] << (64 - s);
    }
    out[VEC_N_SIZE_64 - 1][d] &= RED_MASK;
  }
}

void MSK_vect_mul(MSK_uint64_t o[VEC_N_SIZE_64], MSK_uint64_t v1[VEC_N_SIZE_64],
                  MSK_uint64_t v2[VEC_N_SIZE_64]) {
  uint64_t pub[VEC_N_SIZE_64];
  uint64_t share[VEC_N_SIZE_64];
  uint64_t prod[VEC_N_SIZE_64 << 1];
  uint64_t stack[VEC_N_SIZE_64 << 3];
  MSK_uint64_t o_karat[VEC_N_SIZE_64 << 1];

  // v2 is PUBLIC (see top of file): unmasking it reveals nothing
  for (size_t i = 0; i < VEC_N_SIZE_64; i++) {
    pub[i] = MSK_64b_unmask(v2[i]);
  }

  // Share-wise product: (sum_d v1_d) * pub = sum_d (v1_d * pub)
  for (size_t d = 0; d < N_SHARES; d++) {
    for (size_t i = 0; i < VEC_N_SIZE_64; i++) {
      share[i] = v1[i][d];
    }
    memset(prod, 0, sizeof(prod));
    karatsuba_pub(prod, share, pub, stack, VEC_N_SIZE_64);
    for (size_t i = 0; i < 2 * VEC_N_SIZE_64; i++) {
      o_karat[i][d] = prod[i];
    }
  }

  MSK_reduce(o, o_karat);

  // The product is share-wise: MSK_vect_mul is NI (no refresh). In hqc.c its
  // output always goes to MSK_vect_add, which refreshes its inputs.
}
