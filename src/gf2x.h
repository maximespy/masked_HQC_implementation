/**
 * @file gf2x.h
 * @brief \f$GF_2\f$ polynomials modulo \f$ X^n - 1\f$
 */

#ifndef MSK_GF2X_H
#define MSK_GF2X_H

#include "mask.h"
#include "parameters.h"

/**
 * @brief Multiply a secret polynomial by a PUBLIC one modulo \f$X^n - 1\f$.
 *
 * WARNING: v2 MUST be public (h, s or u in HQC): it is unmasked internally.
 * The product is computed share-wise (no randomness, no refresh): NI only,
 * there is a share-wise path from v1 to o. The caller must cut it (in hqc.c,
 * the output always goes to MSK_vect_add, which refreshes its inputs).
 *
 * @param[out] [o] \f$v_1 \times v_2\f$ product, array of VEC_N_SIZE_64
 * N_SHARES-shares 64-bits boolean-masked values
 * @param[in] [v1] Secret polynomial operand, array of VEC_N_SIZE_64
 * N_SHARES-shares 64-bits boolean-masked values
 * @param[in] [v2] PUBLIC polynomial operand, array of VEC_N_SIZE_64
 * N_SHARES-shares 64-bits boolean-masked values
 */
void MSK_vect_mul(MSK_uint64_t o[VEC_N_SIZE_64], MSK_uint64_t v1[VEC_N_SIZE_64],
                  MSK_uint64_t v2[VEC_N_SIZE_64]);

#endif
