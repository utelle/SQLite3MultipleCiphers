/*
** Name:        libchacha20.c
** Purpose:     Amalgamation of chacha20 and poly1305 code from the libsodium library
** Copyright:   (c) 2026 Ulrich Telle
** SPDX-License-Identifier: MIT
*/

/* Namespacing to avoid conflicts with libsodium */

#define crypto_stream_chacha20_xor_ic                         sqlite3mc_crypto_stream_chacha20_xor_ic
#define crypto_stream_chacha20_ietf_xor_ic                    sqlite3mc_crypto_stream_chacha20_ietf_xor_ic
#define crypto_stream_chacha20_ietf_ext_xor_ic                sqlite3mc_crypto_stream_chacha20_ietf_ext_xor_ic
#define crypto_stream_chacha20_ietf_ext                       sqlite3mc_crypto_stream_chacha20_ietf_ext
#define crypto_stream_chacha20_pick_best_implementation       sqlite3mc_crypto_stream_chacha20_pick_best_implementation
#define crypto_stream_chacha20_ref_implementation             sqlite3mc_crypto_stream_chacha20_ref_implementation
#define crypto_stream_chacha20_dolbeau_ssse3_implementation   sqlite3mc_crypto_stream_chacha20_dolbeau_ssse3_implementation
#define crypto_stream_chacha20_dolbeau_avx2_implementation    sqlite3mc_crypto_stream_chacha20_dolbeau_avx2_implementation
#define crypto_stream_chacha20_dolbeau_avx512_implementation  sqlite3mc_crypto_stream_chacha20_dolbeau_avx512_implementation
#define crypto_stream_chacha20_dolbeau_neon_implementation    sqlite3mc_crypto_stream_chacha20_dolbeau_neon_implementation
#define crypto_onetimeauth_poly1305_donna_implementation      sqlite3mc_crypto_onetimeauth_poly1305_donna_implementation
#define crypto_onetimeauth_poly1305_sse2_implementation       sqlite3mc_crypto_onetimeauth_poly1305_sse2_implementation

#ifndef SODIUM_API
#if defined(__GNUC__) || defined(__clang__)
/* Internal linkage; "unused" avoids warnings for tables/functions not referenced in every configuration */
#define SODIUM_API static __attribute__((unused))
#else
#define SODIUM_API static
#endif
#endif

#define SODIUM_STATIC

static void
sodium_misuse()
{
  /*
  ** This function does intentionally nothing.
  ** It is called from sodium code, if the message length exceeds
  ** the allowed maximum.
  ** This never happens in the SQLite3MC context, because we are
  ** dealing at most with 64k pages.
  */
}

static void
randombytes_buf(void* const buf, const size_t size)
{
  /* We use our own random number generator */
  chacha20_rng(buf, size);
}

static void
sodium_memzero(void* const pnt, const size_t len)
{
  /* We use our own function to securely zero out memory */
  sqlite3mcSecureZeroMemory(pnt, len);
}

/*
** Context structure for Sodium's ChaCha20 implementation
** Definition moved here from the individual implementation files.
*/
typedef struct chacha_ctx {
  uint32_t input[16];
} chacha_ctx;

#include "src/stream_chacha20.c"
#include "src/onetimeauth_poly1305.c"

#undef SODIUM_STATIC
#undef CRYPTO_ALIGN
