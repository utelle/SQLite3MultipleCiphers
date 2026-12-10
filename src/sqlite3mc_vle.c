/*
** Name:        sqlite3mc_vle.c
** Purpose:     Value Level Encryption extension for SQLite
** Author:      Ulrich Telle
** Created:     2026-07-17
** Copyright:   (c) 2026-2026 Ulrich Telle
** License:     MIT
*/

/*
** This extension implements "Value Level Encryption" (VLE).
** Currently, 2 encryption algorithms are supported: chacha20 and ascon128.
** The implementation accesses functions provided by the corresponding
** cipher schemes. Therefore it can be compiled only, if at least one
** cipher scheme is enabled. To use both encryption algorithms, both
** cipher schemes need to be enabled.
*/
#if HAVE_CIPHER_CHACHA20 || HAVE_CIPHER_ASCON128

#include <sqlite3ext.h>
SQLITE_EXTENSION_INIT1
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

#define VLE_MAGIC_NUM    0x1CAFEBA9

#define VLE_MAGIC        0xEC
/*
** Format versions:
**   1 (legacy): scope only used as initial OTK content; ASCON ignores it
**               completely, ChaCha20 only mixes it in via a known XOR delta.
**   2 (current): scope is bound to a derived subkey (see vle_deriveSubkey).
*/
#define VLE_VERSION_LEGACY 1
#define VLE_VERSION        2
#define VLE_DEFAULT_ALGO CODEC_TYPE_CHACHA20
#define VLE_OTK_LEN      64
#define VLE_KEY_LEN      32
#define VLE_SUBKEY_LEN   32
#define VLE_SALT_LEN     16
#define VLE_NONCE_LEN    16
#define VLE_TAG_LEN      16
#define VLE_KEY_ID_LEN    8

typedef struct _VleContext
{
  unsigned char key[VLE_KEY_LEN];
  unsigned char salt[VLE_SALT_LEN];
  size_t  keyLen;
  uint8_t algorithm;
  uint8_t flags;
  uint8_t nonceLen;
  uint8_t tagLen;
  uint8_t allowLegacy;   /* 1 = values in format version 1 can still be decrypted */
} VleContext;

typedef struct _VleHeader
{
  uint8_t magic;
  uint8_t version;
  uint8_t algorithm;
  uint8_t flags;
} VleHeader;

// ----------------- Function Prototypes -----------------

static VleContext* vle_getContext(sqlite3* db);

static int vle_packValue(sqlite3_value* val, unsigned char** out, int* out_len);
static int vle_unpackValue(sqlite3_context* ctx, VleHeader* header, const unsigned char* buf, int len);

static uint32_t vle_readU32BE(const unsigned char* p);
static void vle_writeU64BE(unsigned char* p, uint64_t v);
static uint64_t vle_readU64BE(const unsigned char* p);

static void vle_parseHeader(const unsigned char* buffer, VleHeader* hdr);
static int vle_getScope(sqlite3_value* argv, int strict, const unsigned char** scope, int* scopeLen);

static void vle_setKey(sqlite3_context* ctx, int argc, sqlite3_value** argv);
static void vle_encrypt(sqlite3_context* ctx, int argc, sqlite3_value** argv);
static void vle_decrypt(sqlite3_context* ctx, int argc, sqlite3_value** argv);
static void vle_version(sqlite3_context* ctx, int argc, sqlite3_value** argv);

/* Built-in extensions (see sqlite3mc.c) define SQLITE_API_EXT as static */
#ifndef SQLITE_API_EXT
#define SQLITE_API_EXT SQLITE_API
#endif
SQLITE_API_EXT int sqlite3_vle_init(sqlite3* db, char** pzErrMsg, const sqlite3_api_routines* pApi);

static uint32_t
vle_readU32BE(const unsigned char* p)
{
  return   ((uint32_t) p[3] <<  0)
         | ((uint32_t) p[2] <<  8)
         | ((uint32_t) p[1] << 16)
         | ((uint32_t) p[0] << 24);
}

static void
vle_writeU64BE(unsigned char* p, uint64_t v)
{
  p[7] = (v >>  0) & 0xFF;
  p[6] = (v >>  8) & 0xFF;
  p[5] = (v >> 16) & 0xFF;
  p[4] = (v >> 24) & 0xFF;
  p[3] = (v >> 32) & 0xFF;
  p[2] = (v >> 40) & 0xFF;
  p[1] = (v >> 48) & 0xFF;
  p[0] = (v >> 56) & 0xFF;
}

static uint64_t
vle_readU64BE(const unsigned char* p)
{
  return   ((uint64_t) p[7] <<  0)
         | ((uint64_t) p[6] <<  8)
         | ((uint64_t) p[5] << 16)
         | ((uint64_t) p[4] << 24)
         | ((uint64_t) p[3] << 32)
         | ((uint64_t) p[2] << 40)
         | ((uint64_t) p[1] << 48)
         | ((uint64_t) p[0] << 56);
}


static void
vle_parseHeader(const unsigned char* buffer, VleHeader* hdr)
{
  hdr->magic     = buffer[0];
  hdr->version   = buffer[1];
  hdr->algorithm = buffer[2];
  hdr->flags     = buffer[3];
}

/* Option parser */

typedef int (*VleOptionSetter)(const char* value, size_t valueLength, void* target);

typedef struct
{
  const char* name;
  VleOptionSetter  setter;
  void* target;
} VleOptionDef;


/*
** Find an option definition.
**
** Unknown options are deliberately ignored.
*/
static const VleOptionDef*
vle_findOption(const VleOptionDef* table, const char* name, int nameLength)
{
  const VleOptionDef* opt;
  for (opt = table; opt->name != 0; opt++)
  {
    if (strlen(opt->name) != nameLength)
      continue;
    if (sqlite3_strnicmp(opt->name, name, nameLength) == 0)
      return opt;
  }
  return 0;
}

/*
** Generic integer setter.
*/
static int
vle_optionSetInt(const char* value, size_t valueLength, void* target)
{
  i64 v;
  char buffer[64];

  /*
  ** sqlite3DecOrHexToI64() expects a zero terminated string.
  ** The option parser itself does not require one, therefore only
  ** the value part is copied temporarily.
  */
  if (valueLength >= sizeof(buffer))
    return SQLITE_ERROR;

  memcpy(buffer, value, valueLength);
  buffer[valueLength] = 0;

  if (sqlite3DecOrHexToI64(buffer, &v))
    return SQLITE_ERROR;
  if (v < 0 || v > 0x7fffffff)
    return SQLITE_ERROR;

  *(int*)target = (int)v;

  return SQLITE_OK;
}

/*
** Parse option string.
**
** Format:
**
**     name=value,name=value,...
**
** Unknown names are ignored.
*/
static int
vle_parseOptions(const char* options, size_t optionsLength, const VleOptionDef* table)
{
  const char* p = options;
  const char* end = options + optionsLength;

  while (p < end)
  {
    const char* nameStart = p;
    const char* nameEnd;
    const char* valueStart;
    const char* valueEnd;

    while (p < end && *p != '=' && *p != ',')
      p++;

    if (p == end || *p != '=')
      return SQLITE_ERROR;

    nameEnd = p++;

    valueStart = p;

    while (p < end && *p != ',')
      p++;

    valueEnd = p;

    const VleOptionDef* opt = vle_findOption(table, nameStart, (int)(nameEnd - nameStart));

    if (opt != 0 && opt->setter != 0)
    {
      int rc = opt->setter(valueStart, (size_t)(valueEnd - valueStart), opt->target);

      if (rc != SQLITE_OK)
        return rc;
    }

    if (p < end)
      p++; /* skip comma */
  }

  return SQLITE_OK;
}

/*
** Retrieve the bytes of a TEXT or BLOB argument (passphrase, salt).
**
** TEXT is always read as UTF-8 (sqlite3_value_text), independent of the text
** encoding of the database, so that the derived key is the same in UTF-8 and
** UTF-16 databases. BLOB is read as is. The conversion function is called
** before sqlite3_value_bytes(), because the conversion determines the length.
*/
static int
vle_getValueBytes(sqlite3_value* val, const unsigned char** p, int* len)
{
  if (sqlite3_value_type(val) == SQLITE_TEXT)
  {
    *p = (const unsigned char*) sqlite3_value_text(val);
    *len = sqlite3_value_bytes(val);
    if (*p == NULL) return SQLITE_NOMEM;
  }
  else
  {
    /*
    ** No conversion takes place for a BLOB, so the length can (and must) be
    ** asked for first: if the expansion of a zeroblob fails, the value is
    ** turned into NULL and sqlite3_value_bytes() reports 0 afterwards.
    */
    *len = sqlite3_value_bytes(val);
    *p = (const unsigned char*) sqlite3_value_blob(val);
    if (*p == NULL && *len > 0) return SQLITE_NOMEM;
    /* An empty BLOB yields NULL; never hand a NULL pointer on (memcpy etc. must not get NULL, even for length 0) */
    if (*p == NULL) *p = (const unsigned char*) "";
  }
  return SQLITE_OK;
}

#define VLE_DEFAULT_SCOPE "@vle:default-scope"

/*
** Retrieve the scope, or the default scope if none (or an empty one) is given.
**
** strict == 0 (legacy format 1): TEXT and BLOB are read via sqlite3_value_blob()
**   exactly as in the released version (for TEXT this yields the bytes in the
**   database encoding), any other type silently selects the default scope.
**   Needed to remain able to read existing values.
**
** strict != 0 (format 2): TEXT, BLOB, INTEGER and NULL are accepted.
**   - TEXT is always used as UTF-8 (sqlite3_value_text), independent of the
**     text encoding of the database, so that a scope is the same bytes in
**     UTF-8 and UTF-16 databases and survives moving data between them.
**   - BLOB is used as is.
**   - INTEGER is used as its canonical decimal text in UTF-8, i.e. exactly
**     as UTF-8 CAST(scope AS TEXT) would deliver it. Hence the INTEGER 42 and
**     the TEXT '42' denote the same scope.
**   - FLOAT is rejected, because its text representation is not a stable,
**     canonical encoding.
**
** Note: sqlite3_value_text()/_blob() must be called before sqlite3_value_bytes()
** because the conversion determines the length.
*/
static int
vle_getScope(sqlite3_value* argv, int strict, const unsigned char** scope, int* scopeLen)
{
  /* Retrieve scope if given, otherwise set default scope */
  *scope = NULL;
  *scopeLen = 0;
  if (argv != NULL)
  {
    int scope_type = sqlite3_value_type(argv);
    if (scope_type == SQLITE_BLOB || (scope_type == SQLITE_TEXT && !strict))
    {
      /* Order of the two calls as in the released version (legacy TEXT scopes) */
      *scopeLen = sqlite3_value_bytes(argv);
      *scope = (const unsigned char*) sqlite3_value_blob(argv);
      if (*scope == NULL && *scopeLen > 0)
      {
        /* zeroblob that could not be expanded: do not fall back to the default scope */
        return SQLITE_NOMEM;
      }
    }
    else if (strict && (scope_type == SQLITE_TEXT || scope_type == SQLITE_INTEGER))
    {
      *scope = (const unsigned char*) sqlite3_value_text(argv);
      if (*scope == NULL)
      {
        return SQLITE_NOMEM;
      }
      *scopeLen = sqlite3_value_bytes(argv);
    }
    else if (scope_type != SQLITE_NULL && strict)
    {
      return SQLITE_MISUSE;
    }
  }
  if (*scopeLen == 0 || *scope == NULL)
  {
    if (!strict)
    {
      /*
      ** Format 1 as written by release 2.6.x: the default scope was never
      ** applied there (it tested the pointer scopeLen, not its value), so a
      ** missing, empty or non-TEXT/BLOB scope is the empty string.
      */
      *scope = (const unsigned char*) "";
      *scopeLen = 0;
      return SQLITE_OK;
    }
    *scopeLen = (int) strlen(VLE_DEFAULT_SCOPE);
    *scope = (const unsigned char*) VLE_DEFAULT_SCOPE;
  }
  return SQLITE_OK;
}

/*
** Derive the per-scope subkey (format version 2):
**
**   subkey = SHA-512( label || algorithm || key || SHA-512(scope) )[0..31]
**
** All fields have a fixed length (the key length is determined by the
** algorithm), the concatenation is therefore unambiguous. The scope is hashed
** first so that scopes of arbitrary length can not cause ambiguity.
*/
static const unsigned char VLE_KDF_LABEL[16] = "sqlite3mc-vle-v2"; /* no terminating NUL */

static void
vle_deriveSubkey(const VleContext* ctx,
                 const unsigned char* scope, int scopeLen,
                 unsigned char* subkey /* VLE_SUBKEY_LEN bytes */)
{
  unsigned char in[sizeof(VLE_KDF_LABEL) + 1 + VLE_KEY_LEN + SHA512_DIGEST_SIZE];
  unsigned char out[SHA512_DIGEST_SIZE];
  size_t keyLen = (ctx->keyLen <= VLE_KEY_LEN) ? ctx->keyLen : VLE_KEY_LEN;
  size_t n = 0;

  memcpy(in + n, VLE_KDF_LABEL, sizeof(VLE_KDF_LABEL));
  n += sizeof(VLE_KDF_LABEL);
  in[n++] = ctx->algorithm;
  memcpy(in + n, ctx->key, keyLen);
  n += keyLen;
  sha512(scope, scopeLen, in + n);
  n += SHA512_DIGEST_SIZE;

  sha512(in, (unsigned int)n, out);
  memcpy(subkey, out, VLE_SUBKEY_LEN);

  sqlite3mcSecureZeroMemory(in, sizeof(in));
  sqlite3mcSecureZeroMemory(out, sizeof(out));
}

/*
** Encrypt always writes the current format version (VLE_VERSION).
*/
static void
vle_aeadEncrypt(const VleContext* ctx,
                const unsigned char* data, int dataLen,
                unsigned char* ctext, int ctextLen,
                unsigned char* tag, int tagLen,
                unsigned char* nonce, int nonceLen,
                const unsigned char* scope, int scopeLen)
{
  uint8_t otk[VLE_OTK_LEN];
  uint8_t subkey[VLE_SUBKEY_LEN];
  memset(otk, 0, sizeof(otk));
  vle_deriveSubkey(ctx, scope, scopeLen, subkey);

  switch (ctx->algorithm)
  {
#if HAVE_CIPHER_ASCON128    
    case CODEC_TYPE_ASCON128:
    {
      chacha20_rng(nonce, nonceLen);
      AsconGenOtk(otk, subkey, nonce, VLE_MAGIC_NUM);

      ascon_aead_encrypt(ctext, tag, ctext, ctextLen,
                         data, dataLen, nonce, otk);
      break;
    }
#endif
    case CODEC_TYPE_CHACHA20:
    default:
    {
      uint32_t counter;
      do
      {
        chacha20_rng(nonce, nonceLen);
        counter = vle_readU32BE(nonce + nonceLen - 4) ^ (uint32_t) VLE_MAGIC_NUM;
      }
      while (chacha20_counter_wraps(counter + 1, ctextLen));
      /* otk is all zero, so this yields pure keystream under the subkey */
      chacha20_xor(otk, VLE_OTK_LEN, subkey, nonce, counter);

      chacha20_xor(ctext, ctextLen, otk + 32, nonce, counter + 1);
      poly1305(data, dataLen + ctextLen, otk, tag);
      break;
    }
  }
  sqlite3mcSecureZeroMemory(otk, sizeof(otk));
  sqlite3mcSecureZeroMemory(subkey, sizeof(subkey));
}

/*
** Decrypt supports the current version and (read-only) the legacy version 1.
** The v1 code path is bit-exact with the previously released behavior.
*/
static int
vle_aeadDecrypt(const VleContext* ctx, int version,
                const unsigned char* data, int dataLen,
                unsigned char* ctext, int ctextLen,
                const unsigned char* tag, int tagLen,
                const unsigned char* nonce, int nonceLen,
                const unsigned char* scope, int scopeLen)
{
  int rc = SQLITE_OK;
  uint8_t otk[VLE_OTK_LEN];
  uint8_t subkey[VLE_SUBKEY_LEN];
  const uint8_t* key = ctx->key;

  memset(otk, 0, sizeof(otk));
  memset(subkey, 0, sizeof(subkey));

  if (version == VLE_VERSION_LEGACY)
  {
    unsigned char digest[SHA512_DIGEST_SIZE];
    sha512(scope, scopeLen, digest);
    memcpy(otk, digest, VLE_OTK_LEN);
    sqlite3mcSecureZeroMemory(digest, sizeof(digest));
  }
  else if (version == VLE_VERSION)
  {
    vle_deriveSubkey(ctx, scope, scopeLen, subkey);
    key = subkey;
  }
  else
  {
    sqlite3mcSecureZeroMemory(otk, sizeof(otk));
    return SQLITE_ERROR;
  }

  switch (ctx->algorithm)
  {
#if HAVE_CIPHER_ASCON128    
    case CODEC_TYPE_ASCON128:
    {
      AsconGenOtk(otk, key, nonce, VLE_MAGIC_NUM);

      int tagOk = ascon_aead_decrypt(ctext, ctext, ctextLen,
                                     data, dataLen,
                                     tag, nonce, otk);
      if (tagOk != 0)
      {
        rc = SQLITE_CORRUPT;
      }
      break;
    }
#endif
    case CODEC_TYPE_CHACHA20:
    {
      uint8_t tagCalc[16];
      uint32_t counter = vle_readU32BE(nonce + nonceLen - 4) ^ VLE_MAGIC_NUM;
      chacha20_xor(otk, VLE_OTK_LEN, key, nonce, counter);

      poly1305(data, dataLen + ctextLen, otk, tagCalc);
      chacha20_xor(ctext, ctextLen, otk + 32, nonce, counter + 1);
      /* Verify the MAC */
      if (poly1305_tagcmp(tag, tagCalc))
      {
        rc = SQLITE_CORRUPT;
      }
      break;
    }
    default:
      rc = SQLITE_ERROR;
      break;
  }

  /* Never leave unauthenticated plaintext behind */
  if (rc != SQLITE_OK)
  {
    sqlite3mcSecureZeroMemory(ctext, ctextLen);
  }
  sqlite3mcSecureZeroMemory(otk, sizeof(otk));
  sqlite3mcSecureZeroMemory(subkey, sizeof(subkey));
  return rc;
}

static const char* VLE_CONTEXT_KEY = "vle_context";

// ---------- Helper Functions ----------

static void vle_freeContext(void* ctx)
{
  sqlite3mcSecureZeroMemory(ctx, sizeof(VleContext));
  sqlite3_free(ctx);
}

static VleContext* vle_getContext(sqlite3* db)
{
  VleContext* ctx = sqlite3_get_clientdata(db, VLE_CONTEXT_KEY);
  if (!ctx)
  {
    ctx = sqlite3_malloc(sizeof(VleContext));
    if (ctx != NULL)
    {
      memset(ctx, 0, sizeof(VleContext));
      ctx->algorithm = CODEC_TYPE_CHACHA20;
      ctx->flags = 0;
      ctx->nonceLen = VLE_NONCE_LEN;
      ctx->tagLen = VLE_TAG_LEN;
      ctx->allowLegacy = 1;   /* default until a later release switches it to 0 */
      if (sqlite3_set_clientdata(db, VLE_CONTEXT_KEY, ctx, vle_freeContext) != SQLITE_OK)
      {
        /*
        ** On failure (SQLITE_NOMEM) SQLite has already invoked the destructor
        ** on ctx, so the memory is gone (and wiped). It must not be freed
        ** or used again here; callers handle NULL as out-of-memory.
        */
        ctx = NULL;
      }
    }
  }
  return ctx;
}

// ---------- Payload Packing / Unpacking ----------

static int
vle_packValue(sqlite3_value* val, unsigned char** out, int* out_len)
{
  int type = sqlite3_value_type(val);
  unsigned char tmp[8];
  const void* payload = NULL;
  uint32_t payloadLen = 0;

  switch(type)
  {
    case SQLITE_NULL:
      payloadLen = 0;
      break;
    case SQLITE_INTEGER:
    {
      int64_t v = sqlite3_value_int64(val);
      vle_writeU64BE(tmp, (uint64_t) v);
      payload = tmp;
      payloadLen = 8;
      break;
    }
    case SQLITE_FLOAT:
    {
      double d = sqlite3_value_double(val);
      uint64_t bits;
      memcpy(&bits, &d, 8);
      vle_writeU64BE(tmp, bits);
      payload = tmp;
      payloadLen = 8;
      break;
    }
    case SQLITE_TEXT:
      /* The conversion to UTF-8 determines the length: text before bytes */
      payload = sqlite3_value_text(val);
      if (payload == NULL)
      {
        return SQLITE_NOMEM;
      }
      payloadLen = sqlite3_value_bytes(val);
      break;
    case SQLITE_BLOB:
      /*
      ** A zeroblob is expanded by sqlite3_value_blob, which can fail. The
      ** value is NULL afterwards (length 0), so the length is taken before.
      */
      payloadLen = sqlite3_value_bytes(val);
      payload = sqlite3_value_blob(val);
      if (payload == NULL && payloadLen > 0)
      {
        return SQLITE_NOMEM;
      }
      break;
    default:
      return SQLITE_MISUSE;
  }

  if (payloadLen > 0)
  {
    *out = sqlite3_malloc(payloadLen);
    if (!*out)
    {
      return SQLITE_NOMEM;
    }
    memcpy(*out, payload, payloadLen);
    *out_len = payloadLen;
  }
  return SQLITE_OK;
}

static int
vle_unpackValue(sqlite3_context* ctx, VleHeader* hdr, const unsigned char* buffer, int len)
{
  uint8_t type = buffer[0];
  uint32_t payloadLen = len;

  const unsigned char* payload = buffer+1;

  switch (type)
  {
    case SQLITE_NULL:
      sqlite3_result_null(ctx);
      break;

    case SQLITE_INTEGER:
    {
      if (payloadLen != 8) return SQLITE_CORRUPT;
      int64_t v = (int64_t) vle_readU64BE(payload);
      sqlite3_result_int64(ctx, v);
      break;
    }

    case SQLITE_FLOAT:
    {
      if (payloadLen != 8) return SQLITE_CORRUPT;
      uint64_t bits = vle_readU64BE(payload);
      double d;
      memcpy(&d, &bits, 8);
      sqlite3_result_double(ctx, d);
      break;
    }

    case SQLITE_TEXT:
      if (payloadLen > 0)
      {
        sqlite3_result_text(ctx, (const char*) payload, payloadLen, SQLITE_TRANSIENT);
      }
      else
      {
        sqlite3_result_text(ctx, "", payloadLen, SQLITE_TRANSIENT);
      }
  break;

    case SQLITE_BLOB:
      if (payloadLen > 0)
      {
        sqlite3_result_blob(ctx, payload, payloadLen, SQLITE_TRANSIENT);
      }
      else
      {
        sqlite3_result_zeroblob(ctx, 0);
      }
      break;

    default:
      return SQLITE_CORRUPT;
  }

  return SQLITE_OK;
}

// ---------- SQL Functions ----------

static void vle_setKey(sqlite3_context* ctx, int argc, sqlite3_value** argv)
{
  VleContext vleNew;
  sqlite3* db = sqlite3_context_db_handle(ctx);
  VleContext* vle = vle_getContext(db);
  if (vle == NULL)
  {
    sqlite3_result_error_nomem(ctx);
    return;
  }

  /* Copy current VLE context to temporary context */
  vleNew = *vle;

  if (argc < 1)
  {
    sqlite3_result_error(ctx, "The key parameter is required", -1);
    return;
  }

  /* Passphrase type must be TEXT or BLOB */
  int pswdType = sqlite3_value_type(argv[0]);
  if (pswdType != SQLITE_TEXT && pswdType != SQLITE_BLOB)
  {
    sqlite3_result_error(ctx, "The passphrase parameter must have type TEXT or BLOB", -1);
    return;
  }

  /* Salt */
  static unsigned char* saltDefault = (unsigned char*) "vle:default-salt";
  int saltLen = 0;
  const unsigned char* salt = NULL;
  if (argc >= 2)
  {
    int saltType = sqlite3_value_type(argv[1]);
    if (saltType == SQLITE_TEXT || saltType == SQLITE_BLOB || saltType == SQLITE_NULL)
    {
      if (saltType != SQLITE_NULL)
      {
        if (vle_getValueBytes(argv[1], &salt, &saltLen) != SQLITE_OK)
        {
          sqlite3_result_error_nomem(ctx);
          return;
        }
      }
    }
    else
    {
      sqlite3_result_error(ctx, "The salt parameter must have type TEXT or BLOB, but can be NULL", -1);
      return;
    }
  }
  if (saltLen == 0)
  {
    salt = saltDefault;
    saltLen = (int) strlen((const char*) salt);
  }

  unsigned char digest[SHA256_DIGEST_SIZE];
  sha256(salt, saltLen, digest);
  memcpy(vleNew.salt, digest, sizeof(vleNew.salt));

  /* Algorithm */
  vleNew.algorithm = CODEC_TYPE_CHACHA20;
  if (argc >= 3)
  {
    int algorithmType = sqlite3_value_type(argv[2]);
    if (algorithmType == SQLITE_TEXT)
    {
      const char* algorithm = (const char*) sqlite3_value_text(argv[2]);
      if (sqlite3_stricmp(algorithm, "chacha20") == 0)
      {
        vleNew.algorithm = CODEC_TYPE_CHACHA20;
      }
      else if (sqlite3_stricmp(algorithm, "ascon128") == 0)
      {
        vleNew.algorithm = CODEC_TYPE_ASCON128;
      }
      else
      {
        sqlite3_result_error(ctx, "Unsupported cipher type", -1);
        return;
      }
    }
    else
    {
      sqlite3_result_error(ctx, "The algorithm parameter must have type TEXT", -1);
      return;
    }
  }

  /* Options */
  int optionsLen = 0;
  char* options = NULL;
  if (argc >= 4)
  {
    int optionsType = sqlite3_value_type(argv[3]);
    if (optionsType == SQLITE_TEXT)
    {
      optionsLen = sqlite3_value_bytes(argv[3]);
    }
    else
    {
      sqlite3_result_error(ctx, "The options parameter must have type TEXT", -1);
      return;
    }
    if (optionsLen > 0)
    {
      options = sqlite3_malloc(optionsLen);
      if (!options)
      {
        sqlite3_result_error_nomem(ctx);
        return;
      }
      memcpy(options, sqlite3_value_text(argv[3]), (size_t) optionsLen);
    }
  }

  char optionsUsed[256] = "";
  int pswdLen = 0;
  const unsigned char* pswd = NULL;
  if (vle_getValueBytes(argv[0], &pswd, &pswdLen) != SQLITE_OK)
  {
    sqlite3_free(options);
    sqlite3_result_error_nomem(ctx);
    return;
  }

  /*
  ** Option "legacy": 1 = values in legacy format version 1 can still be
  ** decrypted (default), 0 = they are rejected. Releases that predate this
  ** option ignore it, because unknown options are skipped by the parser.
  */
  int allowLegacy = vle->allowLegacy;

  switch (vleNew.algorithm)
  {
#if HAVE_CIPHER_CHACHA20
  case CODEC_TYPE_CHACHA20:
    {
      int kdfIter = CHACHA20_KDF_ITER_DEFAULT;
      const VleOptionDef chacha20KeyOptions[] =
      {
          { "kdf_iter", vle_optionSetInt, &kdfIter },
          { "legacy",   vle_optionSetInt, &allowLegacy },
          { 0,          0,                0        }
      };
      if (vle_parseOptions(options, optionsLen, chacha20KeyOptions) != SQLITE_OK)
      {
        sqlite3_result_error(ctx, "Option string malformed", -1);
        sqlite3_free(options);
        return;
      }
      if (kdfIter < 1)
      {
        kdfIter = CHACHA20_KDF_ITER_DEFAULT;
      }
      sqlite3_snprintf(sizeof(optionsUsed), optionsUsed, "kdf_iter=%d", kdfIter);
      fastpbkdf2_hmac_sha256(pswd, pswdLen,
                             vleNew.salt, SALTLENGTH_CHACHA20,
                             kdfIter,
                             vleNew.key, KEYLENGTH_CHACHA20);
      vleNew.keyLen = KEYLENGTH_CHACHA20;
      break;
  }
#endif
#if HAVE_CIPHER_ASCON128
    case CODEC_TYPE_ASCON128:
    {
      int kdfIter = ASCON128_KDF_ITER_DEFAULT;
      const VleOptionDef ascon128KeyOptions[] =
      {
          { "kdf_iter", vle_optionSetInt, &kdfIter },
          { "legacy",   vle_optionSetInt, &allowLegacy },
          { 0,          0,                0        }
      };
      if (vle_parseOptions(options, optionsLen, ascon128KeyOptions) != SQLITE_OK)
      {
        sqlite3_result_error(ctx, "Option string malformed", -1);
        sqlite3_free(options);
        return;
      }
      if (kdfIter < 1)
      {
        kdfIter = ASCON128_KDF_ITER_DEFAULT;
      }
      sqlite3_snprintf(sizeof(optionsUsed), optionsUsed, "kdf_iter=%d", kdfIter);
      ascon_pbkdf2(vleNew.key, KEYLENGTH_ASCON128,
                   (const uint8_t*) pswd, pswdLen,
                   vleNew.salt, SALTLENGTH_ASCON128, kdfIter);
      vleNew.keyLen = KEYLENGTH_ASCON128;
      break;
    }
#endif
    default:
      sqlite3_result_error(ctx, "Selected algorithm not supported", -1);
      sqlite3_free(options);
      return;
  }

  vleNew.allowLegacy = (allowLegacy != 0);

  char* result = sqlite3_mprintf("Ok. Options(%s)", optionsUsed);
  if (result != NULL)
  {
    sqlite3_result_text(ctx, result, -1, sqlite3_free);
    /* Update VLE context of the connection, only if the call succeeds */
    *vle = vleNew;
  }
  else
  {
    sqlite3_result_error_nomem(ctx);
  }
  sqlite3_free(options);

  /* Do not leave key material on the stack */
  sqlite3mcSecureZeroMemory(&vleNew, sizeof(vleNew));
  sqlite3mcSecureZeroMemory(digest, sizeof(digest));
}

static void
vle_encrypt(sqlite3_context* ctx, int argc, sqlite3_value** argv)
{
  sqlite3* db = sqlite3_context_db_handle(ctx);
  VleContext* vle = vle_getContext(db);
  if (vle == NULL)
  {
    sqlite3_result_error_nomem(ctx);
    return;
  }
  if (argc < 1)
  {
    sqlite3_result_error(ctx, "sqlite3mc_vle_encrypt requires a value", -1);
    return;
  }
  if (vle->keyLen == 0)
  {
    sqlite3_result_error(ctx, "VLE key not set", -1);
    return;
  }

  /* Retrieve scope if given, otherwise set default scope (strict: format 2) */
  int scopeLen = 0;
  const unsigned char* scope = NULL;
  int scopeRc = vle_getScope((argc > 1) ? argv[1] : NULL, 1, &scope, &scopeLen);
  if (scopeRc != SQLITE_OK)
  {
    if (scopeRc == SQLITE_NOMEM)
      sqlite3_result_error_nomem(ctx);
    else
      sqlite3_result_error(ctx, "Scope must be TEXT, BLOB, INTEGER or NULL", -1);
    return;
  }

  /* Pack Value */
  unsigned char* payload = NULL;
  int payloadLen = 0;
  const int valueType = sqlite3_value_type(argv[0]);
  int packRc = vle_packValue(argv[0], &payload, &payloadLen);
  if (packRc != SQLITE_OK)
  {
    if (packRc == SQLITE_NOMEM)
      sqlite3_result_error_nomem(ctx);
    else
      sqlite3_result_error(ctx, "sqlite3mc_vle_encrypt: Failed to pack value", -1);
    return;
  }

  // Determine length of nonce and tag and total length
  int nonceLen = vle->nonceLen;
  int tagLen = vle->tagLen;
  int totalLen = sizeof(VleHeader) + nonceLen + 1 + payloadLen + tagLen;

  /* Allocate memory for buffer */
  unsigned char* buffer = sqlite3_malloc(totalLen);
  if (!buffer)
  {
    sqlite3mcSecureZeroMemory(payload, payloadLen);
    sqlite3_free(payload);
    sqlite3_result_error_nomem(ctx);
    return;
  }

  /* Fill header */
  buffer[0] = VLE_MAGIC;
  buffer[1] = VLE_VERSION;
  buffer[2] = vle->algorithm;
  buffer[3] = vle->flags;

  /* Define positions in output buffer */
  unsigned char* nonce = buffer + sizeof(VleHeader);
  unsigned char* ciphertext = nonce + nonceLen;
  unsigned char* tag = ciphertext + payloadLen + 1;

  /* Output SQLite value type and value */
  ciphertext[0] = (uint8_t) valueType;
  if (payloadLen > 0)
  {
    memcpy(ciphertext + 1, payload, payloadLen);
  }

  /* Encrypt */
  vle_aeadEncrypt(vle,
                  buffer, sizeof(VleHeader) + nonceLen,
                  ciphertext, payloadLen + 1,
                  tag, tagLen, nonce, nonceLen,
                  scope, scopeLen);

  sqlite3_result_blob(ctx, buffer, totalLen, sqlite3_free);
  sqlite3mcSecureZeroMemory(payload, payloadLen);
  sqlite3_free(payload);
}

static void
vle_decrypt(sqlite3_context* ctx, int argc, sqlite3_value** argv)
{
  sqlite3* db = sqlite3_context_db_handle(ctx);
  VleContext* vle = vle_getContext(db);
  if (vle == NULL)
  {
    sqlite3_result_error_nomem(ctx);
    return;
  }

  /* Check type of value parameter, must be blob */
  if (argc < 1 || sqlite3_value_type(argv[0]) != SQLITE_BLOB)
  {
    sqlite3_result_error(ctx, "sqlite3mc_vle_decrypt requires a BLOB", -1);
    return;
  }

  /* Check whether key was set */
  if (vle->keyLen == 0)
  {
    sqlite3_result_error(ctx, "VLE key not set", -1);
    return;
  }

  /* Retrieve value */
  int blobLen = sqlite3_value_bytes(argv[0]);
  const unsigned char* blob = (const unsigned char*) sqlite3_value_blob(argv[0]);
  if (blob == NULL && blobLen > 0)
  {
    /* zeroblob that could not be expanded */
    sqlite3_result_error_nomem(ctx);
    return;
  }

  if (blobLen < (int) sizeof(VleHeader) + (int) vle->nonceLen + (int) vle->tagLen + 1)
  {
    sqlite3_result_error(ctx, "Encrypted content too short", -1);
    return;
  }

  /*
  ** Parse header before the scope is evaluated: the format version decides
  ** how the scope is interpreted (strict for version 2, lenient for legacy).
  ** The version byte is authenticated (part of the AEAD input), so it can not
  ** be changed without invalidating the tag.
  */
  VleHeader hdr;
  vle_parseHeader(blob, &hdr);
  int legacy = (hdr.version == VLE_VERSION_LEGACY);
  if (hdr.magic != VLE_MAGIC ||
      (hdr.version != VLE_VERSION && !legacy) ||
      hdr.algorithm != vle->algorithm || hdr.flags != vle->flags)
  {
    sqlite3_result_error(ctx, "Invalid VLE header in encrypted value", -1);
    return;
  }
  if (legacy && !vle->allowLegacy)
  {
    sqlite3_result_error(ctx, "Legacy VLE format (version 1) is disabled", -1);
    return;
  }

  /* Retrieve scope if given, otherwise set default scope */
  int scopeLen = 0;
  const unsigned char* scope = NULL;
  int scopeRc = vle_getScope((argc > 1) ? argv[1] : NULL, !legacy, &scope, &scopeLen);
  if (scopeRc != SQLITE_OK)
  {
    if (scopeRc == SQLITE_NOMEM)
      sqlite3_result_error_nomem(ctx);
    else
      sqlite3_result_error(ctx, "Scope must be TEXT, BLOB, INTEGER or NULL", -1);
    return;
  }

  /* Make writable copy of value */
  unsigned char* buffer = sqlite3_malloc(blobLen);
  if (!buffer)
  {
    sqlite3_result_error_nomem(ctx);
    return;
  }
  memcpy(buffer, blob, blobLen);

  /* Determine required lenghts and offsets */
  int nonceLen = vle->nonceLen;
  int tagLen = vle->tagLen;
  int payloadLen = blobLen - sizeof(VleHeader) - nonceLen - tagLen - 1;

  unsigned char* nonce = buffer + sizeof(VleHeader);
  unsigned char* ciphertext = nonce + nonceLen;
  unsigned char* tag = ciphertext + payloadLen + 1;

  /* Decrypt value and check tag */
  int rc = vle_aeadDecrypt(vle, hdr.version,
                           buffer, sizeof(VleHeader) + nonceLen,
                           ciphertext, payloadLen + 1,
                           tag, tagLen,
                           nonce, nonceLen,
                           scope, scopeLen);
  if (rc != SQLITE_OK)
  {
    sqlite3_result_error(ctx, "AEAD authentication failed", -1);
    sqlite3mcSecureZeroMemory(buffer, blobLen);
    sqlite3_free(buffer);
    return;
  }

  /* Unpack value and set return value */
  if (vle_unpackValue(ctx, &hdr, ciphertext, payloadLen) != SQLITE_OK)
  {
    sqlite3_result_error(ctx, "Decrypted VLE value is corrupt", -1);
  }
  sqlite3mcSecureZeroMemory(buffer, blobLen);
  sqlite3_free(buffer);
}

/*
** sqlite3mc_vle_version(value)
**
** Returns the format version of a VLE encrypted value as INTEGER, or NULL if
** the argument is not a BLOB that looks like a VLE value (wrong type, too
** short, or wrong magic byte). Needs no key and does not verify the
** authentication tag: the result describes the stored format only and says
** nothing about the validity of the value.
**
** Intended for migration and auditing, e.g.
**   SELECT count(*) FROM t WHERE sqlite3mc_vle_version(col) = 1;
*/
static void
vle_version(sqlite3_context* ctx, int argc, sqlite3_value** argv)
{
  if (argc != 1 || sqlite3_value_type(argv[0]) != SQLITE_BLOB)
  {
    sqlite3_result_null(ctx);
    return;
  }

  int blobLen = sqlite3_value_bytes(argv[0]);
  const unsigned char* blob = (const unsigned char*) sqlite3_value_blob(argv[0]);
  if (blob == NULL ||
      blobLen < (int) sizeof(VleHeader) + VLE_NONCE_LEN + VLE_TAG_LEN + 1)
  {
    sqlite3_result_null(ctx);
    return;
  }

  VleHeader hdr;
  vle_parseHeader(blob, &hdr);
  if (hdr.magic != VLE_MAGIC)
  {
    sqlite3_result_null(ctx);
    return;
  }
  sqlite3_result_int(ctx, (int) hdr.version);
}

/*
** ----------------- SQLite Extension Init -----------------
*/

SQLITE_API_EXT
int sqlite3_vle_init(sqlite3* db, char** pzErrMsg, const sqlite3_api_routines* pApi)
{
  SQLITE_EXTENSION_INIT2(pApi);

  /* Define function sqlite3mc_vle_key(passphrase [, salt [, algoritm [, options]]]) */
  sqlite3_create_function(db, "sqlite3mc_vle_key", 1, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                          NULL, vle_setKey, NULL, NULL);
  sqlite3_create_function(db, "sqlite3mc_vle_key", 2, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                          NULL, vle_setKey, NULL, NULL);
  sqlite3_create_function(db, "sqlite3mc_vle_key", 3, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                          NULL, vle_setKey, NULL, NULL);
  sqlite3_create_function(db, "sqlite3mc_vle_key", 4, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                          NULL, vle_setKey, NULL, NULL);

  /* Define function sqlite3mc_vle_encrypt(value [, scope]) */
  sqlite3_create_function(db, "sqlite3mc_vle_encrypt", 1, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                          NULL, vle_encrypt, NULL, NULL);
  sqlite3_create_function(db, "sqlite3mc_vle_encrypt", 2, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                          NULL, vle_encrypt, NULL, NULL);

  /* Define function sqlite3mc_vle_decrypt(value [, scope]) */
  sqlite3_create_function(db, "sqlite3mc_vle_decrypt", 1, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                          NULL, vle_decrypt, NULL, NULL);
  sqlite3_create_function(db, "sqlite3mc_vle_decrypt", 2, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                          NULL, vle_decrypt, NULL, NULL);

  /* Define function sqlite3mc_vle_version(value)
  ** Pure function of its argument, no key access: usable in views, triggers,
  ** generated columns and partial indexes, hence no DIRECTONLY. */
  sqlite3_create_function(db, "sqlite3mc_vle_version", 1,
                          SQLITE_UTF8 | SQLITE_DETERMINISTIC | SQLITE_INNOCUOUS,
                          NULL, vle_version, NULL, NULL);

  return SQLITE_OK;
}

#endif
