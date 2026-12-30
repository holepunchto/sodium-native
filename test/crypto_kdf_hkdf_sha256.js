const test = require('brittle')
const sodium = require('..')

// RFC 5869, appendix A.1 and A.3
const ikm = Buffer.alloc(22, 0x0b)
const vectors = [
  {
    salt: Buffer.from('000102030405060708090a0b0c', 'hex'),
    ctx: Buffer.from('f0f1f2f3f4f5f6f7f8f9', 'hex'),
    prk: Buffer.from('077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5', 'hex'),
    okm: Buffer.from(
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
      'hex'
    )
  },
  {
    salt: Buffer.alloc(0),
    ctx: Buffer.alloc(0),
    prk: Buffer.from('19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04', 'hex'),
    okm: Buffer.from(
      '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8',
      'hex'
    )
  }
]

test('crypto_kdf_hkdf_sha256 constants', function (t) {
  t.is(sodium.crypto_kdf_hkdf_sha256_KEYBYTES, 32)
  t.is(sodium.crypto_kdf_hkdf_sha256_BYTES_MIN, 0)
  t.is(sodium.crypto_kdf_hkdf_sha256_BYTES_MAX, 255 * 32)
})

test('crypto_kdf_hkdf_sha256_extract', function (t) {
  for (const v of vectors) {
    const prk = Buffer.alloc(sodium.crypto_kdf_hkdf_sha256_KEYBYTES)

    sodium.crypto_kdf_hkdf_sha256_extract(prk, v.salt, ikm)
    t.alike(prk, v.prk)
  }

  const prk = Buffer.alloc(sodium.crypto_kdf_hkdf_sha256_KEYBYTES)

  sodium.crypto_kdf_hkdf_sha256_extract(prk, null, ikm)
  t.alike(prk, vectors[1].prk, 'null salt is an empty salt')

  t.exception.all(function () {
    sodium.crypto_kdf_hkdf_sha256_extract(Buffer.alloc(31), null, ikm)
  }, 'prk too short')

  t.exception.all(function () {
    sodium.crypto_kdf_hkdf_sha256_extract(prk, 'salt', ikm)
  }, 'salt not a typed array')

  t.exception.all(function () {
    sodium.crypto_kdf_hkdf_sha256_extract(prk, null, null)
  }, 'ikm not a typed array')
})

test('crypto_kdf_hkdf_sha256_expand', function (t) {
  for (const v of vectors) {
    const out = Buffer.alloc(v.okm.byteLength)

    sodium.crypto_kdf_hkdf_sha256_expand(out, v.ctx, v.prk)
    t.alike(out, v.okm)
  }

  const prk = vectors[0].prk
  const ctx = vectors[0].ctx

  const max = Buffer.alloc(sodium.crypto_kdf_hkdf_sha256_BYTES_MAX)

  sodium.crypto_kdf_hkdf_sha256_expand(max, ctx, prk)
  t.alike(max.subarray(0, 42), vectors[0].okm, 'output length taken from out')

  sodium.crypto_kdf_hkdf_sha256_expand(Buffer.alloc(0), ctx, prk)

  t.exception.all(function () {
    sodium.crypto_kdf_hkdf_sha256_expand(
      Buffer.alloc(sodium.crypto_kdf_hkdf_sha256_BYTES_MAX + 1),
      ctx,
      prk
    )
  }, 'out too long')

  t.exception.all(function () {
    sodium.crypto_kdf_hkdf_sha256_expand(Buffer.alloc(32), null, prk)
  }, 'ctx not a typed array')

  t.exception.all(function () {
    sodium.crypto_kdf_hkdf_sha256_expand(Buffer.alloc(32), ctx, Buffer.alloc(31))
  }, 'prk too short')
})
