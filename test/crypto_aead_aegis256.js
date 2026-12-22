const test = require('brittle')
const sodium = require('..')
const vectors = require('./fixtures/crypto_aead_aegis256.json')

test('crypto_aead_aegis256 test vectors', function (t) {
  for (const v of vectors) {
    const k = Buffer.from(v.key, 'hex')
    const npub = Buffer.from(v.nonce, 'hex')
    const m = Buffer.from(v.message, 'hex')
    const ad = v.ad ? Buffer.from(v.ad, 'hex') : null
    const expected = Buffer.from(v.ciphertext + v.mac, 'hex')

    const c = Buffer.alloc(m.byteLength + sodium.crypto_aead_aegis256_ABYTES)
    t.is(sodium.crypto_aead_aegis256_encrypt(c, m, ad, null, npub, k), c.byteLength)
    t.alike(c, expected)

    const detached = Buffer.alloc(m.byteLength)
    const mac = Buffer.alloc(sodium.crypto_aead_aegis256_ABYTES)
    t.is(
      sodium.crypto_aead_aegis256_encrypt_detached(detached, mac, m, ad, null, npub, k),
      mac.byteLength
    )
    t.alike(Buffer.concat([detached, mac]), expected)

    const decrypted = Buffer.alloc(m.byteLength)
    t.is(sodium.crypto_aead_aegis256_decrypt(decrypted, null, c, ad, npub, k), m.byteLength)
    t.alike(decrypted, m)

    decrypted.fill(0)
    sodium.crypto_aead_aegis256_decrypt_detached(decrypted, null, detached, mac, ad, npub, k)
    t.alike(decrypted, m)
  }
})

test('crypto_aead_aegis256 rejects tampered input', function (t) {
  const k = Buffer.alloc(sodium.crypto_aead_aegis256_KEYBYTES)
  const npub = Buffer.alloc(sodium.crypto_aead_aegis256_NPUBBYTES)
  const m = Buffer.from('hello world')
  const ad = Buffer.from('header')

  sodium.crypto_aead_aegis256_keygen(k)
  sodium.randombytes_buf(npub)

  const c = Buffer.alloc(m.byteLength + sodium.crypto_aead_aegis256_ABYTES)
  sodium.crypto_aead_aegis256_encrypt(c, m, ad, null, npub, k)

  const detached = c.subarray(0, m.byteLength)
  const mac = c.subarray(m.byteLength)
  const out = Buffer.alloc(m.byteLength)

  const cases = [
    ['ciphertext', c, 0],
    ['tag', c, c.byteLength - 1],
    ['ad', ad, 0],
    ['nonce', npub, 0]
  ]

  for (const [name, buf, i] of cases) {
    buf[i] ^= 1

    t.exception(
      () => sodium.crypto_aead_aegis256_decrypt(out, null, c, ad, npub, k),
      /could not verify data/,
      `combined: ${name}`
    )
    t.exception(
      () => sodium.crypto_aead_aegis256_decrypt_detached(out, null, detached, mac, ad, npub, k),
      /could not verify data/,
      `detached: ${name}`
    )

    buf[i] ^= 1
  }

  t.exception(
    () => sodium.crypto_aead_aegis256_decrypt(out, null, c, null, npub, k),
    /could not verify data/,
    'missing ad'
  )

  t.is(sodium.crypto_aead_aegis256_decrypt(out, null, c, ad, npub, k), m.byteLength)
  t.alike(out, m)
})

test('crypto_aead_aegis256_keygen', function (t) {
  const k1 = Buffer.alloc(sodium.crypto_aead_aegis256_KEYBYTES)
  const k2 = Buffer.alloc(sodium.crypto_aead_aegis256_KEYBYTES)

  sodium.crypto_aead_aegis256_keygen(k1)
  sodium.crypto_aead_aegis256_keygen(k2)

  t.unlike(k1, Buffer.alloc(k1.byteLength))
  t.unlike(k1, k2)

  t.exception.all(() => sodium.crypto_aead_aegis256_keygen(Buffer.alloc(1)))
})

test('crypto_aead_aegis256 validates input', function (t) {
  const k = Buffer.alloc(sodium.crypto_aead_aegis256_KEYBYTES)
  const npub = Buffer.alloc(sodium.crypto_aead_aegis256_NPUBBYTES)
  const m = Buffer.alloc(16)
  const c = Buffer.alloc(m.byteLength + sodium.crypto_aead_aegis256_ABYTES)
  const mac = Buffer.alloc(sodium.crypto_aead_aegis256_ABYTES)
  const short = Buffer.alloc(1)

  const encrypt = sodium.crypto_aead_aegis256_encrypt
  const decrypt = sodium.crypto_aead_aegis256_decrypt
  const encryptDetached = sodium.crypto_aead_aegis256_encrypt_detached
  const decryptDetached = sodium.crypto_aead_aegis256_decrypt_detached

  t.exception.all(() => encrypt(c, m, null, Buffer.alloc(0), npub, k), 'nsec')
  t.exception.all(() => encrypt(m, m, null, null, npub, k), 'c length')
  t.exception.all(() => encrypt(c, m, null, null, short, k), 'npub length')
  t.exception.all(() => encrypt(c, m, null, null, npub, short), 'k length')

  t.exception.all(() => decrypt(c, null, c, null, npub, k), 'm length')
  t.exception.all(() => decrypt(m, null, c, null, short, k), 'npub length')
  t.exception.all(() => decrypt(m, null, c, null, npub, short), 'k length')

  t.exception.all(() => encryptDetached(c, mac, m, null, null, npub, k), 'detached c length')
  t.exception.all(() => encryptDetached(m, short, m, null, null, npub, k), 'detached mac length')

  t.exception.all(() => decryptDetached(c, null, m, mac, null, npub, k), 'detached m length')
  t.exception.all(() => decryptDetached(m, null, m, short, null, npub, k), 'detached mac length')
})
