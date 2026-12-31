const test = require('brittle')
const { spawn } = require('child_process')
const sodium = require('..')
const { isBare } = require('which-runtime')

for (const ns of ['crypto_pqsign_mldsa44', 'crypto_pqsign_slhdsa_sha2128s']) {
  const m = Buffer.from('Hello world')
  const ctx = Buffer.from('context')

  const alloc = (name) => Buffer.alloc(sodium[`${ns}_${name}`])

  const keypair = () => {
    const pk = alloc('PUBLICKEYBYTES')
    const sk = alloc('SECRETKEYBYTES')

    sodium[`${ns}_seed_keypair`](pk, sk, alloc('SEEDBYTES').fill(0x2a))

    return { pk, sk }
  }

  test(`${ns}_keypair`, function (t) {
    const pk = alloc('PUBLICKEYBYTES')
    const sk = alloc('SECRETKEYBYTES')
    const short = Buffer.alloc(1)

    sodium[`${ns}_keypair`](pk, sk)

    t.unlike(pk, alloc('PUBLICKEYBYTES'), 'public key is set')
    t.unlike(sk, alloc('SECRETKEYBYTES'), 'secret key is set')

    t.exception.all(() => sodium[`${ns}_keypair`](short, sk))
    t.exception.all(() => sodium[`${ns}_keypair`](pk, short))
    t.exception.all(() => sodium[`${ns}_keypair`]([...pk], sk))
  })

  test(`${ns}_seed_keypair`, function (t) {
    const a = keypair()
    const b = keypair()
    const seed = alloc('SEEDBYTES')
    const short = Buffer.alloc(1)

    t.alike(a.pk, b.pk, 'same seed gives the same public key')
    t.alike(a.sk, b.sk, 'same seed gives the same secret key')

    sodium[`${ns}_seed_keypair`](b.pk, b.sk, seed)

    t.unlike(a.pk, b.pk, 'another seed gives another public key')

    t.exception.all(() => sodium[`${ns}_seed_keypair`](short, a.sk, seed))
    t.exception.all(() => sodium[`${ns}_seed_keypair`](a.pk, short, seed))
    t.exception.all(() => sodium[`${ns}_seed_keypair`](a.pk, a.sk, short))
  })

  test(`${ns}_detached`, function (t) {
    const { pk, sk } = keypair()
    const sig = alloc('BYTES')
    const short = Buffer.alloc(1)

    sodium[`${ns}_detached`](sig, m, sk)

    t.ok(sodium[`${ns}_verify_detached`](sig, m, pk), 'signature verifies')
    t.ok(sodium[`${ns}_verify_detached_ctx`](sig, m, null, pk), 'same as an empty context')

    sodium[`${ns}_detached`](sig, Buffer.alloc(0), sk)

    t.ok(sodium[`${ns}_verify_detached`](sig, Buffer.alloc(0), pk), 'empty message verifies')

    t.exception.all(() => sodium[`${ns}_detached`](short, m, sk))
    t.exception.all(() => sodium[`${ns}_detached`](sig, m, short))
    t.exception.all(() => sodium[`${ns}_detached`](sig, null, sk))
  })

  test(`${ns}_detached_ctx`, function (t) {
    const { pk, sk } = keypair()
    const sig = alloc('BYTES')
    const short = Buffer.alloc(1)
    const max = alloc('CONTEXTBYTES_MAX')

    sodium[`${ns}_detached_ctx`](sig, m, ctx, sk)

    t.ok(sodium[`${ns}_verify_detached_ctx`](sig, m, ctx, pk), 'signature verifies')

    sodium[`${ns}_detached_ctx`](sig, m, max, sk)

    t.ok(sodium[`${ns}_verify_detached_ctx`](sig, m, max, pk), 'longest context verifies')

    sodium[`${ns}_detached_ctx`](sig, m, null, sk)

    t.ok(sodium[`${ns}_verify_detached`](sig, m, pk), 'null context is no context')

    t.exception.all(() => sodium[`${ns}_detached_ctx`](short, m, ctx, sk))
    t.exception.all(() => sodium[`${ns}_detached_ctx`](sig, m, ctx, short))
    t.exception.all(() => sodium[`${ns}_detached_ctx`](sig, m, 'context', sk))
    t.exception.all(
      () => sodium[`${ns}_detached_ctx`](sig, m, Buffer.alloc(max.byteLength + 1), sk),
      'context too long'
    )
  })

  test(`${ns}_verify_detached`, function (t) {
    const { pk, sk } = keypair()
    const sig = alloc('BYTES')
    const short = Buffer.alloc(1)

    sodium[`${ns}_detached`](sig, m, sk)

    t.absent(sodium[`${ns}_verify_detached`](sig, Buffer.from('Hello'), pk), 'another message')

    pk[0] ^= 1
    t.absent(sodium[`${ns}_verify_detached`](sig, m, pk), 'another public key')
    pk[0] ^= 1

    sig[0] ^= 1
    t.absent(sodium[`${ns}_verify_detached`](sig, m, pk), 'tampered signature')

    t.exception.all(() => sodium[`${ns}_verify_detached`](short, m, pk))
    t.exception.all(() => sodium[`${ns}_verify_detached`](sig, m, short))
    t.exception.all(() => sodium[`${ns}_verify_detached`](sig, null, pk))
  })

  test(`${ns}_verify_detached_ctx`, function (t) {
    const { pk, sk } = keypair()
    const sig = alloc('BYTES')
    const short = Buffer.alloc(1)
    const long = Buffer.alloc(sodium[`${ns}_CONTEXTBYTES_MAX`] + 1)

    sodium[`${ns}_detached_ctx`](sig, m, ctx, sk)

    t.absent(sodium[`${ns}_verify_detached_ctx`](sig, m, Buffer.from('other'), pk), 'other context')
    t.absent(sodium[`${ns}_verify_detached_ctx`](sig, m, null, pk), 'missing context')
    t.absent(sodium[`${ns}_verify_detached`](sig, m, pk), 'no context')

    t.exception.all(() => sodium[`${ns}_verify_detached_ctx`](short, m, ctx, pk))
    t.exception.all(() => sodium[`${ns}_verify_detached_ctx`](sig, m, ctx, short))
    t.exception.all(() => sodium[`${ns}_verify_detached_ctx`](sig, m, long, pk), 'context too long')
  })

  test(`${ns}_detached_async`, async function (t) {
    const { pk, sk } = keypair()
    const sig = alloc('BYTES')
    const padded = Buffer.alloc(sig.byteLength + 2)
    const short = Buffer.alloc(1)

    t.is(await sodium[`${ns}_detached_async`](sig, m, sk), undefined, 'resolves with nothing')
    t.ok(sodium[`${ns}_verify_detached`](sig, m, pk), 'signature verifies')
    t.ok(sodium[`${ns}_verify_detached_ctx`](sig, m, null, pk), 'same as an empty context')

    await sodium[`${ns}_detached_async`](padded.subarray(1, -1), m, sk)

    t.ok(sodium[`${ns}_verify_detached`](padded.subarray(1, -1), m, pk), 'signs into a view')
    t.is(padded[0] + padded[padded.byteLength - 1], 0, 'leaves the bytes around the view')

    await sodium[`${ns}_detached_async`](sig, Buffer.alloc(0), sk)

    t.ok(sodium[`${ns}_verify_detached`](sig, Buffer.alloc(0), pk), 'empty message verifies')

    const err = await new Promise((resolve) => sodium[`${ns}_detached_async`](sig, m, sk, resolve))

    t.is(err, null, 'callback gets no error')
    t.ok(sodium[`${ns}_verify_detached`](sig, m, pk), 'callback form signs')

    await t.exception.all(() => sodium[`${ns}_detached_async`](short, m, sk))
    await t.exception.all(() => sodium[`${ns}_detached_async`](sig, m, short))
    await t.exception.all(() => sodium[`${ns}_detached_async`](sig, null, sk))
  })

  test(`${ns}_detached_ctx_async`, async function (t) {
    const { pk, sk } = keypair()
    const sig = alloc('BYTES')
    const short = Buffer.alloc(1)
    const max = alloc('CONTEXTBYTES_MAX')

    await sodium[`${ns}_detached_ctx_async`](sig, m, ctx, sk)

    t.ok(sodium[`${ns}_verify_detached_ctx`](sig, m, ctx, pk), 'signature verifies')
    t.absent(sodium[`${ns}_verify_detached`](sig, m, pk), 'context is used')

    await sodium[`${ns}_detached_ctx_async`](sig, m, max, sk)

    t.ok(sodium[`${ns}_verify_detached_ctx`](sig, m, max, pk), 'longest context verifies')

    await sodium[`${ns}_detached_ctx_async`](sig, m, null, sk)

    t.ok(sodium[`${ns}_verify_detached`](sig, m, pk), 'null context is no context')

    const err = await new Promise((resolve) =>
      sodium[`${ns}_detached_ctx_async`](sig, m, ctx, sk, resolve)
    )

    t.is(err, null, 'callback gets no error')
    t.ok(sodium[`${ns}_verify_detached_ctx`](sig, m, ctx, pk), 'callback form signs')

    await t.exception.all(() => sodium[`${ns}_detached_ctx_async`](short, m, ctx, sk))
    await t.exception.all(() => sodium[`${ns}_detached_ctx_async`](sig, m, ctx, short))
    await t.exception.all(() => sodium[`${ns}_detached_ctx_async`](sig, m, 'context', sk))
    await t.exception.all(
      () => sodium[`${ns}_detached_ctx_async`](sig, m, Buffer.alloc(max.byteLength + 1), sk),
      'context too long'
    )
  })

  test(`${ns}_verify_detached_async`, async function (t) {
    const { pk, sk } = keypair()
    const sig = alloc('BYTES')
    const short = Buffer.alloc(1)

    sodium[`${ns}_detached`](sig, m, sk)

    t.is(await sodium[`${ns}_verify_detached_async`](sig, m, pk), true, 'signature verifies')
    t.is(
      await sodium[`${ns}_verify_detached_async`](sig, Buffer.from('Hello'), pk),
      false,
      'another message'
    )

    const result = await new Promise((resolve) =>
      sodium[`${ns}_verify_detached_async`](sig, m, pk, (err, ok) => resolve([err, ok]))
    )

    t.alike(result, [null, true], 'callback gets the result')

    pk[0] ^= 1
    t.is(await sodium[`${ns}_verify_detached_async`](sig, m, pk), false, 'another public key')
    pk[0] ^= 1

    sig[0] ^= 1
    t.is(await sodium[`${ns}_verify_detached_async`](sig, m, pk), false, 'tampered signature')

    await t.exception.all(() => sodium[`${ns}_verify_detached_async`](short, m, pk))
    await t.exception.all(() => sodium[`${ns}_verify_detached_async`](sig, m, short))
    await t.exception.all(() => sodium[`${ns}_verify_detached_async`](sig, null, pk))
  })

  test(`${ns}_verify_detached_ctx_async`, async function (t) {
    const { pk, sk } = keypair()
    const sig = alloc('BYTES')
    const short = Buffer.alloc(1)
    const long = Buffer.alloc(sodium[`${ns}_CONTEXTBYTES_MAX`] + 1)
    const verify = sodium[`${ns}_verify_detached_ctx_async`]

    sodium[`${ns}_detached_ctx`](sig, m, ctx, sk)

    t.is(await verify(sig, m, ctx, pk), true, 'signature verifies')
    t.is(await verify(sig, m, Buffer.from('other'), pk), false, 'other context')
    t.is(await verify(sig, m, null, pk), false, 'missing context')
    t.is(await sodium[`${ns}_verify_detached_async`](sig, m, pk), false, 'no context')

    const result = await new Promise((resolve) =>
      verify(sig, m, ctx, pk, (err, ok) => resolve([err, ok]))
    )

    t.alike(result, [null, true], 'callback gets the result')

    await t.exception.all(() => verify(short, m, ctx, pk))
    await t.exception.all(() => verify(sig, m, ctx, short))
    await t.exception.all(() => verify(sig, m, long, pk), 'context too long')
  })
}

// A crash while the runtime exits is a fatal signal, so this needs its own process.
test('async sign and verify - exit while jobs are running', function (t) {
  t.plan(3)

  const runtime = isBare ? global.Bare.argv[0] : process.execPath

  const p = spawn(runtime, [require.resolve('./fixtures/sign_async_exit')])

  let out = ''
  p.stdout.on('data', (data) => (out += data))

  p.on('exit', function (code, signal) {
    t.is(code, 0, 'exits clean')
    t.absent(signal, 'no fatal signal')
    t.is(out, '', 'no callback runs')
  })
})

test('crypto_pqsign_mldsa44 constants', function (t) {
  t.is(sodium.crypto_pqsign_mldsa44_BYTES, 2420)
  t.is(sodium.crypto_pqsign_mldsa44_PUBLICKEYBYTES, 1312)
  t.is(sodium.crypto_pqsign_mldsa44_SECRETKEYBYTES, 2560)
  t.is(sodium.crypto_pqsign_mldsa44_SEEDBYTES, 32)
  t.is(sodium.crypto_pqsign_mldsa44_CONTEXTBYTES_MAX, 255)
  t.is(sodium.crypto_pqsign_mldsa44_MESSAGEBYTES_MAX, Number.MAX_SAFE_INTEGER)
})

test('crypto_pqsign_slhdsa_sha2128s constants', function (t) {
  t.is(sodium.crypto_pqsign_slhdsa_sha2128s_BYTES, 7856)
  t.is(sodium.crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES, 32)
  t.is(sodium.crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES, 64)
  t.is(sodium.crypto_pqsign_slhdsa_sha2128s_SEEDBYTES, 48)
  t.is(sodium.crypto_pqsign_slhdsa_sha2128s_CONTEXTBYTES_MAX, 255)
  t.is(sodium.crypto_pqsign_slhdsa_sha2128s_MESSAGEBYTES_MAX, Number.MAX_SAFE_INTEGER)
})

// Seeds and public key hashes from the Wycheproof ML-DSA-44 vectors
test('crypto_pqsign_mldsa44 Wycheproof key generation', function (t) {
  const vectors = [
    {
      seed: '2a'.repeat(32),
      pkHash: 'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3'
    },
    {
      seed: '00'.repeat(32),
      pkHash: 'eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1'
    }
  ]

  for (const v of vectors) {
    const pk = Buffer.alloc(sodium.crypto_pqsign_mldsa44_PUBLICKEYBYTES)
    const sk = Buffer.alloc(sodium.crypto_pqsign_mldsa44_SECRETKEYBYTES)
    const hash = Buffer.alloc(sodium.crypto_hash_sha256_BYTES)

    sodium.crypto_pqsign_mldsa44_seed_keypair(pk, sk, Buffer.from(v.seed, 'hex'))
    sodium.crypto_hash_sha256(hash, pk)

    t.is(hash.toString('hex'), v.pkHash)
  }
})

test('crypto_pqsign_slhdsa_sha2128s key layout', function (t) {
  const seed = Buffer.alloc(sodium.crypto_pqsign_slhdsa_sha2128s_SEEDBYTES, 0x2a)
  const pk = Buffer.alloc(sodium.crypto_pqsign_slhdsa_sha2128s_PUBLICKEYBYTES)
  const sk = Buffer.alloc(sodium.crypto_pqsign_slhdsa_sha2128s_SECRETKEYBYTES)

  sodium.crypto_pqsign_slhdsa_sha2128s_seed_keypair(pk, sk, seed)

  t.alike(sk.subarray(0, seed.byteLength), seed, 'secret key starts with the seed')
  t.alike(sk.subarray(32), pk, 'secret key ends with the public key')
})
