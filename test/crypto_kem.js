const test = require('brittle')
const sodium = require('..')
const fixtures = require('./fixtures/crypto_kem_mlkem768.json')

test('crypto_kem defaults to X-Wing', function (t) {
  t.is(sodium.crypto_kem_PRIMITIVE, 'xwing')

  const seed = Buffer.alloc(sodium.crypto_kem_SEEDBYTES, 'lo')
  const pk = Buffer.alloc(sodium.crypto_kem_PUBLICKEYBYTES)
  const sk = Buffer.alloc(sodium.crypto_kem_SECRETKEYBYTES)
  const xwingPk = Buffer.alloc(sodium.crypto_kem_xwing_PUBLICKEYBYTES)
  const xwingSk = Buffer.alloc(sodium.crypto_kem_xwing_SECRETKEYBYTES)

  sodium.crypto_kem_seed_keypair(pk, sk, seed)
  sodium.crypto_kem_xwing_seed_keypair(xwingPk, xwingSk, seed)

  t.alike(pk, xwingPk)
  t.alike(sk, xwingSk)
})

for (const ns of ['crypto_kem', 'crypto_kem_xwing', 'crypto_kem_mlkem768']) {
  test(`${ns} round trip`, function (t) {
    const pk = Buffer.alloc(sodium[`${ns}_PUBLICKEYBYTES`])
    const sk = Buffer.alloc(sodium[`${ns}_SECRETKEYBYTES`])
    const ct = Buffer.alloc(sodium[`${ns}_CIPHERTEXTBYTES`])
    const ssEnc = Buffer.alloc(sodium[`${ns}_SHAREDSECRETBYTES`])
    const ssDec = Buffer.alloc(sodium[`${ns}_SHAREDSECRETBYTES`])

    sodium[`${ns}_keypair`](pk, sk)
    sodium[`${ns}_enc`](ct, ssEnc, pk)
    sodium[`${ns}_dec`](ssDec, ct, sk)

    t.unlike(ssEnc, Buffer.alloc(ssEnc.byteLength), 'shared secret is set')
    t.alike(ssDec, ssEnc, 'shared secrets match')

    ct[0] ^= 1
    sodium[`${ns}_dec`](ssDec, ct, sk)

    t.unlike(ssDec, ssEnc, 'tampered ciphertext gives a different shared secret')
  })

  test(`${ns} validates input`, function (t) {
    const pk = Buffer.alloc(sodium[`${ns}_PUBLICKEYBYTES`])
    const sk = Buffer.alloc(sodium[`${ns}_SECRETKEYBYTES`])
    const ct = Buffer.alloc(sodium[`${ns}_CIPHERTEXTBYTES`])
    const ss = Buffer.alloc(sodium[`${ns}_SHAREDSECRETBYTES`])
    const seed = Buffer.alloc(sodium[`${ns}_SEEDBYTES`])
    const short = Buffer.alloc(1)

    t.exception.all(() => sodium[`${ns}_keypair`](short, sk))
    t.exception.all(() => sodium[`${ns}_keypair`](pk, short))
    t.exception.all(() => sodium[`${ns}_seed_keypair`](pk, sk, short))
    t.exception.all(() => sodium[`${ns}_enc`](short, ss, pk))
    t.exception.all(() => sodium[`${ns}_enc`](ct, short, pk))
    t.exception.all(() => sodium[`${ns}_enc`](ct, ss, short))
    t.exception.all(() => sodium[`${ns}_dec`](short, ct, sk))
    t.exception.all(() => sodium[`${ns}_dec`](ss, short, sk))
    t.exception.all(() => sodium[`${ns}_dec`](ss, ct, short))
    t.exception.all(() => sodium[`${ns}_dec`](ss, ct, [...sk]))
  })
}

test('crypto_kem_xwing IETF test vectors', function (t) {
  const vectors = [
    {
      seed: '00'.repeat(32),
      randomness: '64'.repeat(64),
      pkPrefix: '3d209f716752f6408e7f89bceef97ac388530045377927644ef046c0a7cae978',
      ctPrefix: 'd81018a94f8078e02105beaa814e003390befa4589bb614f7739',
      ss: 'e5ba94031ea6efd69c09c254f6d9783136ba6037e2d4c43bcccf19d6f3f4343a'
    },
    {
      seed: '01'.repeat(32),
      randomness: '65'.repeat(64),
      pkPrefix: 'ec7b50cddc8360f98b189bac73d395ef947b37d8453886a253269f7b18b9eb78',
      ctPrefix: '600ecf4026683898d0e339eeea9ebd437a4a802952bf32bfa326',
      ss: '750300db25bff9620e893c2c6fcab9bf04d7f2e543b5b39420485626fa274908'
    },
    {
      seed: '02'.repeat(32),
      randomness: '66'.repeat(64),
      pkPrefix: '08118d8819772292c976ec971ee3039195800c823544484595cc63450b9db941',
      ctPrefix: '413c55d5710bae6376761dada807daffd4dc45f9f70d825e0d46',
      ss: '87292f18b2e7af74bb8839ddee15e832d2f4bfac14dc84f824906d951436aafa'
    }
  ]

  for (const v of vectors) {
    const pk = Buffer.alloc(sodium.crypto_kem_xwing_PUBLICKEYBYTES)
    const sk = Buffer.alloc(sodium.crypto_kem_xwing_SECRETKEYBYTES)
    const ct = Buffer.alloc(sodium.crypto_kem_xwing_CIPHERTEXTBYTES)
    const ssEnc = Buffer.alloc(sodium.crypto_kem_xwing_SHAREDSECRETBYTES)
    const ssDec = Buffer.alloc(sodium.crypto_kem_xwing_SHAREDSECRETBYTES)

    sodium.crypto_kem_xwing_seed_keypair(pk, sk, Buffer.from(v.seed, 'hex'))
    sodium.crypto_kem_xwing_enc_deterministic(ct, ssEnc, pk, Buffer.from(v.randomness, 'hex'))
    sodium.crypto_kem_xwing_dec(ssDec, ct, sk)

    t.is(pk.subarray(0, 32).toString('hex'), v.pkPrefix)
    t.is(ct.subarray(0, 26).toString('hex'), v.ctPrefix)
    t.is(ssEnc.toString('hex'), v.ss)
    t.is(ssDec.toString('hex'), v.ss)
  }

  t.exception.all(() => {
    sodium.crypto_kem_xwing_enc_deterministic(
      Buffer.alloc(sodium.crypto_kem_xwing_CIPHERTEXTBYTES),
      Buffer.alloc(sodium.crypto_kem_xwing_SHAREDSECRETBYTES),
      Buffer.alloc(sodium.crypto_kem_xwing_PUBLICKEYBYTES),
      Buffer.alloc(32)
    )
  }, 'should validate seed length')
})

test('crypto_kem_mlkem768 NIST test vectors', function (t) {
  const vectors = [
    {
      d: '7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d',
      z: 'b505d7cfad1b497499323c8686325e4792f267aafa3f87ca60d01cb54f29202a',
      pkPrefix: 'a8e651a1e685f22478a8954f007bc7711b930772c78f092e82878e3e937f3679',
      m: 'eb4a7c66ef4eba2ddb38c88d8bc706b1d639002198172a7b1942eca8f6c001ba',
      ctPrefix: '3b835a5fa145387a0819c4daa1e65fbe2ba5400afcd640bbddbbe3585f24bedd',
      ss: 'ac865f839fef1bf3d528dd7504bed2f64b5502b0fa81d1c32763658e4aac5037'
    },
    {
      d: 'd60b93492a1d8c1c7ba6fc0b733137f3406cee8110a93f170e7a78658af326d9',
      z: '588522d326e7f105f11c4e8d97e119e193af42dc28409f4f7572ada538b52c1f',
      pkPrefix: '93c140f6c47b7e53b96f72bb18447d277cc021c144a0f7a35e30b57386a78ac9',
      m: '46401015603c5e2174cb94ac742e836b516e2d570f15de0b9d0204d79ac64ba3',
      ctPrefix: '4ddf4e2919943817ab3b4cb085daefe5fec774d83d96c2cee74149e25addd15f',
      ss: '950492e940bfa86ac28183de02efc04017d1755106a854fbb2ac68174f705b41'
    }
  ]

  for (const v of vectors) {
    const pk = Buffer.alloc(sodium.crypto_kem_mlkem768_PUBLICKEYBYTES)
    const sk = Buffer.alloc(sodium.crypto_kem_mlkem768_SECRETKEYBYTES)
    const ct = Buffer.alloc(sodium.crypto_kem_mlkem768_CIPHERTEXTBYTES)
    const ssEnc = Buffer.alloc(sodium.crypto_kem_mlkem768_SHAREDSECRETBYTES)
    const ssDec = Buffer.alloc(sodium.crypto_kem_mlkem768_SHAREDSECRETBYTES)

    sodium.crypto_kem_mlkem768_seed_keypair(pk, sk, Buffer.from(v.d + v.z, 'hex'))
    sodium.crypto_kem_mlkem768_enc_deterministic(ct, ssEnc, pk, Buffer.from(v.m, 'hex'))
    sodium.crypto_kem_mlkem768_dec(ssDec, ct, sk)

    t.is(pk.subarray(0, 32).toString('hex'), v.pkPrefix)
    t.is(ct.subarray(0, 32).toString('hex'), v.ctPrefix)
    t.is(ssEnc.toString('hex'), v.ss)
    t.is(ssDec.toString('hex'), v.ss)
  }

  t.exception.all(() => {
    sodium.crypto_kem_mlkem768_enc_deterministic(
      Buffer.alloc(sodium.crypto_kem_mlkem768_CIPHERTEXTBYTES),
      Buffer.alloc(sodium.crypto_kem_mlkem768_SHAREDSECRETBYTES),
      Buffer.alloc(sodium.crypto_kem_mlkem768_PUBLICKEYBYTES),
      Buffer.alloc(64)
    )
  }, 'should validate seed length')
})

test('crypto_kem_mlkem768 Wycheproof decapsulation', function (t) {
  const { seed, ek, ct, ss } = fixtures.wycheproof

  const pk = Buffer.alloc(sodium.crypto_kem_mlkem768_PUBLICKEYBYTES)
  const sk = Buffer.alloc(sodium.crypto_kem_mlkem768_SECRETKEYBYTES)
  const out = Buffer.alloc(sodium.crypto_kem_mlkem768_SHAREDSECRETBYTES)

  sodium.crypto_kem_mlkem768_seed_keypair(pk, sk, Buffer.from(seed, 'hex'))
  t.is(pk.toString('hex'), ek)

  sodium.crypto_kem_mlkem768_dec(out, Buffer.from(ct, 'hex'), sk)
  t.is(out.toString('hex'), ss)
})

test('crypto_kem_mlkem768 rejects public keys with coefficients out of range', function (t) {
  const ct = Buffer.alloc(sodium.crypto_kem_mlkem768_CIPHERTEXTBYTES)
  const ss = Buffer.alloc(sodium.crypto_kem_mlkem768_SHAREDSECRETBYTES)
  const m = Buffer.alloc(32, 0x42)

  for (const ek of fixtures.invalidEk) {
    const pk = Buffer.from(ek, 'hex')

    t.exception(() => sodium.crypto_kem_mlkem768_enc_deterministic(ct, ss, pk, m), /status/)
    t.exception(() => sodium.crypto_kem_mlkem768_enc(ct, ss, pk), /status/)
  }
})

test('crypto_kem_xwing rejects low order X25519 points', function (t) {
  const pk = Buffer.alloc(sodium.crypto_kem_xwing_PUBLICKEYBYTES)
  const sk = Buffer.alloc(sodium.crypto_kem_xwing_SECRETKEYBYTES)
  const ct = Buffer.alloc(sodium.crypto_kem_xwing_CIPHERTEXTBYTES)
  const ss = Buffer.alloc(sodium.crypto_kem_xwing_SHAREDSECRETBYTES)

  sodium.crypto_kem_xwing_keypair(pk, sk)
  sodium.crypto_kem_xwing_enc(ct, ss, pk)

  ct.fill(0, sodium.crypto_kem_mlkem768_CIPHERTEXTBYTES)
  t.exception(() => sodium.crypto_kem_xwing_dec(ss, ct, sk), /status/)

  pk.fill(0, sodium.crypto_kem_mlkem768_PUBLICKEYBYTES)
  t.exception(() => sodium.crypto_kem_xwing_enc(ct, ss, pk), /status/)
})
