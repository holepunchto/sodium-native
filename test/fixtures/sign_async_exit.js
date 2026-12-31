const sodium = require('../..')
const { isBare } = require('which-runtime')

const m = new Uint8Array(1)
const called = () => console.log('called')

for (const ns of ['crypto_sign', 'crypto_pqsign_mldsa44', 'crypto_pqsign_slhdsa_sha2128s']) {
  const pk = new Uint8Array(sodium[`${ns}_PUBLICKEYBYTES`])
  const sk = new Uint8Array(sodium[`${ns}_SECRETKEYBYTES`])
  const sig = new Uint8Array(sodium[`${ns}_BYTES`])

  sodium[`${ns}_keypair`](pk, sk)

  for (let i = 0; i < 4; i++) {
    sodium[`${ns}_detached_async`](new Uint8Array(sig.byteLength), m, sk, called)
    sodium[`${ns}_verify_detached_async`](sig, m, pk, called)
  }
}

if (isBare) global.Bare.exit()
else process.exit()
