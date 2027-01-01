# Secure E-Voting System

[![CI](https://github.com/daniel-omari/secure-e-voting-system/actions/workflows/ci.yml/badge.svg)](https://github.com/daniel-omari/secure-e-voting-system/actions/workflows/ci.yml)

A client-server electronic voting system in Python that combines digital signatures for
vote authentication with Shamir's Secret Sharing for threshold-based tally reconstruction.
Built for the Advanced Cybersecurity module (SCC.351) at Lancaster University.

## Overview

The system models an election with three roles: a registrar that issues voter keys, a
server that receives and verifies signed votes, and an admin that runs the election and
reconstructs the final tally. The goal was to apply real cryptographic primitives to the
security requirements of voting: only eligible voters can vote, votes cannot be forged or
altered, nobody can vote twice, and the final result cannot be revealed by any single party
acting alone.

## Security features

- **Voter authentication and integrity:** each voter signs their ballot with an ECDSA
  private key (NIST P-256 / SECP256R1, SHA-256). The server verifies the signature against
  the voter's registered public key before counting the vote.
- **Eligibility and double-vote prevention:** only registered voters with a valid key can
  vote, and repeat votes from the same voter are rejected.
- **Replay protection:** every election has a random ID that voters sign along with their
  vote, so a captured ballot is worthless in the next election or after a restart.
- **Threshold tally reconstruction:** the final tally is secret-shared with Shamir's Secret
  Sharing (5 shares, threshold of 3). Each share can only be fetched with that trustee's own
  token, so it takes three trustees to compute the outcome.
- **Tamper detection:** the sharing is verifiable. When the election closes, the server
  publishes a commitment for every share to be checked against. An altered share is
  identified and left out, and the tally still comes out right if three good ones remain.
- **Denial of service:** requests run in separate threads with a timeout, a size limit and a
  rate limit per address, so a stalled or noisy client doesn't block the other voters.

## Cryptography

- **Shamir's Secret Sharing, implemented from scratch:** polynomial generation over a prime
  field (coefficients drawn from the OS CSPRNG via `secrets`), modular arithmetic, and
  Lagrange interpolation to recover the secret at f(0).
- **Pedersen's verifiable secret sharing, implemented from scratch:** commitments to the
  polynomial's coefficients in the 2048-bit group from RFC 3526. Unlike plain hashes of the
  shares, they don't help anyone guess the tally, even though vote counts are small numbers.
- **Miller-Rabin primality testing** to generate primes, and to check the group's in the tests.
- **ECDSA** is provided by the audited `cryptography` library rather than a custom
  implementation, following the principle of not writing your own production crypto.

## Components

- `registrar.py`: generates per-voter ECDSA key pairs and publishes the public-key database.
- `server.py`: receives votes, verifies signatures, tracks the election state, and produces
  the secret-shared tally.
- `client.py`: voter-facing CLI to sign and submit a vote and to view published results.
- `admin.py`: opens/closes the election, checks status, and reconstructs and publishes the tally.
- `shamir.py`: standalone Shamir Secret Sharing implementation with a self-test demo.
- `vss.py`: the verifiable version the tally uses.
- `tokens.py`: the admin's and trustees' access tokens, which the server creates on its first
  start, one file each.
- `tests/`: tests for the cryptography, and for the whole system over HTTP.

## Running

The included script runs a full end-to-end election (register voters, open, cast votes,
reject a double vote, close, reconstruct, publish, view results):

```bash
./test_script.sh
```

To run components individually:

```bash
pip install -r requirements.txt
python3 server.py            # start the server
python3 registrar.py         # register voters
python3 admin.py reload_keys # have the server read their keys
python3 admin.py open        # open the election
python3 client.py            # cast a vote
python3 admin.py close       # close it and share out the tally
python3 admin.py reconstruct_tally   # reconstruct and publish the tally
```

`cleanup.sh` removes generated keys and tokens, and stops the server.

To run the tests:

```bash
pip install -r requirements.txt pytest
pytest
```

## Scope and limitations

This is an educational project: the goal was to apply the cryptographic primitives
correctly, not to build a production election system. Known limitations, deliberate for a
coursework demo but worth stating explicitly:

- **The server is trusted with the count.** It tallies the plaintext votes itself and only
  secret-shares the totals afterwards, and each stored ballot links a voter to their choice.
  There is no ballot secrecy against the server.
- **Tokens start on one machine.** The server writes all five trustees' tokens to its own
  `tokens/` folder, and someone has to hand them out. Real trustees would create their own
  keys.
- **Plain HTTP.** Transport encryption (TLS) is out of scope, so the server only
  listens on loopback. Signatures protect ballot integrity but not confidentiality on the wire.
- **Unencrypted local key storage.** Voter private keys are written to disk in the clear.
- **In-memory election state.** Tallies and voter records do not survive a server restart.
