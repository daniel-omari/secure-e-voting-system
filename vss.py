# Verifiable secret sharing (Pedersen, 1991) on top of shamir.py.
#
# Plain Shamir can't tell a good share from an altered one: it just gives a wrong answer.
# Here the dealer also publishes a commitment to every polynomial coefficient. Anyone can
# check a share against them, and they reveal nothing about the secret itself. That matters
# for a tally, because vote counts are small enough to guess and compare.
import hashlib
import secrets
from typing import NamedTuple

from shamir import eval_polynomial, reconstruct

# The 2048-bit group from RFC 3526: P is a safe prime, so the squares modulo P form a
# group of prime order Q. Shares live in the field of integers modulo Q.
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
Q = (P - 1) // 2


# A second generator that nobody knows the relation of to G, derived from a fixed text.
def _hash_to_group(text: str) -> int:
    digest = b"".join(hashlib.sha256(f"{text}|{i}".encode()).digest() for i in range(9))
    return pow(int.from_bytes(digest, "big") % P, 2, P)


G = 4
H = _hash_to_group("secure-e-voting-system second generator")


# Trustee `index` holds both values. `blind` only hides the secret inside the commitments.
class VerifiableShare(NamedTuple):
    index: int
    value: int
    blind: int


def commit(value: int, blind: int) -> int:
    return pow(G, value, P) * pow(H, blind, P) % P


# Split `secret` into n shares, any t of which recover it. Returns the shares and the
# public commitments, one per coefficient.
def deal(secret: int, n: int, t: int) -> tuple[list[VerifiableShare], list[int]]:
    if not 2 <= t <= n:
        raise ValueError("The threshold must be between 2 and the number of shares.")
    if not 0 <= secret < Q:
        raise ValueError("Secret must be in the range [0, Q-1].")
    coeffs = [secret] + [secrets.randbelow(Q) for _ in range(t - 1)]
    blinds = [secrets.randbelow(Q) for _ in range(t)]
    shares = [VerifiableShare(i, eval_polynomial(coeffs, i, Q), eval_polynomial(blinds, i, Q))
              for i in range(1, n + 1)]
    return shares, [commit(a, b) for a, b in zip(coeffs, blinds)]


# Does this share lie on the polynomial the dealer committed to?
def verify(share: VerifiableShare, commitments: list[int]) -> bool:
    expected = 1
    for power, c in enumerate(commitments):
        expected = expected * pow(c, share.index ** power, P) % P
    return commit(share.value, share.blind) == expected


# Recover the secret from shares that pass the check, ignoring any that don't.
def recover(shares: list[VerifiableShare], commitments: list[int]) -> int:
    good = {s.index: s.value for s in shares if verify(s, commitments)}
    if len(good) < len(commitments):
        raise ValueError(f"Only {len(good)} valid shares, {len(commitments)} needed.")
    return reconstruct(list(good.items()), Q)
