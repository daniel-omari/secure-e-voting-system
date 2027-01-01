import itertools

import pytest

import shamir
import vss


def test_any_three_of_five_shares_recover_the_secret():
    shares, commitments = vss.deal(1009, 5, 3)
    for three in itertools.combinations(shares, 3):
        assert vss.recover(list(three), commitments) == 1009


def test_two_shares_are_not_enough():
    shares, commitments = vss.deal(7, 5, 3)
    with pytest.raises(ValueError, match="Only 2 valid shares"):
        vss.recover(shares[:2], commitments)
    # And without the check, they interpolate to something else.
    assert shamir.reconstruct([(s.index, s.value) for s in shares[:2]], vss.Q) != 7


def test_an_altered_share_is_found_and_left_out():
    shares, commitments = vss.deal(42, 5, 3)
    forged = shares[1]._replace(value=shares[1].value + 1)
    assert not vss.verify(forged, commitments)
    assert vss.recover([shares[0], forged, shares[2], shares[3]], commitments) == 42
    with pytest.raises(ValueError):
        vss.recover([shares[0], forged, shares[2]], commitments)


def test_commitments_hide_the_count():
    # Two elections with the same result publish different commitments, and guessing
    # the count doesn't help without the blinding value.
    (_, first), (_, second) = vss.deal(3, 5, 3), vss.deal(3, 5, 3)
    assert first[0] != second[0]
    assert first[0] not in {vss.commit(guess, 0) for guess in range(10)}


def test_the_group_is_what_it_claims_to_be():
    assert shamir.is_probable_prime(vss.P) and shamir.is_probable_prime(vss.Q)
    assert pow(vss.G, vss.Q, vss.P) == pow(vss.H, vss.Q, vss.P) == 1


def test_prime_helpers():
    assert [shamir.next_probable_prime_at_least(n) for n in (0, 2, 3, 14, 1000)] == [2, 2, 3, 17, 1009]
    assert not shamir.is_probable_prime(561)        # a Carmichael number
    assert shamir.is_probable_prime(2**127 - 1)


def test_bad_parameters_are_refused():
    for secret, n, t in ((-1, 5, 3), (1, 2, 3), (1, 5, 1), (vss.Q, 5, 3)):
        with pytest.raises(ValueError):
            vss.deal(secret, n, t)
