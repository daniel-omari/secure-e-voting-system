import json
import socket
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import admin
import client
import registrar
import vss


def call(path, body=None, role=None, raw=None):
    headers = {"Content-Type": "application/json"}
    if role:
        headers["Authorization"] = f"Bearer {admin.load_token(role)}"
    data = raw if raw is not None else None if body is None else json.dumps(body).encode()
    try:
        with urllib.request.urlopen(
                urllib.request.Request(admin.SERVER_BASE_URL + path, data, headers), timeout=5) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def ballot(voter, candidate, election_id=None):
    election_id = election_id or call("/status")[1]["election_id"]
    key = client.loadPrivateVoterKey(voter)
    return {"voter_id": voter, "candidate": candidate,
            "signature": client.createVoteSignature(key, election_id, voter, candidate)}


def test_a_whole_election_through_the_command_line_tools(voting, monkeypatch, capsys):
    assert admin.show("/open", {})
    for voter, candidate in (("voter_1", "alice"), ("voter_2", "Alice"), ("voter_3", "Bob"), ("voter_1", "Charlie")):
        client.submitVote(voter, candidate)
    assert "has already voted" in capsys.readouterr().out
    assert admin.show("/close", {})

    answers = iter(["2, 4, 5", "yes"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    admin.reconstruct_tally_from_shares()
    client.fetchResults()
    assert call("/results")[1]["tally"] == {"Alice": 2, "Bob": 1, "Charlie": 0}
    assert "- Alice: 2 votes" in capsys.readouterr().out


def test_an_altered_share_is_reported_and_the_rest_still_count(voting, monkeypatch, capsys):
    call("/open", {}, "admin")
    call("/vote", ballot("voter_1", "Bob"))
    call("/close", {}, "admin")
    bob = voting.election.shares["Bob"]
    bob[0] = bob[0]._replace(value=bob[0].value + 1)

    answers = iter(["1,2,3,4", "no"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    admin.reconstruct_tally_from_shares()
    out = capsys.readouterr().out
    assert "trustee 1's share for Bob has been altered" in out and "- Bob: 1 votes" in out


def test_ballots_cannot_be_forged_altered_or_replayed(voting):
    call("/open", {}, "admin")
    good = ballot("voter_1", "Alice")
    assert call("/vote", good | {"candidate": "Bob"})[0] == 401
    assert call("/vote", good | {"voter_id": "voter_2"})[0] == 401
    assert call("/vote", good)[0] == 200
    assert call("/vote", good)[0] == 409

    call("/close", {}, "admin")
    call("/open", {}, "admin")
    assert call("/vote", good)[0] == 401        # signed for the election before
    assert call("/vote", ballot("voter_1", "Alice"))[0] == 200


def test_a_double_vote_sent_at_the_same_moment_counts_once(voting):
    call("/open", {}, "admin")
    vote, statuses = ballot("voter_1", "Alice"), []
    threads = [threading.Thread(target=lambda: statuses.append(call("/vote", vote)[0])) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(statuses) == [200] + [409] * 19
    assert voting.election.vote_counts["Alice"] == 1


def test_admin_actions_and_shares_need_the_right_token(voting):
    for path in ("/open", "/close", "/reload_keys", "/publish_tally"):
        assert call(path, {})[0] == 401
        assert call(path, {}, "trustee_1")[0] == 401
    call("/open", {}, "admin")
    assert call("/get_tally_shares?share_id=1", role="trustee_1")[0] == 403     # still open
    call("/close", {}, "admin")
    assert call("/get_tally_shares?share_id=1", role="trustee_1")[0] == 200
    assert call("/get_tally_shares?share_id=2", role="trustee_1")[0] == 401
    assert call("/get_tally_shares?share_id=2", role="admin")[0] == 401


def test_counts_past_a_thousand_survive_closing(voting):
    # The tally used to live in a field of 1,009 elements, and closing crashed at that count.
    call("/open", {}, "admin")
    voting.election.vote_counts["Bob"] = 1_000_000
    assert call("/close", {}, "admin")[0] == 200
    replies = [call(f"/get_tally_shares?share_id={i}", role=f"trustee_{i}")[1] for i in (1, 3, 5)]
    assert admin.tally_from_replies(replies)["Bob"] == 1_000_000


def test_malformed_requests_get_an_error_and_not_a_dropped_connection(voting):
    call("/open", {}, "admin")
    good = ballot("voter_1", "Alice")
    for raw in (b"[1, 2]", b"{not json", b"\xff\xfe", b'"text"'):
        assert call("/vote", raw=raw)[0] == 400
    assert call("/vote", good | {"voter_id": ["voter_1"]})[0] == 400
    assert call("/vote", good | {"signature": "!!"})[0] == 400
    assert call("/vote", good | {"candidate": "Mallory"})[0] == 400
    assert call("/vote", good | {"voter_id": "voter_99"})[0] == 400
    assert call("/vote", raw=b" " * 20_000)[0] == 413
    assert call("/get_tally_shares?share_id=x")[0] == 400
    assert call("/nowhere")[0] == 404
    for tally in ({"Alice": 1}, {"Alice": -1, "Bob": 0, "Charlie": 0}, {"Alice": "9", "Bob": 0, "Charlie": 0}):
        call("/close", {}, "admin")
        assert call("/publish_tally", tally, "admin")[0] == 400


def test_a_stalled_client_does_not_block_the_others(voting):
    port = int(admin.SERVER_BASE_URL.rsplit(":", 1)[1])
    with socket.create_connection(("127.0.0.1", port)) as stalled:
        stalled.sendall(b"POST /vote HTTP/1.1\r\n")
        start = time.monotonic()
        assert call("/status")[0] == 200
        assert time.monotonic() - start < 2


def test_one_address_cannot_flood_the_server(voting):
    voting.MAX_VOTES_PER_SECOND = 5
    call("/open", {}, "admin")
    assert [call("/vote", {})[0] for _ in range(8)].count(429) >= 1


def test_registering_more_voters_keeps_the_earlier_keys(voting, monkeypatch):
    database = Path("public_keys.json")
    before = json.loads(database.read_text())
    monkeypatch.setattr("builtins.input", lambda *_: "2")
    registrar.main()
    after = json.loads(database.read_text())
    assert list(after) == [f"voter_{i}" for i in range(1, 6)]
    assert all(after[v] == key for v, key in before.items())


def test_the_server_and_admin_agree_on_the_sharing_parameters(voting):
    assert (voting.TALLY_N_SHARES, voting.TALLY_THRESHOLD) == (admin.TALLY_N_SHARES, admin.TALLY_THRESHOLD)
    assert vss.Q > 10**600
