import json
import os
import sys
import urllib.request
from urllib.error import HTTPError, URLError

import vss
from tokens import load_token

# Server address and the tally secret-sharing parameters (5 shares, threshold 3).
SERVER_BASE_URL = os.environ.get("VOTING_SERVER", "http://127.0.0.1:5000")

TALLY_N_SHARES = 5
TALLY_THRESHOLD = 3


# Send a request with the given role's token, print any error, and return the JSON reply
# (None if it failed). POSTs if there's a body, GETs otherwise.
def call(path, body=None, role="admin"):
    headers = {"Content-Type": "application/json"}
    token = load_token(role)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None if body is None else json.dumps(body).encode("utf-8")
    try:
        with urllib.request.urlopen(urllib.request.Request(SERVER_BASE_URL + path, data, headers), timeout=10) as r:
            return json.load(r)
    except HTTPError as e:
        try:
            print(f"Error {e.code}: {json.load(e)['error']}")
        except (ValueError, KeyError, TypeError):
            print(f"Error {e.code}: could not read the server's response.")
    except (URLError, TimeoutError) as e:
        print(f"Network Error: {getattr(e, 'reason', e)}")
    return None


# Call an endpoint and print whatever it answers.
def show(path, body=None):
    response = call(path, body)
    if response is not None:
        print(response)
    return response


# Ask which trustees are present. Returns their share IDs, or None if the input is invalid.
def choose_share_ids():
    chosen = input(f"Enter {TALLY_THRESHOLD} or more share IDs (1-{TALLY_N_SHARES}) separated by commas "
                   "(e.g., 1,2,3): ")
    try:
        share_ids = sorted({int(x) for x in chosen.split(",") if x.strip()})
    except ValueError:
        print("Invalid input: Share IDs must be integers.")
        return None
    if len(share_ids) < TALLY_THRESHOLD:
        print(f"Error: You must provide at least {TALLY_THRESHOLD} share IDs for reconstruction.")
        return None
    if not all(1 <= i <= TALLY_N_SHARES for i in share_ids):
        print(f"Error: Share IDs must be between 1 and {TALLY_N_SHARES}.")
        return None
    return share_ids


# Rebuild each candidate's count from the trustees' replies. Every share is checked against
# the published commitments first, and altered ones are reported and left out.
def tally_from_replies(replies):
    tally = {}
    for candidate, commitments in replies[0]["commitments"].items():
        shares = [vss.VerifiableShare(r["share_id"], **r["candidate_tally_shares"][candidate]) for r in replies]
        for share in shares:
            if not vss.verify(share, commitments):
                print(f"Warning: trustee {share.index}'s share for {candidate} has been altered. Ignoring it.")
        tally[candidate] = vss.recover(shares, commitments)
    return tally


# Collect a quorum of shares and reconstruct each candidate's vote count,
# then optionally publish the final tally. Requires the election to be CLOSED.
def reconstruct_tally_from_shares():
    status = call("/status")
    if status is None or status["status"] != "CLOSED":
        print("Error: Election must be CLOSED to reconstruct the tally.")
        return

    print(f"\n--- Reconstructing Tally (requires {TALLY_THRESHOLD} of {TALLY_N_SHARES} shares) ---")
    share_ids = choose_share_ids()
    if share_ids is None:
        return

    # Each trustee's share needs that trustee's own token.
    replies = [call(f"/get_tally_shares?share_id={i}", role=f"trustee_{i}") for i in share_ids]
    replies = [r for r in replies if r is not None]
    if len(replies) < TALLY_THRESHOLD:
        print(f"Error: Only {len(replies)} shares could be retrieved.")
        return
    if any(r["commitments"] != replies[0]["commitments"] for r in replies):
        print("Error: The trustees' shares come from different elections.")
        return

    try:
        tally = tally_from_replies(replies)
    except ValueError as e:
        print(f"Error: The tally can't be reconstructed. {e}")
        return
    print("\n--- Reconstructed Final Tally ---")
    for candidate, count in tally.items():
        print(f"- {candidate}: {count} votes")
    print("-" * 35)

    answer = input("\nDo you want to publish this final tally to make it viewable by clients? (yes/no): ")
    if answer.strip().lower() == "yes":
        show("/publish_tally", tally)
    else:
        print("Tally not published.")


# Print available admin commands.
def print_usage():
    print("Usage: python admin.py [open|close|status|reload_keys|reconstruct_tally]")
    print("  open    : Open the election for voting.")
    print("  close   : Close the election.")
    print("  status  : Get the current status of the election.")
    print("  reload_keys : Reload the public keys database from registrar's file.")
    print("  reconstruct_tally : Reconstruct the final vote tally using Shamir Secret Sharing.")


# Parse the command-line action and dispatch to the matching handler.
def main():
    action = sys.argv[1].lower() if len(sys.argv) > 1 else ""
    if action in ("open", "close", "reload_keys"):
        ok = show(f"/{action}", {}) is not None
    elif action == "status":
        ok = show("/status") is not None
    elif action == "reconstruct_tally":
        reconstruct_tally_from_shares()
        ok = True
    else:
        print_usage()
        ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
