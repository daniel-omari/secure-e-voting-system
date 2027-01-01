# Voting server: HTTP API, JSON handling, ECDSA verification, URL parsing and threading.
import base64  # For decoding the base64 signature from the client
import binascii
import json
import secrets
import threading  # for threading lock
import time  # for rate limiting
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse  # to parse URLs

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import vss
from tokens import header_matches, load_token

TALLY_N_SHARES = 5 # total number of shares for each candidate's tally, one per trustee
TALLY_THRESHOLD = 3 # minimum shares required to reconstruct the tally

# Allowed candidates list. The election runs with three fixed candidates.
ALLOWED_CANDIDATES = ["Alice", "Bob", "Charlie"]

PUBLIC_KEYS_DB_FILE = "public_keys.json"
MAX_BODY_BYTES = 10_000
REQUEST_TIMEOUT_SECONDS = 10 # drop clients that connect and then stall

# Each address may send this many votes a second (basic DoS protection). It's per address
# and not per voter ID, so nobody can use up someone else's allowance by sending their ID.
MAX_VOTES_PER_SECOND = 20


# Everything about the running election. `lock` guards all of it against concurrent requests.
class Election:
    def __init__(self):
        self.lock = threading.Lock()
        self.public_keys = {}
        self.final_tally = None # published by the admin
        self.status = "CLOSED"
        self.reset()

    # Start from zero, under a new ID. Voters sign the ID with their vote, so a ballot
    # from an earlier election, or from before a restart, can't be used again.
    def reset(self):
        self.election_id = secrets.token_hex(16)
        self.vote_counts = {c: 0 for c in ALLOWED_CANDIDATES}
        self.voted_ids = set() # used to prevent double voting
        self.ballots = [] # audit log of accepted ballots
        self.shares = {} # candidate -> one share per trustee
        self.commitments = {} # candidate -> public values to check those shares against


election = Election()
ADMIN_TOKEN = load_token("admin", create=True)
TRUSTEE_TOKENS = {i: load_token(f"trustee_{i}", create=True) for i in range(1, TALLY_N_SHARES + 1)}

recent_votes = {} # address -> times of its requests in the last second
recent_votes_lock = threading.Lock()


# Load (or reload) the registrar's public-key database from disk.
def load_public_keys_database():
    try:
        with open(PUBLIC_KEYS_DB_FILE) as f:
            keys = json.load(f)
    except FileNotFoundError:
        print(f"Warning: {PUBLIC_KEYS_DB_FILE} not found. Nobody is registered yet.")
        keys = {}
    except json.JSONDecodeError:
        print(f"Error: {PUBLIC_KEYS_DB_FILE} is corrupted. Nobody is registered until it's fixed.")
        keys = {}
    with election.lock:
        election.public_keys = keys
    print(f"Loaded public keys for {len(keys)} voters.")

load_public_keys_database() # initial load on server startup


# The exact bytes a voter signs. The client builds the same message.
def vote_message(election_id, voter_id, candidate):
    return json.dumps([election_id, voter_id, candidate]).encode("utf-8")


# Is this address sending votes too quickly?
def rate_limited(address):
    now = time.monotonic()
    with recent_votes_lock:
        for other in [a for a, times in recent_votes.items() if now - times[-1] >= 1]:
            del recent_votes[other]
        times = [t for t in recent_votes.get(address, []) if now - t < 1]
        if len(times) >= MAX_VOTES_PER_SECOND:
            return True
        recent_votes[address] = times + [now]
        return False


# Anything wrong with a request: answered with this status and message.
class RequestError(Exception):
    def __init__(self, status_code, message):
        super().__init__(message)
        self.status_code = status_code


# HTTP handler for the voting API: vote submission, admin actions, and status/results endpoints.
class VotingServerHandler(BaseHTTPRequestHandler):
    timeout = REQUEST_TIMEOUT_SECONDS

    # Send a JSON HTTP response with the given status code.
    def respond(self, status_code, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # Read a JSON object from the request body.
    def read_json(self):
        if self.headers.get_content_type() != "application/json":
            raise RequestError(400, "Content-Type must be application/json")
        length = self.headers.get("Content-Length", "")
        if not length.isdecimal():
            raise RequestError(411, "Content-Length is required")
        if int(length) > MAX_BODY_BYTES:
            raise RequestError(413, "Request body is too large")
        try:
            data = json.loads(self.rfile.read(int(length)))
        except ValueError:
            raise RequestError(400, "Invalid JSON format") from None
        if not isinstance(data, dict):
            raise RequestError(400, "Expected a JSON object")
        return data

    def require_token(self, token, who):
        if not header_matches(self.headers.get("Authorization"), token):
            raise RequestError(401, f"This needs the {who} token.")

    def handle_request(self, routes):
        url = urlparse(self.path)
        try:
            if url.path not in routes:
                raise RequestError(404, "Endpoint not found")
            self.respond(200, routes[url.path](parse_qs(url.query)))
        except RequestError as e:
            print(f"Rejected {self.command} {url.path}: {e}")
            self.respond(e.status_code, {"error": str(e)})

    def do_POST(self):
        self.handle_request({"/open": self.open_election, "/close": self.close_election,
                             "/reload_keys": self.reload_keys, "/vote": self.vote,
                             "/publish_tally": self.publish_tally})

    def do_GET(self):
        self.handle_request({"/status": self.status, "/results": self.results,
                             "/get_tally_shares": self.tally_share})

    # ----- voting -----

    # A vote is accepted only if the election is open, all fields are present, the candidate
    # is valid, the voter hasn't voted yet, and the ECDSA signature verifies against the
    # voter's registered public key.
    def vote(self, _query):
        if rate_limited(self.client_address[0]):
            raise RequestError(429, "Too many requests. Please try again in a second.")
        data = self.read_json()
        wrong = [f for f in ("voter_id", "candidate", "signature") if not isinstance(data.get(f), str)]
        if wrong:
            raise RequestError(400, f"Missing or invalid fields: {', '.join(wrong)}")
        voter_id, candidate = data["voter_id"], data["candidate"]
        if candidate not in ALLOWED_CANDIDATES:
            raise RequestError(400, f"Invalid candidate. Allowed candidates are: {', '.join(ALLOWED_CANDIDATES)}")

        with election.lock:
            self.require_status("OPEN", "Election is not open for voting.")
            election_id = election.election_id
            public_pem = election.public_keys.get(voter_id)
        if public_pem is None:
            raise RequestError(400, f"Voter ID '{voter_id}' is not registered.")
        try:
            signature = base64.b64decode(data["signature"], validate=True)
            public_key = serialization.load_pem_public_key(public_pem.encode("utf-8"))
            public_key.verify(signature, vote_message(election_id, voter_id, candidate), ec.ECDSA(hashes.SHA256()))
        except binascii.Error:
            raise RequestError(400, "Invalid signature format (not valid base64).") from None
        except InvalidSignature:
            raise RequestError(401, "Invalid signature. Vote rejected.") from None

        # Signature valid: record the vote, unless the election changed in the meantime.
        with election.lock:
            self.require_status("OPEN", "Election is not open for voting.")
            if election.election_id != election_id:
                raise RequestError(409, "A new election has started. Please vote again.")
            if voter_id in election.voted_ids:
                raise RequestError(409, f"Voter '{voter_id}' has already voted.")
            election.vote_counts[candidate] += 1
            election.voted_ids.add(voter_id)
            election.ballots.append(data)
            print(f"Valid vote recorded from {voter_id}. {len(election.ballots)} votes so far.")
        return {"message": f"Vote for {candidate} successfully recorded from voter {voter_id}."}

    # ----- admin -----

    def open_election(self, _query):
        self.require_token(ADMIN_TOKEN, "admin")
        with election.lock:
            if election.status == "OPEN":
                return {"message": "Election is already open."}
            election.reset()
            election.final_tally = None
            election.status = "OPEN"
        print("ADMIN: Election opened. Vote counts reset.")
        return {"message": "Election opened successfully."}

    # Close the election and split each candidate's count into shares, one per trustee.
    def close_election(self, _query):
        self.require_token(ADMIN_TOKEN, "admin")
        with election.lock:
            if election.status == "CLOSED":
                return {"message": "Election is already closed."}
            for candidate, count in election.vote_counts.items():
                election.shares[candidate], election.commitments[candidate] = vss.deal(
                    count, TALLY_N_SHARES, TALLY_THRESHOLD)
            election.status = "CLOSED"
        print("ADMIN: Election closed. Tally shares generated.")
        return {"message": "Election closed successfully."}

    def reload_keys(self, _query):
        self.require_token(ADMIN_TOKEN, "admin")
        load_public_keys_database()
        return {"message": "Public keys database reloaded."}

    def publish_tally(self, _query):
        self.require_token(ADMIN_TOKEN, "admin")
        tally = self.read_json()
        if set(tally) != set(ALLOWED_CANDIDATES) or not all(type(v) is int and v >= 0 for v in tally.values()):
            raise RequestError(400, "Invalid tally format. Expected a vote count for each candidate.")
        with election.lock:
            self.require_status("CLOSED", "Tally can only be published when election is CLOSED.")
            election.final_tally = tally
        print(f"ADMIN: Final tally published: {tally}")
        return {"message": "Final tally successfully published."}

    # ----- status, shares and results -----

    def status(self, _query):
        with election.lock:
            return {"status": election.status, "election_id": election.election_id}

    # One trustee's shares, one per candidate. Each trustee's token only works for their own.
    def tally_share(self, query):
        share_id = query.get("share_id", [""])[0]
        if not share_id.isdecimal() or int(share_id) not in TRUSTEE_TOKENS:
            raise RequestError(400, f"'share_id' must be an integer between 1 and {TALLY_N_SHARES}.")
        share_id = int(share_id)
        self.require_token(TRUSTEE_TOKENS[share_id], f"trustee {share_id}")
        with election.lock:
            self.require_status("CLOSED", "Tally shares can only be retrieved when the election is closed.")
            if not election.shares:
                raise RequestError(404, "No election has been held yet.")
            return {"share_id": share_id,
                    "candidate_tally_shares": {c: {"value": s[share_id - 1].value, "blind": s[share_id - 1].blind}
                                               for c, s in election.shares.items()},
                    "commitments": election.commitments}

    def results(self, _query):
        with election.lock:
            self.require_status("CLOSED", "Results can only be retrieved when the election is closed.")
            if election.final_tally is None:
                return {"message": "Election results are secured using Shamir Secret Sharing "
                                   f"({TALLY_THRESHOLD} of {TALLY_N_SHARES} shares required).",
                        "instructions": "The administrator must reconstruct the results and then publish them "
                                        "before they are viewable here."}
            return {"message": "Final Election Tally (Published by Administrator):", "tally": election.final_tally}

    # Call with the lock held.
    def require_status(self, status, message):
        if election.status != status:
            raise RequestError(403, message)

    def log_message(self, *_args):
        pass # the handlers print what matters


# Start the HTTP server on localhost:5000 and run until interrupted.
def run_server(port=5000):
    # Loopback only, because the connection isn't encrypted. Each request gets its own
    # thread, so one slow client doesn't hold up the others.
    httpd = ThreadingHTTPServer(("127.0.0.1", port), VotingServerHandler)
    httpd.daemon_threads = True
    print(f"Starting server on port {port}...")
    print(f"Shamir Secret Sharing for Tally: N_SHARES={TALLY_N_SHARES}, THRESHOLD={TALLY_THRESHOLD}")
    # It should run until manually stopped.
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    httpd.server_close()
    print("Stopping server.")

if __name__ == '__main__':
    run_server()
