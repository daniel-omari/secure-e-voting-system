import base64  # For encoding binary signatures as text for JSON
import json
import os

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

serverURL = os.environ.get("VOTING_SERVER", "http://127.0.0.1:5000")
privateKeyDir = "private_keys" # Directory where registrar saves private keys
allowedCandidates = ["Alice", "Bob", "Charlie"]

# Load a voter's ECDSA private key from its PEM file. Returns None if the voter
# is not registered (no key file) or the key cannot be read.
def loadPrivateVoterKey(voter_id: str) -> ec.EllipticCurvePrivateKey | None:
    privateKeyPath = os.path.join(privateKeyDir, f"{voter_id}_private.pem")
    
    if not os.path.exists(privateKeyPath):
        # The function should return an error if the voter ID is not an eligible voter.
        print(f"Error: Private key file for voter ID '{voter_id}' not found at {privateKeyPath}. Please ensure the voter is registered.")
        return None
    
    try:
        with open(privateKeyPath, "rb") as f:
            raw = f.read()
        private_key = serialization.load_pem_private_key(
            raw,
            password=None
        )
        
        return private_key
    
    except ValueError as e:
        print(f"Error: key file for '{voter_id}' appears corrupted or password-protected: {e}")
    return None

# Sign the vote with the voter's key (ECDSA/SHA-256) and return the signature
# base64-encoded for JSON transport. The message must match what the server verifies, and
# includes the election ID so the ballot is only good for this election.
def createVoteSignature(private_key: ec.EllipticCurvePrivateKey, election_id: str, voter_id: str, candidate_name: str) -> str:
    message = json.dumps([election_id, voter_id, candidate_name]).encode('utf-8')
    signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(signature).decode('utf-8')

# Return the current election's status and ID, or None if they can't be retrieved.
def fetchElection(timeout: float = 3.0) -> dict | None:
    try:
        response = requests.get(f"{serverURL}/status", timeout=timeout)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.ConnectionError:
        print("Error: Could not connect to the server. Make sure the server is running.")
        return None
    except requests.exceptions.HTTPError as e:
        print(f"Error fetching status: {e.response.json().get('error', e)}")
        return None
    except (requests.exceptions.RequestException, ValueError) as e:
        print(f"An unexpected error occurred while fetching status: {e}")
        return None

# Sign and submit a vote. Only proceeds if the election is OPEN and the
# candidate is valid; the server re-verifies the signature and eligibility.
def submitVote(voter_id: str, candidate_name: str) -> None:
    election = fetchElection()
    if election is None:
        print("Error: Could not determine election status. Vote not submitted.")
        return
    elect_status = election["status"]
    if elect_status != "OPEN":
        print(f"Error: Election is {elect_status}. Cannot submit vote when election is not OPEN.")
        return
    
    # Load the private key for the given voter ID.
    private_key = loadPrivateVoterKey(voter_id)
    if private_key is None:
        return

    # Validate candidate on client-side for better UX (optional, server will also validate)
    allowed = {c.lower(): c for c in allowedCandidates}
    chosen_normalized = allowed.get(candidate_name.lower())
    if chosen_normalized is None:
        print(f"Error: Invalid candidate '{candidate_name}'. Allowed candidates are: {', '.join(allowedCandidates)}")
        return

    signature = createVoteSignature(private_key, election["election_id"], voter_id, chosen_normalized)

    # Include voter ID, candidate name, and signature in the payload.
    payload = {
        "voter_id": voter_id,
        "candidate": chosen_normalized,
        "signature": signature
    }

    # Print the payload for testing purposes.
    print("\n--- Sending Vote Payload ---")
    print(json.dumps(payload, indent=2))
    print("----------------------------")

    try:
        response = requests.post(f"{serverURL}/vote", json=payload, timeout=5.0)
        response.raise_for_status()  # raise an exception for HTTP errors
        print(f"Server response: {response.json()}")
    except requests.exceptions.HTTPError as e:
        print(f"Error sending vote: {e.response.json().get('error', e)}")
    except requests.exceptions.ConnectionError:
        print("Error: Could not connect to the server. Make sure the server is running.")
    except (requests.exceptions.RequestException, ValueError) as e:
        print(f"An unexpected error occurred: {e}")

# Fetch and display the final tally. Only available once the election is CLOSED
# and the admin has published the reconstructed result.
def fetchResults() -> None:
    election = fetchElection()
    if election is None:
        print("Error: Could not retrieve election status.")
        return
    elect_status = election["status"]

    if elect_status != "CLOSED":
        print(f"Error: Election is {elect_status}. Results can only be retrieved when election is CLOSED.")
        return
    
    try:
        response = requests.get(f"{serverURL}/results", timeout=5.0)
        response.raise_for_status()
        results = response.json()

        # Ensure the response is a dictionary
        if not isinstance(results, dict):
            print("\nError: Server response is not a dictionary.")
            print(json.dumps(results, indent=2))
            return

        # Case 1: Tally has been published and is available
        if "tally" in results and results["tally"] is not None:
            print("\n--- Final Election Tally (Published) ---")
            if "message" in results: # Optionally print the message from the server
                print(f"Server Message: {results['message']}")
            for candidate, count in results["tally"].items():
                print(f"- {candidate}: {count} votes")
            print("----------------------------------------")
        
        # Case 2: Election is closed, but tally is NOT yet published (server provides instructions)
        # This condition requires both 'message' AND 'instructions' keys to be present.
        elif "message" in results and "instructions" in results:
            print("\nElection Results Status:")
            print(f"- {results['message']}")
            print(f"- {results['instructions']}")
            print("\nNote: The administrator has not yet published the final tally after reconstruction.")
            
        # Case 3: If neither of the above, it's an unexpected format
        else:
            print("\nUnexpected results format. Server response:")
            print(json.dumps(results, indent=2))

        print("-" * 25)

    except requests.exceptions.HTTPError as e:
        print(f"Error fetching results: {e.response.json().get('error', e)}")
    except requests.exceptions.ConnectionError:
        print("Error: Could not connect to the server. Make sure the server is running.")
    except (requests.exceptions.RequestException, ValueError) as e:
        print(f"An unexpected error occurred: {e}")

# Interactive CLI: log in by voter ID, then vote / view results / exit.
def main() -> None:
    print("Welcome to the Voting Client!")
    print("Please enter your Voter ID to proceed.")

    voter_id: str | None = None
    while voter_id is None:
        # The voter ID must match a registered key.
        # We'll check if a private key file exists for this ID.
        input_voter_id = input("Enter your Voter ID (e.g., voter_1): ").strip()
        candidate_keyfile = os.path.join(privateKeyDir, f"{input_voter_id}_private.pem")
        if os.path.exists(candidate_keyfile):
            voter_id = input_voter_id
            if loadPrivateVoterKey(voter_id) is None:
                print("Key file exists but could not be loaded. Please check the key file.")
                voter_id = None
            else:
                print(f"Logged in as {voter_id}.")
        else:
            print(f"No private key found for '{input_voter_id}'. Please try again.")

    print("\nCommands: 'vote <candidate_name>', 'results', 'exit'")
    while True:

        try:
            command = input(f"\n{voter_id}> ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nExiting client.")
            break

        if not command:
            continue
        
        cmd_lower = command.lower()
        if cmd_lower == "exit":
            print("Exiting client.")
            break

        elif cmd_lower == "results":
            fetchResults()

        elif cmd_lower == "status":
            election = fetchElection()
            if election:
                print(f"Current Election Status: {election['status']}")
            else:
                print("Failed to retrieve election status.")

        elif cmd_lower.startswith("vote "):
            _, candidate_part = command.split(" ", 1)
            candidate = candidate_part.strip()
            if candidate == "":
                print("Invalid vote command. Usage: 'vote <candidate_name>'")
            else:
                submitVote(voter_id, candidate)
        else:
            print("Unknown command. Please use 'vote <candidate_name>', 'results', or 'exit'.")

if __name__ == "__main__":
    main()
