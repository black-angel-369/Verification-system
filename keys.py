"""Generate an Ed25519 key pair for the verification service."""
from .signing import generate_keypair


if __name__ == "__main__":
    private_key, public_key = generate_keypair()
    print("VERIFICATION_PRIVATE_KEY=" + private_key)
    print("VERIFICATION_PUBLIC_KEY=" + public_key)