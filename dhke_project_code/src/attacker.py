from diffie_hellman import DiffieHellman


class Attacker:
    def __init__(self, name="Eve", dh=None):
        self.name = name
        self.dh = dh if dh else DiffieHellman()
        self.private_key = self.dh.generate_private_key()
        self.public_key = self.dh.generate_public_key(self.private_key)

        self.secret_with_alice = None
        self.secret_with_bob = None

    def intercept_public_key(self, public_key):
        print(f"[{self.name}] Intercepted public key: {public_key}")
        return public_key

    def replace_public_key(self, original_public_key):
        print(f"[{self.name}] Intercepted public key: {original_public_key}")
        print(f"[{self.name}] Replaced it with Eve's public key: {self.public_key}")
        return self.public_key

    def compute_secret_with_alice(self, alice_public_key):
        self.secret_with_alice = self.dh.compute_shared_secret(
            alice_public_key,
            self.private_key
        )
        return self.secret_with_alice

    def compute_secret_with_bob(self, bob_public_key):
        self.secret_with_bob = self.dh.compute_shared_secret(
            bob_public_key,
            self.private_key
        )
        return self.secret_with_bob