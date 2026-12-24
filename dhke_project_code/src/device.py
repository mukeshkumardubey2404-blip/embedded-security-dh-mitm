from diffie_hellman import DiffieHellman


class Device:
    def __init__(self, name, dh: DiffieHellman):
        self.name = name
        self.dh = dh
        self.private_key = dh.generate_private_key()
        self.public_key = dh.generate_public_key(self.private_key)
        self.shared_secret = None

    def compute_shared_secret(self, received_public_key):
        self.shared_secret = self.dh.compute_shared_secret(
            received_public_key,
            self.private_key
        )
        return self.shared_secret