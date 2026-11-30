# Toy LWE implementation, not ML-KEM or secure for real data.

from dataclasses import dataclass
import secrets

# small parameters for testing only
Q = 257             # modulus
N = 8               # size of secret key
M = 32              # no of public equations
DEFAULT_NOISE = 1   # error size

rng = secrets.SystemRandom()

@dataclass
class PublicKey:
    A: list[list[int]]
    b: list[int]

@dataclass
class Ciphertext:
    u: list[int]
    v: int




def dot(a: list[int], b: list[int]) -> int:
    return sum(x * y for x, y in zip(a, b))




def generate_keys(noise: int = DEFAULT_NOISE) -> tuple[PublicKey, list[int]]:
    # b = As + e (mod Q)
    secret_key = [rng.randrange(Q) for _ in range(N)]
    A = [[rng.randrange(Q) for _ in range(N)] for _ in range(M)]
    errors = [rng.randint(-noise, noise) for _ in range(M)]
    b = [(dot(row, secret_key) + error) % Q
         for row, error in zip(A, errors)]
    return PublicKey(A, b), secret_key





def encrypt_bit(bit: int, public_key: PublicKey) -> Ciphertext:
    # choose a random subset of the public equations
    if bit not in (0, 1):
        raise ValueError("The plaintext must be a bit: 0 or 1.")

    chosen = [rng.randrange(2) for _ in range(M)]
    u = [sum(chosen[i] * public_key.A[i][j] for i in range(M)) % Q
         for j in range(N)]
    v = (sum(chosen[i] * public_key.b[i] for i in range(M))
         + bit * (Q // 2)) % Q
    return Ciphertext(u, v)




def decrypt_bit(ciphertext: Ciphertext, secret_key: list[int]) -> int:
    # check if the residue is closer to 0 or Q//2
    value = (ciphertext.v - dot(ciphertext.u, secret_key)) % Q
    distance_to_zero = min(value, Q - value)
    distance_to_one = abs(value - Q // 2)
    return 0 if distance_to_zero < distance_to_one else 1



def encrypt_temperature(temperature: int, public_key: PublicKey) -> list[Ciphertext]:
    # convert temperature into 8 bits
    if not 0 <= temperature <= 255:
        raise ValueError("Temperature must be an integer from 0 to 255.")
    bits = [int(b) for b in f"{temperature:08b}"]
    return [encrypt_bit(bit, public_key) for bit in bits]



def decrypt_temperature(packet: list[Ciphertext], secret_key: list[int]) -> int:
    bits = "".join(str(decrypt_bit(ct, secret_key)) for ct in packet)
    return int(bits, 2)





def run_noise_experiment(trials: int = 200) -> None:

    # Now lets vary the noise and see the bit error rate

    print("\nNOISE EXPERIMENT")
    print("Error size  | Wrong bits | Bit error rate")
    print("-" * 42)

    for noise in (0, 1, 3, 6, 10, 16):
        public_key, secret_key = generate_keys(noise)
        failures = 0
        for _ in range(trials):
            original = rng.randrange(2)
            recovered = decrypt_bit(encrypt_bit(original, public_key), secret_key)
            failures += (original != recovered)
        print(f"{noise:^11} | {failures:^10} | {100 * failures / trials:6.2f}%")




def main() -> None:
    print("\nTOY LWE POST-QUANTUM ENCRYPTION DEMONSTRATION")
    print("Educational simulation only — not secure for real data")

    public_key, secret_key = generate_keys()
    print("\n1. Key generation")
    print(f"Created {M} public equations with {N} unknowns modulo {Q}.")

    print("Public key example, first row:", public_key.A[0])
    print("Public key example, first b:", public_key.b[0])
    print("Private key generated (not displayed).")

    print("\n2. Encrypt one bit")
    original_bit = 1
    ciphertext = encrypt_bit(original_bit, public_key)
    recovered_bit = decrypt_bit(ciphertext, secret_key)

    print("Original bit:", original_bit)
    print("Ciphertext v:", ciphertext.v)
    print("Recovered bit:", recovered_bit)
    print("Success:", original_bit == recovered_bit)


    print("\n3. Simulated IoT sensor reading")
    temperature = 27  # Eg temperature in Celcius
    packet = encrypt_temperature(temperature, public_key)
    received_temperature = decrypt_temperature(packet, secret_key)
    print(f"Original temperature: {temperature} C")
    print("Encrypted as 8 separate bit ciphertexts.")
    print(f"Recovered temperature: {received_temperature} C")
    print("Success:", temperature == received_temperature)

    run_noise_experiment()
    
    print("\nObservation: More error can make decryption unreliable.")
    print("Small noise in this demo does NOT imply strong cryptographic security.")


if __name__ == "__main__":
    main()
