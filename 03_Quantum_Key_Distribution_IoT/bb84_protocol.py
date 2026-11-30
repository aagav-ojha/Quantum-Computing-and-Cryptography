from dataclasses import dataclass
import secrets
from typing import List, Optional


# Z basis: |0>, |1> ; X basis: |+>, |->
Z_BASIS = "Z"
X_BASIS = "X"
BASES = [Z_BASIS, X_BASIS]


@dataclass
class BB84Result:

    eve_present: bool
    transmitted_qubits: int
    sifted_key_length: int
    tested_bits: int
    errors_found: int
    qber: float
    key_accepted: bool
    alice_final_key: List[int]
    bob_final_key: List[int]
    same_final_key: bool


def generate_random_bits(number_of_bits: int) -> List[int]:
    return [secrets.randbelow(2) for _ in range(number_of_bits)]


def generate_random_bases(number_of_bases: int) -> List[str]:
    return [secrets.choice(BASES) for _ in range(number_of_bases)]


def measure_qubit(
    prepared_bit: int,
    prepared_basis: str,
    measurement_basis: str
) -> int:

    # If bases dont match, measurement gives a random bit
    if prepared_basis == measurement_basis:
        return prepared_bit

    return secrets.randbelow(2)


def calculate_qber(alice_bits: List[int], bob_bits: List[int]) -> tuple[int, float]:

    if len(alice_bits) != len(bob_bits):
        raise ValueError("Alice and Bob must compare the same number of bits.")

    if len(alice_bits) == 0:
        return 0, 0.0

    # QBER = no of mismatched bits / total bits tested
    errors = sum(
        1 for alice_bit, bob_bit in zip(alice_bits, bob_bits)
        if alice_bit != bob_bit
    )

    qber = errors / len(alice_bits)

    return errors, qber


def run_bb84_protocol(
    number_of_qubits: int = 512,
    eve_present: bool = False,
    test_fraction: float = 0.25,
    qber_threshold: float = 0.15
) -> BB84Result:

    if number_of_qubits < 16:
        raise ValueError("Use at least 16 qubits for a meaningful simulation.")

    if not 0 < test_fraction < 1:
        raise ValueError("test_fraction must be between 0 and 1.")

    # Alice prepares random bits in random bases
    alice_bits = generate_random_bits(number_of_qubits)
    alice_bases = generate_random_bases(number_of_qubits)

    # Lets consider Eve intercepting all the qubits
    if eve_present:
        eve_bases = generate_random_bases(number_of_qubits)

        eve_measured_bits = [
            measure_qubit(alice_bit, alice_basis, eve_basis)
            for alice_bit, alice_basis, eve_basis
            in zip(alice_bits, alice_bases, eve_bases)
        ]

        channel_bits = eve_measured_bits
        channel_bases = eve_bases

    else:
        channel_bits = alice_bits
        channel_bases = alice_bases

    # Bob measures in his own random bases
    bob_bases = generate_random_bases(number_of_qubits)

    bob_measured_bits = [
        measure_qubit(channel_bit, channel_basis, bob_basis)
        for channel_bit, channel_basis, bob_basis
        in zip(channel_bits, channel_bases, bob_bases)
    ]

    # We only keep the bits for which bases match
    matching_positions = [
        position
        for position in range(number_of_qubits)
        if alice_bases[position] == bob_bases[position]
    ]

    alice_sifted_key = [alice_bits[position] for position in matching_positions]
    bob_sifted_key = [bob_measured_bits[position] for position in matching_positions]

    if len(alice_sifted_key) < 4:
        raise RuntimeError(
            "Not enough sifted bits were produced. Increase number_of_qubits."
        )

    # Some of the sifted bits are used to calculate QBER
    number_of_test_bits = max(1, int(len(alice_sifted_key) * test_fraction))

    random_generator = secrets.SystemRandom()

    test_positions = set(
        random_generator.sample(
            range(len(alice_sifted_key)),
            number_of_test_bits
        )
    )

    alice_test_bits = [
        alice_sifted_key[position]
        for position in test_positions
    ]

    bob_test_bits = [
        bob_sifted_key[position]
        for position in test_positions
    ]

    errors_found, qber = calculate_qber(alice_test_bits, bob_test_bits)

    # Removing the bits which were revealed
    alice_final_key = [
        alice_sifted_key[position]
        for position in range(len(alice_sifted_key))
        if position not in test_positions
    ]

    bob_final_key = [
        bob_sifted_key[position]
        for position in range(len(bob_sifted_key))
        if position not in test_positions
    ]

    # 15% is just a threshold for this simulation
    key_accepted = qber <= qber_threshold and len(alice_final_key) > 0

    same_final_key = alice_final_key == bob_final_key

    return BB84Result(
        eve_present=eve_present,
        transmitted_qubits=number_of_qubits,
        sifted_key_length=len(alice_sifted_key),
        tested_bits=number_of_test_bits,
        errors_found=errors_found,
        qber=qber,
        key_accepted=key_accepted,
        alice_final_key=alice_final_key,
        bob_final_key=bob_final_key,
        same_final_key=same_final_key
    )


def bits_to_string(bits: List[int], maximum_length: Optional[int] = 64) -> str:

    bit_string = "".join(str(bit) for bit in bits)

    if maximum_length is not None and len(bit_string) > maximum_length:
        return bit_string[:maximum_length] + "..."

    return bit_string


def display_result(result: BB84Result) -> None:

    mode = "ATTACK MODE: Eve is intercepting" if result.eve_present else "NORMAL MODE: No Eve"

    print("\n" + "=" * 65)
    print(mode)
    print("=" * 65)

    print(f"Transmitted qubits        : {result.transmitted_qubits}")
    print(f"Sifted key length         : {result.sifted_key_length}")
    print(f"Bits used for QBER test   : {result.tested_bits}")
    print(f"Errors found in test bits : {result.errors_found}")
    print(f"QBER                      : {result.qber * 100:.2f}%")

    if result.key_accepted:
        print("Key status                : ACCEPTED")
    else:
        print("Key status                : REJECTED - possible eavesdropping")

    print(f"Remaining key length      : {len(result.alice_final_key)}")
    print(f"Alice key preview         : {bits_to_string(result.alice_final_key)}")
    print(f"Bob key preview           : {bits_to_string(result.bob_final_key)}")

    # Comparing full keys directly is only for this simulation
    print(f"Final keys identical      : {result.same_final_key}")


def run_multiple_trials(
    number_of_trials: int = 20,
    number_of_qubits: int = 512,
    eve_present: bool = False
) -> None:

    # Now lets repeat the experiment for multiple trials
    qber_values = []
    accepted_count = 0

    for _ in range(number_of_trials):
        result = run_bb84_protocol(
            number_of_qubits=number_of_qubits,
            eve_present=eve_present,
            test_fraction=0.25,
            qber_threshold=0.15
        )

        qber_values.append(result.qber)

        if result.key_accepted:
            accepted_count += 1

    average_qber = sum(qber_values) / number_of_trials
    acceptance_rate = accepted_count / number_of_trials

    condition = "With Eve" if eve_present else "Without Eve"

    print("\n" + "-" * 55)
    print(f"Multiple Trial Analysis: {condition}")
    print("-" * 55)
    print(f"Number of trials     : {number_of_trials}")
    print(f"Qubits per trial     : {number_of_qubits}")
    print(f"Average QBER         : {average_qber * 100:.2f}%")
    print(f"Key acceptance rate  : {acceptance_rate * 100:.2f}%")


def main() -> None:
    print("\nBB84 QUANTUM KEY DISTRIBUTION SIMULATION")

    normal_result = run_bb84_protocol(
        number_of_qubits=512,
        eve_present=False,
        test_fraction=0.25,
        qber_threshold=0.15
    )

    attack_result = run_bb84_protocol(
        number_of_qubits=512,
        eve_present=True,
        test_fraction=0.25,
        qber_threshold=0.15
    )

    display_result(normal_result)
    display_result(attack_result)

    run_multiple_trials(
        number_of_trials=20,
        number_of_qubits=512,
        eve_present=False
    )

    run_multiple_trials(
        number_of_trials=20,
        number_of_qubits=512,
        eve_present=True
    )


if __name__ == "__main__":
    main()
