import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bb84_protocol import BB84Result, display_result, run_bb84_protocol


# Same associated data is needed on both sides
ASSOCIATED_DATA = b"IoT-Sensor-Message-Version-1"


def bb84_bits_to_aes_key(key_bits: List[int]) -> bytes:

    if not key_bits:
        raise ValueError("The BB84 final key is empty.")

    # Using SHA256 to obtain a 32 byte AES key
    bit_string = "".join(str(bit) for bit in key_bits)

    aes_key = hashlib.sha256(bit_string.encode("utf-8")).digest()

    return aes_key


def encrypt_sensor_data(
    sensor_data: Dict[str, Any],
    alice_key_bits: List[int]
) -> Dict[str, str]:

    aes_key = bb84_bits_to_aes_key(alice_key_bits)

    aesgcm = AESGCM(aes_key)

    # Nonce should not be reused with the same key
    nonce = os.urandom(12)

    plaintext = json.dumps(sensor_data).encode("utf-8")

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext,
        ASSOCIATED_DATA
    )

    # Base64 encoding so that we can store/send the packet
    encrypted_packet = {
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }

    return encrypted_packet


def decrypt_sensor_data(
    encrypted_packet: Dict[str, str],
    bob_key_bits: List[int]
) -> Dict[str, Any]:

    aes_key = bb84_bits_to_aes_key(bob_key_bits)

    aesgcm = AESGCM(aes_key)

    nonce = base64.b64decode(encrypted_packet["nonce"])
    ciphertext = base64.b64decode(encrypted_packet["ciphertext"])

    decrypted_bytes = aesgcm.decrypt(
        nonce,
        ciphertext,
        ASSOCIATED_DATA
    )

    decrypted_sensor_data = json.loads(decrypted_bytes.decode("utf-8"))

    return decrypted_sensor_data


def create_sample_sensor_reading() -> Dict[str, Any]:

    return {
        "device_id": "ESP32_SENSOR_01",
        "temperature_c": 27.5,
        "humidity_percent": 61.0,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds")
    }


def transmit_sensor_message(eve_present: bool) -> None:

    mode = "EVE OFF: Normal Secure Communication" if not eve_present else \
           "EVE ON: Simulated Eavesdropping Attack"

    print("\n" + "#" * 75)
    print(mode)
    print("#" * 75)

    # Lets first generate the shared key
    bb84_result: BB84Result = run_bb84_protocol(
        number_of_qubits=1024,
        eve_present=eve_present,
        test_fraction=0.25,
        qber_threshold=0.15
    )

    display_result(bb84_result)

    if not bb84_result.key_accepted:
        print("\nSECURITY WARNING:")
        print("QBER is above the allowed threshold.")
        print("Possible eavesdropping detected.")
        print("Sensor message transmission has been cancelled.")
        return

    # Direct key comparison for simulation only
    if not bb84_result.same_final_key:
        print("\nKEY VERIFICATION FAILED:")
        print("Alice and Bob do not have identical final keys.")
        print("Sensor message transmission has been cancelled.")
        return

    # For now we use simulated sensor data
    sensor_data = create_sample_sensor_reading()

    print("\nOriginal Sensor Data:")
    print(json.dumps(sensor_data, indent=4))

    # Alice encrypts the data using her key
    encrypted_packet = encrypt_sensor_data(
        sensor_data=sensor_data,
        alice_key_bits=bb84_result.alice_final_key
    )

    print("\nEncrypted Message Sent Through Network:")
    print(json.dumps(encrypted_packet, indent=4))

    # Bob tries to decrypt using his key
    try:
        recovered_sensor_data = decrypt_sensor_data(
            encrypted_packet=encrypted_packet,
            bob_key_bits=bb84_result.bob_final_key
        )

        print("\nDecrypted Sensor Data at Receiver:")
        print(json.dumps(recovered_sensor_data, indent=4))

        print("\nTransmission Status: SUCCESS")
        print("Bob successfully recovered the original sensor information.")

    except InvalidTag:
        print("\nTransmission Status: FAILED")
        print("The message could not be decrypted.")
        print("The key may be incorrect or the message may have been modified.")


def main() -> None:

    print("\nSECURE IoT SENSOR COMMUNICATION USING SIMULATED BB84 AND AES-GCM")

    transmit_sensor_message(eve_present=False)

    transmit_sensor_message(eve_present=True)


if __name__ == "__main__":
    main()
