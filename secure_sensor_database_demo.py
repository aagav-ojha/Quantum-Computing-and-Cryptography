import json
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidTag

from bb84_protocol import BB84Result, display_result, run_bb84_protocol
from secure_sensor_demo import encrypt_sensor_data, decrypt_sensor_data


# SQLite file is created if it doesnt exist
DATABASE_FILE = Path(__file__).with_name("secure_iot_demo.db")


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect_database() -> sqlite3.Connection:
    connection = sqlite3.connect(DATABASE_FILE)
    connection.row_factory = sqlite3.Row
    # Each transmission should belong to a BB84 session
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def create_database() -> None:

    with connect_database() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS bb84_sessions (
                session_id TEXT PRIMARY KEY,
                created_at_utc TEXT NOT NULL,
                eve_present INTEGER NOT NULL CHECK (eve_present IN (0, 1)),
                transmitted_qubits INTEGER NOT NULL,
                sifted_key_length INTEGER NOT NULL,
                tested_bits INTEGER NOT NULL,
                errors_found INTEGER NOT NULL,
                qber_percent REAL NOT NULL,
                key_status TEXT NOT NULL
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS sensor_transmissions (
                transmission_id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                recorded_at_utc TEXT NOT NULL,
                device_id TEXT NOT NULL,
                reading_number INTEGER NOT NULL,
                temperature_c REAL NOT NULL,
                humidity_percent REAL NOT NULL,
                nonce TEXT,
                ciphertext TEXT,
                decrypted_json TEXT,
                transmission_status TEXT NOT NULL,

                FOREIGN KEY (session_id)
                    REFERENCES bb84_sessions(session_id)
            )
            """
        )

        connection.commit()

    print(f"\nDatabase ready: {DATABASE_FILE.name}")


def create_demo_sensor_reading(
    reading_number: int,
    temperature_c: float,
    humidity_percent: float
) -> Dict[str, Any]:

    return {
        "device_id": "ESP32_SENSOR_01",
        "reading_number": reading_number,
        "temperature_c": temperature_c,
        "humidity_percent": humidity_percent,
        "timestamp": utc_timestamp()
    }


def determine_key_status(result: BB84Result) -> str:

    # Checking QBER and whether both keys match
    if not result.key_accepted:
        return "REJECTED_QBER"

    if not result.same_final_key:
        return "REJECTED_KEY_MISMATCH"

    return "ACCEPTED"


def create_and_save_bb84_session(
    eve_present: bool
) -> Tuple[str, BB84Result, str]:

    session_id = "SESSION_" + secrets.token_hex(4).upper()

    print("\n" + "=" * 75)
    if eve_present:
        print(f"STARTING ATTACK SESSION: {session_id}")
    else:
        print(f"STARTING NORMAL SESSION: {session_id}")
    print("=" * 75)

    # Generating a new BB84 session
    result = run_bb84_protocol(
        number_of_qubits=2048,
        eve_present=eve_present,
        test_fraction=0.25,
        qber_threshold=0.15
    )

    display_result(result)

    key_status = determine_key_status(result)

    with connect_database() as connection:
        connection.execute(
            """
            INSERT INTO bb84_sessions (
                session_id,
                created_at_utc,
                eve_present,
                transmitted_qubits,
                sifted_key_length,
                tested_bits,
                errors_found,
                qber_percent,
                key_status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                utc_timestamp(),
                int(eve_present),
                result.transmitted_qubits,
                result.sifted_key_length,
                result.tested_bits,
                result.errors_found,
                round(result.qber * 100, 2),
                key_status
            )
        )

        connection.commit()

    print(f"\nBB84 session stored in database: {session_id}")
    print(f"Session key status: {key_status}")

    return session_id, result, key_status


def save_sensor_transmission(
    session_id: str,
    sensor_data: Dict[str, Any],
    encrypted_packet: Optional[Dict[str, str]],
    decrypted_data: Optional[Dict[str, Any]],
    transmission_status: str
) -> None:

    nonce = None
    ciphertext = None
    decrypted_json = None

    if encrypted_packet is not None:
        nonce = encrypted_packet["nonce"]
        ciphertext = encrypted_packet["ciphertext"]

    if decrypted_data is not None:
        decrypted_json = json.dumps(decrypted_data)

    with connect_database() as connection:
        connection.execute(
            """
            INSERT INTO sensor_transmissions (
                session_id,
                recorded_at_utc,
                device_id,
                reading_number,
                temperature_c,
                humidity_percent,
                nonce,
                ciphertext,
                decrypted_json,
                transmission_status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                utc_timestamp(),
                sensor_data["device_id"],
                sensor_data["reading_number"],
                sensor_data["temperature_c"],
                sensor_data["humidity_percent"],
                nonce,
                ciphertext,
                decrypted_json,
                transmission_status
            )
        )

        connection.commit()

    print(f"Database record saved: {transmission_status}")


def securely_process_and_store_reading(
    session_id: str,
    bb84_result: BB84Result,
    key_status: str,
    sensor_data: Dict[str, Any]
) -> None:

    print("\n" + "-" * 75)
    print(f"PROCESSING SENSOR READING #{sensor_data['reading_number']}")
    print("-" * 75)

    print("\nOriginal Sensor Data:")
    print(json.dumps(sensor_data, indent=4))

    # Dont transmit if the key was rejected
    if key_status != "ACCEPTED":
        print("\nSECURITY WARNING:")
        print("This BB84 session is not secure.")
        print("Sensor transmission has been blocked.")

        save_sensor_transmission(
            session_id=session_id,
            sensor_data=sensor_data,
            encrypted_packet=None,
            decrypted_data=None,
            transmission_status="BLOCKED_INSECURE_SESSION"
        )
        return

    # Encrypt with Alice key and decrypt with Bob key
    encrypted_packet = encrypt_sensor_data(
        sensor_data=sensor_data,
        alice_key_bits=bb84_result.alice_final_key
    )

    print("\nEncrypted Packet:")
    print(json.dumps(encrypted_packet, indent=4))

    try:
        decrypted_data = decrypt_sensor_data(
            encrypted_packet=encrypted_packet,
            bob_key_bits=bb84_result.bob_final_key
        )

    except InvalidTag:
        print("\nTransmission Status: DECRYPTION FAILED")

        save_sensor_transmission(
            session_id=session_id,
            sensor_data=sensor_data,
            encrypted_packet=encrypted_packet,
            decrypted_data=None,
            transmission_status="DECRYPTION_FAILED"
        )
        return

    print("\nDecrypted Sensor Data:")
    print(json.dumps(decrypted_data, indent=4))

    if decrypted_data == sensor_data:
        transmission_status = "SUCCESS"
        print("\nTransmission Status: SUCCESS")
    else:
        transmission_status = "DATA_MISMATCH"
        print("\nTransmission Status: DATA MISMATCH")

    save_sensor_transmission(
        session_id=session_id,
        sensor_data=sensor_data,
        encrypted_packet=encrypted_packet,
        decrypted_data=decrypted_data,
        transmission_status=transmission_status
    )


def display_database_summary() -> None:

    with connect_database() as connection:
        sessions = connection.execute(
            """
            SELECT
                session_id,
                eve_present,
                qber_percent,
                key_status
            FROM bb84_sessions
            ORDER BY created_at_utc DESC
            LIMIT 10
            """
        ).fetchall()

        transmissions = connection.execute(
            """
            SELECT
                sensor_transmissions.transmission_id,
                sensor_transmissions.session_id,
                sensor_transmissions.reading_number,
                sensor_transmissions.temperature_c,
                sensor_transmissions.humidity_percent,
                sensor_transmissions.transmission_status,
                bb84_sessions.eve_present,
                bb84_sessions.qber_percent
            FROM sensor_transmissions
            JOIN bb84_sessions
                ON sensor_transmissions.session_id = bb84_sessions.session_id
            ORDER BY sensor_transmissions.transmission_id DESC
            LIMIT 20
            """
        ).fetchall()

    print("\n" + "=" * 75)
    print("SAVED BB84 SESSIONS")
    print("=" * 75)

    if not sessions:
        print("No BB84 sessions stored.")
    else:
        print(f"{'Session ID':<22}{'Eve':<8}{'QBER %':<12}{'Key Status'}")
        print("-" * 75)

        for row in sessions:
            eve_text = "ON" if row["eve_present"] else "OFF"
            print(
                f"{row['session_id']:<22}"
                f"{eve_text:<8}"
                f"{row['qber_percent']:<12.2f}"
                f"{row['key_status']}"
            )

    print("\n" + "=" * 95)
    print("SAVED SENSOR TRANSMISSIONS")
    print("=" * 95)

    if not transmissions:
        print("No sensor transmissions stored.")
    else:
        print(
            f"{'ID':<6}"
            f"{'Session ID':<22}"
            f"{'Read #':<10}"
            f"{'Temp °C':<12}"
            f"{'Humidity %':<14}"
            f"{'Eve':<8}"
            f"{'QBER %':<10}"
            f"{'Status'}"
        )
        print("-" * 95)

        for row in reversed(transmissions):
            eve_text = "ON" if row["eve_present"] else "OFF"

            print(
                f"{row['transmission_id']:<6}"
                f"{row['session_id']:<22}"
                f"{row['reading_number']:<10}"
                f"{row['temperature_c']:<12.2f}"
                f"{row['humidity_percent']:<14.2f}"
                f"{eve_text:<8}"
                f"{row['qber_percent']:<10.2f}"
                f"{row['transmission_status']}"
            )


def main() -> None:

    print("\nDATABASE-CONNECTED SECURE IoT SENSOR DEMONSTRATION")
    print("Using simulated BB84, AES-GCM and SQLite")

    create_database()

    # First lets try without Eve
    normal_session_id, normal_result, normal_key_status = (
        create_and_save_bb84_session(eve_present=False)
    )

    normal_readings = [
        create_demo_sensor_reading(1, 27.50, 61.00),
        create_demo_sensor_reading(2, 27.70, 60.80),
        create_demo_sensor_reading(3, 27.90, 60.50)
    ]

    for reading in normal_readings:
        securely_process_and_store_reading(
            session_id=normal_session_id,
            bb84_result=normal_result,
            key_status=normal_key_status,
            sensor_data=reading
        )

    # Now lets try with Eve
    attack_session_id, attack_result, attack_key_status = (
        create_and_save_bb84_session(eve_present=True)
    )

    attacked_reading = create_demo_sensor_reading(4, 28.10, 60.20)

    securely_process_and_store_reading(
        session_id=attack_session_id,
        bb84_result=attack_result,
        key_status=attack_key_status,
        sensor_data=attacked_reading
    )

    # Displaying the saved sessions and sensor readings
    display_database_summary()

    print("\n" + "=" * 75)
    print("DEMONSTRATION COMPLETED")
    print("=" * 75)
    print(f"Database file saved at:\n{DATABASE_FILE}")


if __name__ == "__main__":
    main()
