# BB84-Based Secure IoT Simulation

An independent Python demonstration connecting simulated BB84 key distribution with AES-GCM encryption and SQLite logging. The BB84 implementation was developed during my sixth semester (2026); the exact dates of the later IoT integration are not recorded.

## Files

| File | Purpose |
| --- | --- |
| `bb84_protocol.py` | Random bits and bases, intercept-resend simulation, sifting, QBER and repeated trials |
| `secure_sensor_demo.py` | SHA-256 derivation of an AES key, AES-GCM encryption/decryption and simulated sensor readings |
| `secure_sensor_database_demo.py` | Session verification, transmission blocking and database logging |
| `secure_iot_demo.db` | Example stored sessions and transmission records |
| `requirements.txt` | Python dependency |

## Running

Keep all three Python modules in the same directory with their original names. Use Python 3.10 or later.

```bash
python -m pip install -r requirements.txt
python bb84_protocol.py
python secure_sensor_demo.py
python secure_sensor_database_demo.py
```

The first script compares QBER and key acceptance with and without Eve. The second demonstrates the encrypted message workflow. The third creates or opens the database, records three readings in a normal session, attempts one reading under an attack session, and displays the stored records. Repeated executions append records to the existing database. Use a copy or a fresh database if you want to preserve the supplied results.

The supplied database contains three accepted and three rejected sessions, nine successful transmissions and three blocked transmissions. Results vary because the protocol uses random choices.

## Limitations

This is a software simulation of BB84, not a physical QKD system. The temperature and humidity data are simulated; no ESP32 hardware is connected. The 15% QBER threshold is illustrative, and direct comparison of final keys substitutes for real reconciliation and confirmation procedures. Privacy amplification and authenticated classical communication are not implemented. Although AES-GCM authenticates encrypted messages, this demonstration does not provide production-grade key management or encrypted-at-rest storage: plaintext sample data are retained in SQLite. Do not use it to protect real data.
