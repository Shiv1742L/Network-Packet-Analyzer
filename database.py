
import sqlite3
from pathlib import Path

# Store the database inside the project folder
DB_PATH = Path(__file__).resolve().parent / "traffic_data.db"


def init_db():
    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS packets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source_ip TEXT,
            destination_ip TEXT,
            protocol TEXT,
            size_bytes INTEGER
        )
    """)

    connection.commit()
    connection.close()


def save_packet(packet):
    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO packets
        (timestamp, source_ip, destination_ip, protocol, size_bytes)
        VALUES (?, ?, ?, ?, ?)
    """, (
        packet["Time"],
        packet["Source IP"],
        packet["Destination IP"],
        packet["Protocol"],
        packet["Size (Bytes)"]
    ))

    connection.commit()
    connection.close()


def get_packets():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute("""
        SELECT timestamp, source_ip, destination_ip, protocol, size_bytes
        FROM packets
        ORDER BY id
    """)

    rows = cursor.fetchall()
    connection.close()

    return [
        {
            "Time": row["timestamp"],
            "Source IP": row["source_ip"],
            "Destination IP": row["destination_ip"],
            "Protocol": row["protocol"],
            "Size (Bytes)": row["size_bytes"]
        }
        for row in rows
    ]
