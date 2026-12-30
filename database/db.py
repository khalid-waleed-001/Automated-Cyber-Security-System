import sqlite3
import os

DB_PATH = os.path.join(
    os.path.dirname(__file__),
    "incident_history.db"
)


def get_connection():
    return sqlite3.connect(DB_PATH)


def initialize_database():

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_ip TEXT,
            attack_type TEXT,
            risk_score REAL,
            prediction TEXT,
            action TEXT,
            status TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()
    connection.close()


def save_incident(
    source_ip,
    attack_type,
    risk_score,
    prediction,
    action,
    status
):

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO incidents (
            source_ip,
            attack_type,
            risk_score,
            prediction,
            action,
            status
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        source_ip,
        attack_type,
        risk_score,
        prediction,
        action,
        status
    ))

    connection.commit()
    connection.close()


def get_incidents():

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM incidents
        ORDER BY created_at DESC
    """)

    results = cursor.fetchall()

    connection.close()

    return results


if __name__ == "__main__":
    initialize_database()
    print("Database created successfully!")