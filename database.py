
import sqlite3

DATABASE_NAME = "webguard.db"


def get_connection():
    connection = sqlite3.connect(DATABASE_NAME)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS endpoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                url TEXT NOT NULL,
                status_code INTEGER,
                content_type TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            )
        """)

        connection.commit()
    finally:
        connection.close()


def save_endpoints(scan_id, endpoints):
    connection = get_connection()

    try:
        for endpoint in endpoints:
            connection.execute("""
                INSERT INTO endpoints (
                    scan_id,
                    url,
                    status_code,
                    content_type
                )
                VALUES (?, ?, ?, ?)
            """, (
                scan_id,
                endpoint.get("url"),
                endpoint.get("status_code"),
                endpoint.get("content_type"),
            ))

        connection.commit()
    finally:
        connection.close()


def get_endpoints(scan_id):
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT id, scan_id, url, status_code, content_type
            FROM endpoints
            WHERE scan_id = ?
            ORDER BY id
        """, (scan_id,)).fetchall()

        return [dict(row) for row in rows]
    finally:
        connection.close()
