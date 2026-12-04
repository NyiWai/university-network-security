import sqlite3
import tempfile
import unittest
from pathlib import Path

import core.database as database


class DatabaseMigrationTests(unittest.TestCase):
    def test_old_device_table_is_upgraded_without_data_loss(self):
        original_path = database.DB_PATH
        with tempfile.TemporaryDirectory() as temp:
            database.DB_PATH = Path(temp) / "legacy.db"
            connection = sqlite3.connect(database.DB_PATH)
            connection.execute("""CREATE TABLE devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                mac TEXT NOT NULL DEFAULT '',
                interface TEXT NOT NULL DEFAULT '',
                state TEXT NOT NULL DEFAULT 'UNKNOWN',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                UNIQUE(ip, mac, interface)
            )""")
            connection.execute("INSERT INTO devices(ip, mac, interface, state, first_seen, last_seen) VALUES(?,?,?,?,?,?)",
                               ("10.42.0.88", "c2:bc:23:e3:37:5a", "wlan0", "REACHABLE", "first", "last"))
            connection.commit()
            connection.close()
            try:
                database.initialize_database()
                rows = database.get_all_devices()
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["ip"], "10.42.0.88")
                self.assertIn("hostname", rows[0])
                self.assertIn("source", rows[0])
                self.assertIn("lease_expires", rows[0])
            finally:
                database.DB_PATH = original_path


if __name__ == "__main__":
    unittest.main()
