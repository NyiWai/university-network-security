import unittest
from monitoring.bandwidth_monitor import measure_client_bandwidth


class BandwidthMonitorValidationTests(unittest.TestCase):
    def test_rejects_public_subnet(self):
        with self.assertRaises(ValueError):
            measure_client_bandwidth("wlan0", "8.8.8.0/24", 5)

    def test_rejects_invalid_duration(self):
        with self.assertRaises(ValueError):
            measure_client_bandwidth("wlan0", "10.42.0.0/24", 60)


if __name__ == "__main__":
    unittest.main()
