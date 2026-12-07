from datetime import datetime, timezone
import random

SCENARIO_NAMES = ["Normal activity", "Brute-force simulation", "Unusual data transfer",
                  "Port / destination sweep simulation"]

_NORMAL = {"failed_logins": 0, "connection_count": 22, "bytes_out": 180000,
           "unique_destinations": 7, "avg_packet_size": 720}


def generate_scenario(name, rng=None):
    """Return a feature sample for a built-in scenario.

    Without `rng` the sample is the fixed demonstration vector. With a
    `random.Random`, values are jittered inside each scenario's range so the
    evaluation can run many different samples.
    """
    normal = dict(_NORMAL)
    if rng is not None:
        normal = {
            "failed_logins": rng.choice([0, 0, 0, 1]),
            "connection_count": int(_NORMAL["connection_count"] * rng.uniform(0.6, 1.4)),
            "bytes_out": int(_NORMAL["bytes_out"] * rng.uniform(0.5, 1.6)),
            "unique_destinations": max(1, int(_NORMAL["unique_destinations"] * rng.uniform(0.6, 1.4))),
            "avg_packet_size": round(_NORMAL["avg_packet_size"] * rng.uniform(0.7, 1.2), 1),
        }
    scenarios = {
        "Normal activity": normal,
        "Brute-force simulation": {**normal, "failed_logins": 15, "connection_count": 75},
        "Unusual data transfer": {**normal, "bytes_out": 85_000_000, "avg_packet_size": 1350},
        "Port / destination sweep simulation": {**normal, "connection_count": 220, "unique_destinations": 110},
    }
    if rng is not None:
        scenarios["Brute-force simulation"].update(failed_logins=rng.randint(10, 30),
                                                    connection_count=rng.randint(50, 120))
        scenarios["Unusual data transfer"].update(bytes_out=rng.randint(60_000_000, 200_000_000),
                                                  avg_packet_size=round(rng.uniform(1200, 1450), 1))
        scenarios["Port / destination sweep simulation"].update(connection_count=rng.randint(160, 300),
                                                                unique_destinations=rng.randint(90, 200))
    features = dict(scenarios[name])
    return {"timestamp": datetime.now(timezone.utc).isoformat(), "features": features}
