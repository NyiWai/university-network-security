"""Repeatable evaluation of the hybrid detector on the built-in scenarios.

IMPORTANT: this measures the detector against the project's own *simulated*
scenario generator. It shows that the rules and model behave as designed; it
is not an accuracy figure for real university traffic. Nothing is written to
the database.
"""
from __future__ import annotations

import random

from detector.detector import analyze_features
from detector.simulator import generate_scenario, SCENARIO_NAMES

# scenario -> rule expected to fire (None = no alert expected)
EXPECTED_RULE = {
    "Normal activity": None,
    "Brute-force simulation": "Possible brute-force activity",
    "Unusual data transfer": "Unusual outbound transfer",
    "Port / destination sweep simulation": "Unusual connection volume",
}


def evaluate(trials=20, seed=7, analyze=analyze_features):
    rows = []
    tp = fn = fp = tn = 0
    for name in SCENARIO_NAMES:
        expected = EXPECTED_RULE[name]
        rng = random.Random(f"{seed}:{name}")
        rule_hits = model_hits = flagged = expected_rule = 0
        for _ in range(trials):
            features = generate_scenario(name, rng)["features"]
            result = analyze(features)
            rule_names = {r["event_type"] for r in result["rules"]}
            model_flag = bool(result["model"] and result["model"]["anomaly"])
            rule_hits += bool(rule_names)
            model_hits += model_flag
            flagged += result["suspicious"]
            expected_rule += bool(expected and expected in rule_names)
        if expected is None:
            fp += flagged
            tn += trials - flagged
            ok = flagged / trials <= 0.10
        else:
            tp += flagged
            fn += trials - flagged
            ok = expected_rule == trials
        rows.append({
            "Scenario": name,
            "Expected": "No alert" if expected is None else f"Alert: {expected}",
            "Trials": trials,
            "Rules fired": f"{round(100 * rule_hits / trials)}%",
            "Model flagged": f"{round(100 * model_hits / trials)}%",
            "Any alert": f"{round(100 * flagged / trials)}%",
            "Expected rule fired": "-" if expected is None else f"{round(100 * expected_rule / trials)}%",
            "Result": "PASS" if ok else "CHECK",
        })
    summary = {
        "attack_trials": tp + fn, "normal_trials": fp + tn,
        "detection_rate": round(tp / (tp + fn), 3) if tp + fn else 0.0,
        "false_positive_rate": round(fp / (fp + tn), 3) if fp + tn else 0.0,
        "precision": round(tp / (tp + fp), 3) if tp + fp else 0.0,
        "true_positives": tp, "false_negatives": fn, "false_positives": fp, "true_negatives": tn,
    }
    return rows, summary
