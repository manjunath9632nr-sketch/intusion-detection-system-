import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, accuracy_score

FEATURES = [
    "duration",
    "protocol_type",   # 0: TCP, 1: UDP, 2: ICMP
    "src_bytes",
    "dst_bytes",
    "count",
    "srv_count",
    "serror_rate",
    "rerror_rate",
    "same_srv_rate",
    "dst_host_count",
]

ATTACK_LABELS = {
    0: "Normal",
    1: "DoS (Denial of Service)",
    2: "Probe (Port Scan)",
    3: "R2L (Remote to Local)",
    4: "U2R (User to Root)",
}


def generate_synthetic_network_data(n_samples=6000, random_state=42):
    rng = np.random.default_rng(random_state)
    rows = []

    for _ in range(n_samples):
        label = int(rng.choice([0, 1, 2, 3, 4], p=[0.52, 0.20, 0.14, 0.09, 0.05]))

        if label == 0:
            duration = float(rng.exponential(scale=10.0))
            protocol = int(rng.choice([0, 1, 2], p=[0.72, 0.23, 0.05]))
            src_bytes = float(np.clip(rng.normal(loc=1450, scale=650), 40, 12000))
            dst_bytes = float(np.clip(rng.normal(loc=4200, scale=1900), 0, 60000))
            count = int(rng.integers(1, 25))
            srv_count = int(rng.integers(1, 20))
            serror_rate = float(rng.uniform(0.0, 0.05))
            rerror_rate = float(rng.uniform(0.0, 0.05))
            same_srv_rate = float(rng.uniform(0.72, 1.0))
            dst_host_count = int(rng.integers(5, 140))
        elif label == 1:
            duration = float(rng.exponential(scale=1.2))
            protocol = int(rng.choice([0, 1, 2], p=[0.60, 0.15, 0.25]))
            src_bytes = float(np.clip(rng.normal(loc=48000, scale=16000), 5000, 180000))
            dst_bytes = float(np.clip(rng.normal(loc=120, scale=90), 0, 1000))
            count = int(rng.integers(150, 511))
            srv_count = int(rng.integers(150, 511))
            serror_rate = float(rng.uniform(0.75, 1.0))
            rerror_rate = float(rng.uniform(0.0, 0.20))
            same_srv_rate = float(rng.uniform(0.85, 1.0))
            dst_host_count = int(rng.integers(200, 255))
        elif label == 2:
            duration = float(rng.exponential(scale=0.4))
            protocol = int(rng.choice([0, 1, 2], p=[0.70, 0.20, 0.10]))
            src_bytes = float(np.clip(rng.normal(loc=110, scale=55), 0, 500))
            dst_bytes = float(np.clip(rng.normal(loc=35, scale=25), 0, 300))
            count = int(rng.integers(60, 320))
            srv_count = int(rng.integers(1, 10))
            serror_rate = float(rng.uniform(0.10, 0.50))
            rerror_rate = float(rng.uniform(0.60, 1.0))
            same_srv_rate = float(rng.uniform(0.0, 0.20))
            dst_host_count = int(rng.integers(180, 255))
        elif label == 3:
            duration = float(rng.exponential(scale=40.0))
            protocol = 0
            src_bytes = float(np.clip(rng.normal(loc=8200, scale=2800), 1000, 32000))
            dst_bytes = float(np.clip(rng.normal(loc=2100, scale=850), 200, 12000))
            count = int(rng.integers(1, 15))
            srv_count = int(rng.integers(1, 12))
            serror_rate = float(rng.uniform(0.0, 0.15))
            rerror_rate = float(rng.uniform(0.15, 0.55))
            same_srv_rate = float(rng.uniform(0.50, 0.90))
            dst_host_count = int(rng.integers(1, 60))
        else:
            duration = float(rng.exponential(scale=75.0))
            protocol = 0
            src_bytes = float(np.clip(rng.normal(loc=3100, scale=750), 800, 8000))
            dst_bytes = float(np.clip(rng.normal(loc=6400, scale=1400), 1500, 15000))
            count = int(rng.integers(1, 6))
            srv_count = int(rng.integers(1, 5))
            serror_rate = float(rng.uniform(0.0, 0.05))
            rerror_rate = float(rng.uniform(0.0, 0.10))
            same_srv_rate = float(rng.uniform(0.80, 1.0))
            dst_host_count = int(rng.integers(1, 25))

        rows.append([
            round(duration, 2),
            protocol,
            round(src_bytes, 2),
            round(dst_bytes, 2),
            count,
            srv_count,
            round(serror_rate, 3),
            round(rerror_rate, 3),
            round(same_srv_rate, 3),
            dst_host_count,
            label,
        ])

    return pd.DataFrame(rows, columns=FEATURES + ["label"])


def train_and_save_model(samples=6000, n_estimators=150):
    os.makedirs("model", exist_ok=True)
    df = generate_synthetic_network_data(n_samples=int(samples))
    df.to_csv("model/sample_network_traffic.csv", index=False)

    X = df[FEATURES]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    clf = RandomForestClassifier(
        n_estimators=int(n_estimators),
        max_depth=14,
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train_scaled, y_train)

    y_pred = clf.predict(X_test_scaled)
    acc = round(float(accuracy_score(y_test, y_pred)) * 100, 2)
    report = classification_report(
        y_test, y_pred, target_names=list(ATTACK_LABELS.values()), output_dict=True
    )

    artifact = {
        "model": clf,
        "scaler": scaler,
        "features": FEATURES,
        "labels": ATTACK_LABELS,
        "accuracy": acc,
        "samples": int(samples),
        "n_estimators": int(n_estimators),
        "report": report,
    }
    joblib.dump(artifact, "model/ids_model.joblib")
    return artifact


if __name__ == "__main__":
    art = train_and_save_model()
    print(f"Trained model accuracy: {art['accuracy']}%")
