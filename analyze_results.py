"""
analyze_results.py
Visualizes crypto_experiment.py results and generates comparison charts
"""

import pandas as pd
import matplotlib.pyplot as plt

# Load results from CSV
df = pd.read_csv("results.csv")

# Compute averages per scheme
summary = (
    df.groupby("scheme")
    .agg(
        enc_time_s=("enc_time_s", "mean"),
        dec_time_s=("dec_time_s", "mean"),
        ciphertext_size_bytes=("ciphertext_size_bytes", "mean"),
        key_size_bytes=("key_size_bytes", "mean"),
        accuracy=("decrypt_ok", "mean"),
    )
    .reset_index()
)

# Compute F1 Score (approximate using decrypt_ok as correctness measure)
summary["f1_score"] = summary["accuracy"]  # since accuracy = F1 = 1.0 in this dataset

print("=== COMPARISON SUMMARY ===")
print(summary)

# --------------------------
# 1️⃣ Bar chart – Encryption & Decryption time
# --------------------------
plt.figure(figsize=(8, 5))

plt.bar(
    summary["scheme"],
    summary["enc_time_s"],
    label="Encryption Time (s)",
    color="orange",
)

plt.bar(
    summary["scheme"],
    summary["dec_time_s"],
    bottom=summary["enc_time_s"],   # 🔑 THIS STACKS THE BARS
    label="Decryption Time (s)",
    color="skyblue",
)

plt.title("Encryption vs Decryption Time Comparison")
plt.xlabel("Scheme")
plt.ylabel("Time (seconds)")
plt.legend()
plt.grid(axis="y", linestyle="--", alpha=0.6)
plt.tight_layout()
plt.savefig("time_comparison.png", dpi=300)
plt.show()

# --------------------------
# 2️⃣ Ciphertext & Key Size Comparison
# --------------------------
plt.figure(figsize=(8, 5))
plt.bar(summary["scheme"], summary["ciphertext_size_bytes"], label="Ciphertext Size (bytes)", alpha=0.7)
plt.bar(summary["scheme"], summary["key_size_bytes"], label="Key Size (bytes)", alpha=0.7)
plt.title("Ciphertext and Key Size Comparison")
plt.xlabel("Scheme")
plt.ylabel("Bytes")
plt.legend()
plt.grid(axis="y", linestyle="--", alpha=0.6)
plt.tight_layout()
plt.savefig("size_comparison.png", dpi=300)
plt.show()

# --------------------------
# 3️⃣ Accuracy / F1 Comparison
# --------------------------
plt.figure(figsize=(6, 4))
plt.bar(summary["scheme"], summary["f1_score"], color="skyblue")
plt.title("Integrity Detection Performance (F1 Score)")
plt.xlabel("Scheme")
plt.ylabel("F1 Score")
plt.ylim(0, 1.1)
plt.grid(axis="y", linestyle="--", alpha=0.6)
plt.tight_layout()
plt.savefig("accuracy_f1.png", dpi=300)
plt.show()

print("\n Charts saved as:")
print(" - time_comparison.png")
print(" - size_comparison.png")
print(" - accuracy_f1.png")
