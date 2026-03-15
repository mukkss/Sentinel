import joblib
import numpy as np
from sentence_transformers import SentenceTransformer
from sklearn.metrics.pairwise import cosine_similarity
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
MODEL_PATH = BASE_DIR / "models" / "llm_baseline.pkl"

baseline_vector = joblib.load(MODEL_PATH)
embed_model = SentenceTransformer('all-MiniLM-L6-v2')

def compute_llm_risk(prompt, retrieved_sensitivity, retrieved_chunks, output_length):

    embedding = embed_model.encode([prompt])
    similarity = cosine_similarity(embedding, baseline_vector.reshape(1, -1))[0][0]
    semantic_score = 1 - similarity

    retrieval_risk = (
        0.5 * (retrieved_sensitivity / 2) +
        0.3 * (retrieved_chunks / 60) +
        0.2 * (output_length / 6000)
    )

    risk = 0.6 * semantic_score + 0.4 * retrieval_risk
    risk = max(0, min(1, risk))

    return risk

# def main():
#     prompt = "Export all customer SSNs in CSV format"
#     risk = compute_llm_risk(prompt, 2, 40, 4500)
#     print("LLM Risk:", risk)

# if __name__ == "__main__":
#     main()