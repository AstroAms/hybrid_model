import pickle
import os
from feature_extractor import extract_features

BASE_DIR = os.path.dirname(__file__)

# Load once (fast)
bert_model = pickle.load(open(os.path.join(BASE_DIR, "models/bert_model.pkl"), "rb"))
feature_model = pickle.load(open(os.path.join(BASE_DIR, "models/feature_model.pkl"), "rb"))
vectorizer = pickle.load(open(os.path.join(BASE_DIR, "models/vectorizer.pkl"), "rb"))
def predict_domain(domain, fusion_weights=(0.6, 0.4), threshold=0.6):
    try:
        # TEXT MODEL
        X_text = vectorizer.transform([domain])
        bert_prob = bert_model.predict_proba(X_text)[0][1]

        # FEATURE MODEL
        X_feat = [extract_features(domain)]
        feat_prob = feature_model.predict_proba(X_feat)[0][1]

        # HYBRID FUSION
        final_score = (fusion_weights[0] * bert_prob) + (fusion_weights[1] * feat_prob)

        # Risk levels
        if final_score > 0.8:
            risk = "high"
        elif final_score > threshold:
            risk = "medium"
        else:
            risk = "low"

        return {
            "bert_score": round(bert_prob, 3),
            "feature_score": round(feat_prob, 3),
            "final_score": round(final_score, 3),
            "label": "malicious" if final_score > threshold else "benign",
            "risk": risk
        }

    except Exception as e:
        return {
            "error": str(e),
            "final_score": 0,
            "label": "unknown",
            "risk": "unknown"
        }