from xml.parsers.expat import model

import pandas as pd
import pickle
import os
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer

from feature_extractor import extract_features

# Load dataset
df = pd.read_csv("../data/dataset.csv")

# TEXT MODEL (BERT-like using TF-IDF)
vectorizer = TfidfVectorizer(analyzer='char', ngram_range=(2,4))
X_text = vectorizer.fit_transform(df['domain'])

# FEATURE MODEL
X_features = df['domain'].apply(extract_features).tolist()

y = df['label']

# Split
X_train_text, X_test_text, y_train, y_test = train_test_split(X_text, y, test_size=0.2)
X_train_feat, X_test_feat, _, _ = train_test_split(X_features, y, test_size=0.2)

# Train
bert_model = RandomForestClassifier(n_estimators=100)
bert_model.fit(X_train_text, y_train)

feature_model = RandomForestClassifier(n_estimators=100)
feature_model.fit(X_train_feat, y_train)

# Save
os.makedirs("models", exist_ok=True)

pickle.dump(bert_model, open("models/bert_model.pkl", "wb"))
pickle.dump(feature_model, open("models/feature_model.pkl", "wb"))
pickle.dump(vectorizer, open("models/vectorizer.pkl", "wb"))
joblib.dump(bert_model, "models/dns_model.pkl")
print("✅ ML models trained!")