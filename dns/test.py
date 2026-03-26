import sys
import os

# Make sure Python can find ml_model
sys.path.append(os.path.join(os.path.dirname(__file__), "ml_model"))

from predict import predict_domain

print("DNS Domain Checker (type 'exit' to quit)")

while True:
    domain = input("Enter domain: ").strip()
    if domain.lower() in ["exit", "quit"]:
        print("Exiting...")
        break
    if not domain:
        print("Please enter a valid domain.")
        continue

    result = predict_domain(domain)
    print(result)
    print("-" * 50)