import math
import re

def shannon_entropy(domain):
    prob = [float(domain.count(c)) / len(domain) for c in set(domain)]
    return -sum([p * math.log2(p) for p in prob])

def extract_features(domain):
    features = {}

    features['length'] = len(domain)
    features['num_digits'] = sum(c.isdigit() for c in domain)
    features['num_special'] = len(re.findall(r'[^a-zA-Z0-9.]', domain))
    features['num_subdomains'] = domain.count('.')

    features['entropy'] = shannon_entropy(domain)

    vowels = 'aeiou'
    features['vowel_ratio'] = sum(c in vowels for c in domain) / len(domain)
    features['consonant_ratio'] = sum(c.isalpha() and c not in vowels for c in domain) / len(domain)

    return list(features.values())