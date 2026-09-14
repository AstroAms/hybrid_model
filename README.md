# DNS Zero-Trust Hybrid Security System

A hybrid **DNS security and threat-detection system** that combines rule-based DNS analysis with machine learning to evaluate domain trust and identify potentially malicious or abnormal DNS behavior.

The system acts as a local DNS security layer, inspecting DNS responses and domain characteristics before making a security assessment.

## Overview

DNS is one of the first services contacted when a device accesses a website. Because malicious infrastructure can exploit DNS through techniques such as **Fast-Flux, DNS rebinding, suspicious TTL values, DGA-generated domains, and CNAME abuse**, DNS traffic can provide valuable security signals.

This project implements a **Zero-Trust approach to DNS**:

> **Do not automatically trust a domain. Analyze its behavior and reputation before assigning trust.**

The system combines:

* Rule-based DNS security checks
* Domain feature extraction
* Machine-learning prediction
* VirusTotal reputation
* Dynamic trust evaluation
* Multiple DNS resolvers for comparison

## Key Features

### 🔹 DNS Security Analysis

The system performs several DNS-level security checks:

* Fast-Flux detection
* IP mismatch detection
* Possible DNS poisoning detection
* Suspicious TTL detection
* DNS rebinding detection
* CNAME hijacking / dangling CNAME detection
* DGA-style domain detection
* DNSSEC-related analysis
* VirusTotal reputation lookup

### 🔹 Fast-Flux Detection

Fast-Flux infrastructure frequently changes the IP addresses associated with a domain.

The system compares DNS responses and tracks the number of distinct IP addresses returned.

Example:

```text
Domain
  ↓
Multiple DNS Resolvers
  ↓
IP Addresses
  ↓
Distinct IP Count
  ↓
Fast-Flux Analysis
```

Multiple IPs combined with short TTL values provide an additional Fast-Flux signal.

### 🔹 DGA Detection

Malware may generate random-looking domains using a **Domain Generation Algorithm (DGA)**.

The system uses domain characteristics such as:

* Domain length
* Digit ratio
* Character entropy

to identify potentially suspicious domains.

### 🔹 TTL Analysis

Very short DNS TTL values can sometimes indicate rapidly changing infrastructure.

The system checks TTL values and raises an alert when they fall below the configured threshold.

### 🔹 DNS Rebinding Detection

DNS rebinding attacks can cause a public domain to resolve to private or loopback IP addresses.

The system checks DNS responses for private IP addresses such as:

```text
10.x.x.x
172.16.x.x
192.168.x.x
127.x.x.x
```

and reports potentially suspicious responses.

### 🔹 IP Mismatch / DNS Poisoning Detection

The system queries multiple DNS resolvers and compares their responses.

For example:

```text
Resolver 1 → 142.x.x.x
Resolver 2 → 192.x.x.x
```

Unexpected differences between resolver responses can indicate a potentially abnormal DNS response.

Known CDN domains are handled separately because legitimate CDNs can naturally return different IP addresses.

### 🔹 CNAME Chain Analysis

The system follows CNAME records and checks for:

* Unusually long CNAME chains
* Dangling CNAME records
* Potential subdomain takeover conditions

### 🔹 VirusTotal Integration

The system can query the **VirusTotal API** for domain reputation.

The returned information can include:

* Malicious detections
* Suspicious detections
* Harmless detections
* Undetected results
* Domain categories
* Tags
* Reputation score

This provides an external threat-intelligence signal alongside the local DNS analysis.

## 🤖 Machine Learning Component

The project also contains a dedicated ML pipeline.

```text
DNS Domain
    ↓
Feature Extraction
    ↓
ML Model
    ↓
Prediction
    ↓
Hybrid Security Decision
```

The ML implementation is located inside:

```text
dns/ml_model/
```

It contains:

```text
ml_model/
├── feature_extractor.py
├── train.py
├── predict.py
└── models/
```

### Feature Extraction

`feature_extractor.py` extracts relevant characteristics from domains and DNS-related information for use by the ML model.

### Model Training

`train.py` is responsible for training the machine-learning model using the extracted features.

### Prediction

`predict.py` loads the trained model and generates predictions for domains evaluated by the DNS security system.

### Models

The `models/` directory stores the trained model artifacts used during prediction.

## 🏗️ Project Structure

```text
hybrid_model/
│
├── README.md
│
└── dns/
    │
    ├── main.py
    ├── test.py
    │
    ├── data/
    │
    └── ml_model/
        │
        ├── feature_extractor.py
        ├── train.py
        ├── predict.py
        │
        └── models/
```

### File Description

| File / Directory       | Purpose                    |
| ---------------------- | -------------------------- |
| `dns/main.py`          | Main DNS security engine   |
| `dns/test.py`          | Testing and validation     |
| `dns/data/`            | Stores project data        |
| `dns/ml_model/`        | Machine-learning component |
| `feature_extractor.py` | Extracts ML features       |
| `train.py`             | Trains the ML model        |
| `predict.py`           | Performs domain prediction |
| `models/`              | Stores trained model files |

## 🔄 System Pipeline

The complete system can be represented as:

```text
                 DNS Request
                      │
                      ▼
                DNS Analysis
                      │
          ┌───────────┴───────────┐
          │                       │
          ▼                       ▼
   Rule-Based Checks        ML Prediction
          │                       │
          │               ┌───────┴───────┐
          │               │               │
          │               ▼               ▼
          │        Feature Extraction   Model
          │                               │
          └───────────────┬───────────────┘
                          │
                          ▼
                  Hybrid Evaluation
                          │
             ┌────────────┼────────────┐
             │            │            │
             ▼            ▼            ▼
          DNS Data    VirusTotal   Trust Analysis
             │            │            │
             └────────────┴────────────┘
                          │
                          ▼
                  Security Decision
```

## 🔐 Hybrid Security Approach

The main strength of the project is the combination of **deterministic security rules and machine learning**.

### Rule-Based Layer

Useful for clearly identifiable conditions:

```text
Short TTL
Multiple IPs
Private IP response
Suspicious CNAME
DNS resolver mismatch
High-entropy domain
```

### ML Layer

Useful for recognizing patterns that may not be captured by a single rule.

```text
Domain Features
      ↓
Machine Learning Model
      ↓
Prediction
```

### External Intelligence

VirusTotal provides another independent signal:

```text
Local Analysis
      +
Machine Learning
      +
VirusTotal
      ↓
Hybrid Assessment
```

This reduces dependence on any single detection technique.

## ⚙️ Configuration

The main DNS engine contains configurable thresholds for several detection mechanisms, including:

```text
Suspicious TTL threshold
DGA length threshold
DGA digit ratio
Entropy threshold
Fast-Flux IP threshold
Maximum CNAME chain length
VirusTotal malicious detection threshold
```

DNS resolution can use multiple upstream DNS servers, allowing the system to compare responses.

## ▶️ Running the Project

Clone the repository:

```bash
git clone https://github.com/AstroAms/hybrid_model.git
cd hybrid_model
```

Move into the DNS directory:

```bash
cd dns
```

Run the main system:

```bash
python main.py
```

Run the test file:

```bash
python test.py
```

### ML Training

The ML training component is located at:

```text
dns/ml_model/train.py
```

Run it from the appropriate project directory:

```bash
python ml_model/train.py
```

### ML Prediction

Predictions are handled by:

```text
dns/ml_model/predict.py
```

## 🧪 Testing

`test.py` provides a lightweight way to test the DNS security implementation.

Testing should cover both normal and suspicious domains, including scenarios such as:

```text
Normal domain
Suspicious high-entropy domain
Multiple-IP domain
Short-TTL response
Private-IP response
Suspicious CNAME
```

## 🖥️ Intended Deployment

The system is designed to be suitable for deployment as a **local DNS security gateway**.

A Raspberry Pi can be used as the network's DNS security layer:

```text
                  Internet
                      │
                      ▼
                   Router
                      │
                      ▼
             ┌─────────────────┐
             │   Raspberry Pi  │
             │                 │
             │ Zero-Trust DNS  │
             │ Security Layer  │
             └────────┬────────┘
                      │
             ┌────────┼────────┐
             ▼        ▼        ▼
           Laptop   Phone    IoT Device
```

This allows DNS requests from connected devices to be inspected centrally.

## 🛠️ Technologies

* Python
* DNS protocol
* Socket programming
* Machine Learning
* DNSSEC concepts
* VirusTotal API
* JSON
* Raspberry Pi
* Network Security
* Zero-Trust Architecture

## 🎯 Objectives

The project aims to demonstrate how DNS can be used as an additional security layer by combining:

```text
DNS Monitoring
      +
Behavioral Analysis
      +
Machine Learning
      +
Threat Intelligence
      +
Zero-Trust Principles
```

The objective is not simply to resolve domains, but to **evaluate their trustworthiness before treating them as safe**.

## 🚀 Future Improvements

Possible extensions include:

* Real-time DNS monitoring dashboard
* Automated domain blocking
* More advanced ML models
* Improved DGA classification
* Historical DNS behavior tracking
* Automatic trust-score decay
* DNS-over-HTTPS support
* DNS-over-TLS support
* Larger threat-intelligence feeds
* Network-wide device monitoring
* Raspberry Pi gateway deployment
* ESP32-based lightweight monitoring

## ⚠️ Security Note

The VirusTotal API key should **never be hard-coded or committed to GitHub**.

Use an environment variable instead:

```text
VIRUSTOTAL_API_KEY
```

If an API key has previously been committed to a public repository, it should be revoked and replaced.

## 📌 Project Status

The core DNS security engine and hybrid ML structure are implemented.

Current architecture:

```text
DNS Engine
   │
   ├── DNS Queries
   ├── TTL Analysis
   ├── DGA Detection
   ├── Fast-Flux Detection
   ├── DNS Rebinding Detection
   ├── CNAME Analysis
   ├── Resolver Comparison
   ├── VirusTotal
   │
   └── ML Model
        ├── Feature Extraction
        ├── Training
        └── Prediction
```

## 👨‍💻 Repository

**GitHub:** `AstroAms/hybrid_model`

The repository contains the DNS implementation under the `dns/` directory, with the main engine and ML pipeline separated into their respective components.
