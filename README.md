# DNS Zero-Trust

A lightweight **Zero-Trust DNS security system** that monitors DNS requests, evaluates domain trust, detects suspicious DNS behavior, and dynamically assigns trust scores to domains.

The project is designed as a **local DNS security layer** that can run on a Raspberry Pi or other Linux-based systems and can also be adapted for ESP32-based network security experiments.

## 🚀 Overview

Traditional DNS resolution generally assumes that a domain request is safe and simply resolves the domain to an IP address.

This project follows a **Zero-Trust approach**:

> **Never automatically trust a DNS request. Evaluate it before allowing resolution.**

Each DNS request is analyzed using multiple security indicators such as:

* Domain trust score
* Fast-Flux behavior
* Domain Generation Algorithm (DGA) characteristics
* TTL anomalies
* DNSSEC validation
* VirusTotal reputation
* Historical trust information

The system combines these signals to decide whether a domain should be considered **trusted, suspicious, or potentially malicious**.

## 🧠 Key Features

### 1. DNS Proxy

The project works as a local DNS proxy/resolver.

```text
Client Device
      ↓
DNS Request
      ↓
Zero-Trust DNS Proxy
      ↓
Security Analysis
      ↓
Trust Decision
      ↓
DNS Resolution
```

The proxy intercepts DNS requests and analyzes them before forwarding them for resolution.

### 2. Trust Scoring

Each domain can have a dynamic trust score.

Trust can:

* Increase when a domain demonstrates legitimate behavior
* Decrease when suspicious behavior is detected
* Be stored for future DNS requests

Example:

```text
example.com
Trust Score: 0.82
Status: Trusted
```

A suspicious domain might appear as:

```text
random-domain.xyz
Trust Score: 0.24
Status: Suspicious
```

### 3. Fast-Flux Detection

Fast-Flux networks frequently change the IP addresses associated with a domain.

The system can examine DNS responses and identify unusual IP-address rotation patterns.

This helps detect infrastructure commonly associated with:

* Botnets
* Malware
* Phishing infrastructure
* Command-and-control servers

### 4. DGA Detection

Malware can generate large numbers of seemingly random domain names using a **Domain Generation Algorithm (DGA)**.

The project analyzes domain characteristics to identify potentially algorithmically generated domains.

Indicators can include:

* Unusual domain length
* High randomness
* Unusual character distribution
* Suspicious domain structure

### 5. TTL Anomaly Detection

DNS records use a **Time To Live (TTL)** value to determine how long a DNS response can be cached.

Unusual TTL patterns can provide another security signal.

The project therefore considers TTL behavior when evaluating domain trust.

### 6. DNSSEC Awareness

DNSSEC helps protect DNS responses from tampering by providing authentication of DNS data.

The project considers DNSSEC status as an additional signal in the trust evaluation process.

### 7. VirusTotal Integration

Domains can be checked against **VirusTotal** to obtain an additional reputation signal.

This creates a hybrid approach:

```text
Local Detection
      +
DNS Behavior
      +
External Reputation
      ↓
Trust Score
```

This allows the system to combine locally detected behavior with external threat intelligence.

## 🏗️ Project Structure

```text
dns-zero-trust/
│
├── core/
│   ├── proxy.py
│   └── ...
│
├── detection/
│   ├── fast_flux.py
│   ├── dga.py
│   ├── ttl_anomaly.py
│   └── ...
│
├── trust/
│   ├── trust_score.py
│   └── ...
│
├── data/
│   └── trust.json
│
├── requirements.txt
└── README.md
```

> File names may vary depending on the latest version of the implementation.

## ⚙️ How It Works

The overall pipeline is:

```text
DNS Query
   ↓
DNS Proxy
   ↓
Extract Domain Information
   ↓
┌─────────────────────────┐
│ Security Checks         │
│                         │
│ • DGA Detection         │
│ • Fast-Flux Detection   │
│ • TTL Analysis          │
│ • DNSSEC Check           │
│ • VirusTotal Reputation │
└─────────────────────────┘
   ↓
Trust Score Calculation
   ↓
┌───────────────────────┐
│ Trust Decision        │
│                       │
│ Trusted               │
│ Suspicious            │
│ Block / Investigate   │
└───────────────────────┘
   ↓
DNS Resolution
```

## 🔐 Zero-Trust Model

Instead of assuming that every DNS request is safe, the system continuously evaluates the request.

A simplified trust model can be represented as:

```text
Trust Score =
    Base Trust
    + Positive Security Signals
    - Suspicious Behavior
```

The score can then be used to classify a domain.

For example:

```text
0.75 – 1.00  → Trusted
0.40 – 0.74  → Suspicious
0.00 – 0.39  → High Risk
```

The exact thresholds can be adjusted according to the deployment requirements.

## 🖥️ Running the Project

### 1. Clone the repository

```bash
git clone <repository-url>
cd dns-zero-trust
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Start the DNS proxy

```bash
python -m core.proxy
```

The proxy can then listen for DNS requests on the configured DNS port.

> **Note:** Port 53 normally requires administrator/root privileges on many systems.

On Linux/Raspberry Pi, the application may need to be started with appropriate privileges.

## 🧪 Example

A DNS request such as:

```text
example.com
```

is intercepted by the proxy.

The system evaluates:

```text
Domain characteristics
        ↓
DGA check
        ↓
Fast-Flux check
        ↓
TTL analysis
        ↓
DNSSEC status
        ↓
VirusTotal reputation
        ↓
Trust score
```

The resulting trust information can then be used to determine how the DNS request should be handled.

## 🛡️ Threats Addressed

The project focuses on detecting DNS-related indicators associated with:

* Malicious domains
* Domain Generation Algorithms
* Fast-Flux networks
* DNS manipulation
* Suspicious DNS behavior
* Compromised infrastructure
* Phishing and malware domains

## 🍓 Raspberry Pi Deployment

One of the intended deployment targets is a **Raspberry Pi acting as a network-level DNS security gateway**.

```text
                  Internet
                     │
                     ▼
              ┌─────────────┐
              │   Router    │
              └──────┬──────┘
                     │
                     ▼
             ┌───────────────┐
             │ Raspberry Pi  │
             │ Zero-Trust    │
             │ DNS Proxy     │
             └───────┬───────┘
                     │
              ┌──────┴──────┐
              ▼             ▼
           Laptop         Phone
```

This allows DNS requests from devices on the network to pass through the security layer.

## 🔬 Future Improvements

Possible future extensions include:

* Machine-learning-based DNS classification
* More advanced DGA detection
* Real-time DNS traffic dashboards
* Improved Fast-Flux detection
* Automatic domain blocking
* DNS-over-HTTPS / DNS-over-TLS support
* Centralized threat-intelligence feeds
* Historical DNS analytics
* Network-wide device identification
* Automated trust-score decay and recovery
* ESP32-based lightweight monitoring

## 🎯 Project Goal

The primary goal is to demonstrate how **Zero-Trust principles can be applied to DNS traffic**.

Rather than treating DNS as a simple name-resolution service, the project turns it into an additional security layer capable of continuously evaluating the trustworthiness of requested domains.

## 📚 Technologies Used

* **Python**
* **DNS / DNS resolution**
* **Zero-Trust security concepts**
* **Raspberry Pi**
* **ESP32 experimentation**
* **DNSSEC**
* **VirusTotal API**
* **JSON-based trust storage**
* **Network security**
* **Threat detection**

## 👥 Project Concept

This project combines:

```text
Networking
     +
Cybersecurity
     +
DNS
     +
Threat Intelligence
     +
Zero-Trust Architecture
```

to create a lightweight and adaptable DNS security system.

## ⚠️ Disclaimer

This project is intended for **educational, research, and authorized network-security testing purposes**.

Do not deploy the system to monitor or interfere with networks without appropriate authorization.
