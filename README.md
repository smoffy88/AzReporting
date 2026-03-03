# Azure NSG Security Reporter

A Python tool that connects to your Azure subscriptions, analyses Network Security Group (NSG) rules, and outputs a prioritised table of security weak points.

## Prerequisites

- Python 3.11+
- Azure CLI installed on your DevBox (`az login` must succeed)
- Reader (or higher) access on the target subscriptions

## Setup

```bash
# Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

## Authentication

The script uses `DefaultAzureCredential`. On your DevBox, simply sign in with the Azure CLI before running:

```bash
az login
```

No secrets or service principal configuration required.

## Usage

```bash
# Analyse a single subscription (prints table to terminal)
python main.py --subscriptions <subscription-id>

# Analyse multiple subscriptions
python main.py --subscriptions <sub-id-1> <sub-id-2>

# Save output to CSV
python main.py --subscriptions <sub-id-1> --output report.csv

# Save output to Excel
python main.py --subscriptions <sub-id-1> --output report.xlsx
```

## Risk Scoring

| Score | Level    | Criteria                                                        |
|-------|----------|-----------------------------------------------------------------|
| 1     | Critical | SSH (22) or RDP (3389) open to the internet                    |
| 2     | High     | Any/Any inbound rule open to the internet (all ports)          |
| 3     | Medium   | HTTP (80) or FTP (21) open to the internet                     |
| 4     | Low      | Broad internal CIDR (≤ /16) where tighter rules could be used  |

Results are sorted by urgency score (1 = most urgent at the top).
