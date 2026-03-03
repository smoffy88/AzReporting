#!/usr/bin/env python3
"""
Azure NSG Security Reporter
Usage:
    python main.py --subscriptions <sub-id-1> <sub-id-2> ...
    python main.py --subscriptions <sub-id-1> --output report.csv
    python main.py --subscriptions <sub-id-1> --output report.xlsx
"""

import argparse
import sys
from dataclasses import asdict

import pandas as pd
from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
from azure.identity import AzureCliCredential, AzurePowerShellCredential, ChainedTokenCredential

from nsg_analyzer import analyse_subscription, Finding


# ---------------------------------------------------------------------------
# Column configuration for the final report table
# ---------------------------------------------------------------------------

DISPLAY_COLUMNS = [
    "urgency_score",
    "risk_level",
    "subscription_id",
    "resource_group",
    "nsg_name",
    "rule_name",
    "priority",
    "direction",
    "protocol",
    "source_address",
    "destination_port_ranges",
    "description",
]

COLUMN_HEADERS = {
    "urgency_score": "Score",
    "risk_level": "Risk Level",
    "subscription_id": "Subscription",
    "resource_group": "Resource Group",
    "nsg_name": "NSG Name",
    "rule_name": "Rule Name",
    "priority": "Priority",
    "direction": "Direction",
    "protocol": "Protocol",
    "source_address": "Source",
    "destination_port_ranges": "Dest. Ports",
    "description": "Issue",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def build_dataframe(findings: list[Finding]) -> pd.DataFrame:
    if not findings:
        return pd.DataFrame(columns=DISPLAY_COLUMNS).rename(columns=COLUMN_HEADERS)

    df = pd.DataFrame([asdict(f) for f in findings])
    df = df[DISPLAY_COLUMNS].sort_values(
        ["urgency_score", "subscription_id", "resource_group", "nsg_name"],
        ascending=[True, True, True, True],
    )
    df = df.rename(columns=COLUMN_HEADERS)
    df = df.reset_index(drop=True)
    return df


def print_table(df: pd.DataFrame) -> None:
    if df.empty:
        print("\nNo security findings detected across the supplied subscriptions.")
        return

    try:
        from tabulate import tabulate
        print("\n" + tabulate(df, headers="keys", tablefmt="rounded_outline", showindex=False))
    except ImportError:
        print("\n" + df.to_string(index=False))


def export(df: pd.DataFrame, path: str) -> None:
    if path.endswith(".xlsx"):
        with pd.ExcelWriter(path, engine="openpyxl") as writer:  # noqa: SIM117
            df.to_excel(writer, index=False, sheet_name="NSG Findings")
        print(f"\nReport saved to: {path}")
    elif path.endswith(".csv"):
        df.to_csv(path, index=False)
        print(f"\nReport saved to: {path}")
    else:
        print(f"\nUnsupported output format for '{path}'. Use .csv or .xlsx.")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Analyse Azure NSG rules and surface security weak points.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --subscriptions xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
  python main.py --subscriptions sub1-id sub2-id --output report.csv
  python main.py --subscriptions sub1-id --output report.xlsx
        """,
    )
    parser.add_argument(
        "--subscriptions",
        nargs="+",
        required=True,
        metavar="SUBSCRIPTION_ID",
        help="One or more Azure subscription IDs to analyse.",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Optional output file path. Supported formats: .csv, .xlsx",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    print("Authenticating with Azure (AzureCliCredential → AzurePowerShellCredential)…")
    print("  Tip: run 'az login' (or 'Connect-AzAccount' in PowerShell) if authentication fails.\n")

    try:
        credential = ChainedTokenCredential(
            AzureCliCredential(),
            AzurePowerShellCredential(),
        )
    except Exception as exc:
        print(f"[ERROR] Failed to initialise credentials: {exc}", file=sys.stderr)
        sys.exit(1)

    all_findings: list[Finding] = []

    for sub_id in args.subscriptions:
        sub_id = sub_id.strip()
        print(f"Analysing subscription: {sub_id} …")
        try:
            findings = analyse_subscription(sub_id, credential)
            count = len(findings)
            print(f"  → {count} finding{'s' if count != 1 else ''} detected.")
            all_findings.extend(findings)
        except ClientAuthenticationError:
            print(
                f"  [ERROR] Authentication failed for subscription {sub_id}.\n"
                "          Ensure you have run 'az login' and have access to this subscription.",
                file=sys.stderr,
            )
        except HttpResponseError as exc:
            print(
                f"  [ERROR] Azure API error for subscription {sub_id}: {exc.message}",
                file=sys.stderr,
            )
        except Exception as exc:
            print(
                f"  [ERROR] Unexpected error for subscription {sub_id}: {exc}",
                file=sys.stderr,
            )

    df = build_dataframe(all_findings)

    print(f"\n{'='*60}")
    print(f"  NSG Security Report  –  {len(all_findings)} total finding(s)")
    print(f"  Subscriptions scanned: {len(args.subscriptions)}")
    print(f"  Score guide: 1=Critical  2=High  3=Medium  4=Low")
    print(f"{'='*60}")

    print_table(df)

    if args.output:
        export(df, args.output)


if __name__ == "__main__":
    main()
