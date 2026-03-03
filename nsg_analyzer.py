"""
NSG Security Analyzer
Connects to Azure subscriptions and analyses Network Security Group rules,
surfacing weak points ranked by urgency.
"""

import ipaddress
from dataclasses import dataclass, field
from typing import Optional

from azure.identity import DefaultAzureCredential
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.network.models import SecurityRule


# ---------------------------------------------------------------------------
# Risk definitions
# ---------------------------------------------------------------------------

INTERNET_SOURCES = {"*", "internet", "any", "0.0.0.0/0", "::/0"}

@dataclass(frozen=True)
class RiskRule:
    urgency_score: int       # 1 = Critical … 4 = Low
    level: str
    description: str


def _is_internet_source(source: str) -> bool:
    """Return True when the source address represents the public internet."""
    return source.strip().lower() in INTERNET_SOURCES


def _is_broad_internal(source: str) -> bool:
    """
    Return True when the source is a large private CIDR (/8 or /16 or broader)
    that could be tightened.
    """
    try:
        net = ipaddress.ip_network(source.strip(), strict=False)
        return net.is_private and net.prefixlen <= 16
    except ValueError:
        return False


def _port_matches(port_range: str, targets: set[int]) -> bool:
    """
    Return True when *any* target port falls within the supplied port_range
    string (e.g. '22', '0-65535', '*').
    """
    port_range = port_range.strip()
    if port_range == "*":
        return True
    if "-" in port_range:
        lo, hi = port_range.split("-", 1)
        try:
            lo_i, hi_i = int(lo), int(hi)
            return any(lo_i <= t <= hi_i for t in targets)
        except ValueError:
            return False
    try:
        return int(port_range) in targets
    except ValueError:
        return False


def _expands_all_ports(destination_port_ranges: list[str]) -> bool:
    return any(_port_matches(r, {0}) or r.strip() == "*" for r in destination_port_ranges)


# ---------------------------------------------------------------------------
# Finding dataclass
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    subscription_id: str
    resource_group: str
    nsg_name: str
    rule_name: str
    direction: str
    urgency_score: int
    risk_level: str
    description: str
    source_address: str
    destination_port_ranges: str
    protocol: str
    access: str
    priority: int


# ---------------------------------------------------------------------------
# Rule evaluation
# ---------------------------------------------------------------------------

def evaluate_rule(rule: SecurityRule) -> Optional[RiskRule]:
    """
    Evaluate a single NSG security rule and return the highest-severity
    RiskRule that applies, or None if the rule is benign.

    Only inbound Allow rules are assessed (outbound rules are out of scope
    for inbound attack-surface analysis).
    """
    if rule.access.lower() != "allow":
        return None
    if rule.direction.lower() != "inbound":
        return None

    sources = rule.source_address_prefixes or []
    if rule.source_address_prefix:
        sources = [rule.source_address_prefix] + list(sources)

    dest_ports = list(rule.destination_port_ranges or [])
    if rule.destination_port_range:
        dest_ports = [rule.destination_port_range] + dest_ports

    any_internet = any(_is_internet_source(s) for s in sources)
    any_broad_internal = any(_is_broad_internal(s) for s in sources)

    # Score 1 – Critical: SSH / RDP open to the internet
    if any_internet and any(
        _port_matches(p, {22, 3389}) for p in dest_ports
    ):
        return RiskRule(
            urgency_score=1,
            level="Critical",
            description="Port 22 (SSH) or 3389 (RDP) open to the internet",
        )

    # Score 2 – High: Any/Any inbound from internet
    if any_internet and _expands_all_ports(dest_ports):
        return RiskRule(
            urgency_score=2,
            level="High",
            description="All ports open to the internet (Any/Any inbound)",
        )

    # Score 3 – Medium: HTTP / FTP open to the internet
    if any_internet and any(
        _port_matches(p, {80, 21}) for p in dest_ports
    ):
        return RiskRule(
            urgency_score=3,
            level="Medium",
            description="Port 80 (HTTP) or 21 (FTP) open to the internet",
        )

    # Score 4 – Low: Broad internal CIDR (/8 or /16)
    if any_broad_internal:
        return RiskRule(
            urgency_score=4,
            level="Low",
            description="Broad internal network range (≤/16) – consider tightening",
        )

    return None


# ---------------------------------------------------------------------------
# Subscription analyser
# ---------------------------------------------------------------------------

def analyse_subscription(
    subscription_id: str,
    credential: DefaultAzureCredential,
) -> list[Finding]:
    """
    Iterate over every NSG in a subscription and return all findings.
    """
    client = NetworkManagementClient(credential, subscription_id)
    findings: list[Finding] = []

    for nsg in client.network_security_groups.list_all():
        rg = nsg.id.split("/")[4]  # resource group from ARM id
        for rule in nsg.security_rules or []:
            risk = evaluate_rule(rule)
            if risk is None:
                continue

            dest_ports = list(rule.destination_port_ranges or [])
            if rule.destination_port_range:
                dest_ports = [rule.destination_port_range] + dest_ports

            findings.append(
                Finding(
                    subscription_id=subscription_id,
                    resource_group=rg,
                    nsg_name=nsg.name,
                    rule_name=rule.name,
                    direction=rule.direction,
                    urgency_score=risk.urgency_score,
                    risk_level=risk.level,
                    description=risk.description,
                    source_address=rule.source_address_prefix
                    or ", ".join(rule.source_address_prefixes or []),
                    destination_port_ranges=", ".join(dest_ports) or "*",
                    protocol=rule.protocol,
                    access=rule.access,
                    priority=rule.priority,
                )
            )

    return findings
