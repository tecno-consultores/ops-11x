# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-029 / OPS-ZERO-EXPOSURE-01: Rego v1 policy denying public exposure of datastore ports (5432, 6379, 3306).

package ops11x.opentofu.exposure

import rego.v1

datastore_ports := {5432, 6379, 3306}
public_cidrs := {"0.0.0.0/0", "::/0"}
azure_public_prefixes := {"*", "0.0.0.0/0", "::/0", "Internet"}

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_security_group"
  some rule in rc.change.after.ingress
  some cidr in rule.cidr_blocks
  cidr in public_cidrs
  some port in datastore_ports
  rule.from_port <= port
  rule.to_port >= port
  msg := sprintf("OPS-ZERO-EXPOSURE-01: AWS SG %s exposes datastore port %d publicly (%s)", [rc.address, port, cidr])
}

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_security_group"
  some rule in rc.change.after.ingress
  some cidr in rule.ipv6_cidr_blocks
  cidr in public_cidrs
  some port in datastore_ports
  rule.from_port <= port
  rule.to_port >= port
  msg := sprintf("OPS-ZERO-EXPOSURE-01: AWS SG %s exposes datastore port %d publicly (%s)", [rc.address, port, cidr])
}

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "azurerm_network_security_group"
  some rule in rc.change.after.security_rule
  lower(rule.direction) == "inbound"
  lower(rule.access) == "allow"
  rule.source_address_prefix in azure_public_prefixes
  azure_rule_exposes_datastore(rule)
  msg := sprintf("OPS-ZERO-EXPOSURE-01: Azure NSG %s exposes datastore ports publicly", [rc.address])
}

azure_rule_exposes_datastore(rule) if {
  rule.destination_port_range == "*"
}

azure_rule_exposes_datastore(rule) if {
  some port in datastore_ports
  rule.destination_port_range == sprintf("%d", [port])
}

azure_rule_exposes_datastore(rule) if {
  some port in datastore_ports
  some raw in rule.destination_port_ranges
  raw == sprintf("%d", [port])
}
