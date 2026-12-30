# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-029 / REQ-116 / OPS-ZERO-EXPOSURE-01: Rego v1 policy denying public exposure of datastore ports and managed DBs.

package ops11x.opentofu.exposure

import rego.v1

datastore_ports := {5432, 6379, 3306, 27017, 9200, 1433}
public_cidrs := {"0.0.0.0/0", "::/0"}
azure_public_prefixes_lower := {"*", "0.0.0.0/0", "::/0", "internet", "any"}

is_delete_only(rc) if {
  object.get(rc.change, "actions", []) == ["delete"]
}

aws_rule_exposes_datastore(rule) if {
  lower(tostring(object.get(rule, "protocol", ""))) in {"-1", "all"}
}

aws_rule_exposes_datastore(rule) if {
  lower(tostring(object.get(rule, "ip_protocol", ""))) in {"-1", "all"}
}

aws_rule_exposes_datastore(rule) if {
  some port in datastore_ports
  rule.from_port <= port
  rule.to_port >= port
}

aws_rule_has_public_cidr(rule) if {
  some cidr in object.get(rule, "cidr_blocks", [])
  cidr in public_cidrs
}

aws_rule_has_public_cidr(rule) if {
  some cidr in object.get(rule, "ipv6_cidr_blocks", [])
  cidr in public_cidrs
}

aws_rule_has_public_cidr(rule) if {
  object.get(rule, "cidr_ipv4", "") in public_cidrs
}

aws_rule_has_public_cidr(rule) if {
  object.get(rule, "cidr_ipv6", "") in public_cidrs
}

tostring(val) := sprintf("%v", [val])

deny contains msg if {
  some rc in input.resource_changes
  not is_delete_only(rc)
  rc.type == "aws_security_group"
  some rule in object.get(rc.change.after, "ingress", [])
  aws_rule_has_public_cidr(rule)
  aws_rule_exposes_datastore(rule)
  msg := sprintf("OPS-ZERO-EXPOSURE-01: AWS SG %s exposes datastore port publicly", [rc.address])
}

deny contains msg if {
  some rc in input.resource_changes
  not is_delete_only(rc)
  rc.type in {"aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}
  lower(object.get(rc.change.after, "type", "ingress")) == "ingress"
  aws_rule_has_public_cidr(rc.change.after)
  aws_rule_exposes_datastore(rc.change.after)
  msg := sprintf("OPS-ZERO-EXPOSURE-01: AWS SG rule %s exposes datastore port publicly", [rc.address])
}

azure_rule_has_public_source(rule) if {
  lower(object.get(rule, "source_address_prefix", "")) in azure_public_prefixes_lower
}

azure_rule_has_public_source(rule) if {
  some prefix in object.get(rule, "source_address_prefixes", [])
  lower(prefix) in azure_public_prefixes_lower
}

deny contains msg if {
  some rc in input.resource_changes
  not is_delete_only(rc)
  rc.type == "azurerm_network_security_group"
  some rule in object.get(rc.change.after, "security_rule", [])
  lower(object.get(rule, "direction", "")) == "inbound"
  lower(object.get(rule, "access", "")) == "allow"
  azure_rule_has_public_source(rule)
  azure_rule_exposes_datastore(rule)
  msg := sprintf("OPS-ZERO-EXPOSURE-01: Azure NSG %s exposes datastore ports publicly", [rc.address])
}

deny contains msg if {
  some rc in input.resource_changes
  not is_delete_only(rc)
  rc.type == "azurerm_network_security_rule"
  lower(object.get(rc.change.after, "direction", "")) == "inbound"
  lower(object.get(rc.change.after, "access", "")) == "allow"
  azure_rule_has_public_source(rc.change.after)
  azure_rule_exposes_datastore(rc.change.after)
  msg := sprintf("OPS-ZERO-EXPOSURE-01: Azure NSG rule %s exposes datastore ports publicly", [rc.address])
}

deny contains msg if {
  some rc in input.resource_changes
  not is_delete_only(rc)
  rc.type in {"aws_db_instance", "aws_rds_cluster", "aws_rds_cluster_instance"}
  object.get(rc.change.after, "publicly_accessible", false) == true
  msg := sprintf("OPS-ZERO-EXPOSURE-01: Managed AWS database %s must set publicly_accessible = false", [rc.address])
}

azure_flexible_server_private_vnet_only(after) if {
  subnet_id := object.get(after, "delegated_subnet_id", "")
  is_string(subnet_id)
  count(trim_space(subnet_id)) > 0
  object.get(after, "public_network_access_enabled", null) != true
}

deny contains msg if {
  some rc in input.resource_changes
  not is_delete_only(rc)
  rc.type in {"azurerm_postgresql_flexible_server", "azurerm_mysql_flexible_server"}
  not azure_flexible_server_private_vnet_only(rc.change.after)
  object.get(rc.change.after, "public_network_access_enabled", true) != false
  msg := sprintf("OPS-ZERO-EXPOSURE-01: Managed Azure database %s must disable public_network_access_enabled", [rc.address])
}

port_expr_exposes_datastore(expr) if {
  expr == "*"
}

port_expr_exposes_datastore(expr) if {
  some port in datastore_ports
  expr == sprintf("%d", [port])
}

port_expr_exposes_datastore(expr) if {
  contains(expr, "-")
  parts := split(expr, "-")
  count(parts) == 2
  lo := to_number(trim_space(parts[0]))
  hi := to_number(trim_space(parts[1]))
  some port in datastore_ports
  lo <= port
  hi >= port
}

azure_rule_exposes_datastore(rule) if {
  port_expr_exposes_datastore(object.get(rule, "destination_port_range", ""))
}

azure_rule_exposes_datastore(rule) if {
  some raw in object.get(rule, "destination_port_ranges", [])
  port_expr_exposes_datastore(raw)
}
