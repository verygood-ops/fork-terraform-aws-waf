locals {
  ip_sets = local.enabled && var.ip_set_reference_statement_rules != null ? {
    for indx, rule in flatten(var.ip_set_reference_statement_rules) :
    lookup(rule, "name", null) != null ? format("%s-ip-set", rule.name) : format("ip-set-%d", rule.priority)
    => rule.statement.ip_set if try(rule.statement.ip_set, null) != null && try(rule.statement.arn, null) == null
  } : {}

  ip_rule_to_ip_set = local.enabled && local.ip_set_reference_statement_rules != null ? {
    for name, rule in local.ip_set_reference_statement_rules :
    name => lookup(rule, "name", null) != null ? format("%s-ip-set", rule.name) : format("ip-set-%d", rule.priority)
  } : {}
}

module "ip_set_label" {
  for_each = local.ip_sets

  source  = "cloudposse/label/null"
  version = "0.25.0"

  attributes = [each.key]
  context    = module.this.context
}

resource "aws_wafv2_ip_set" "default" {
  for_each = local.ip_sets

  name               = module.ip_set_label[each.key].id
  description        = lookup(each.value, "description", null)
  scope              = var.scope
  ip_address_version = each.value.ip_address_version
  addresses          = each.value.addresses

  tags = module.this.tags
}

# Unlike additional_ip_sets, a feed owns the membership for the lifetime of these sets.
resource "aws_wafv2_ip_set" "external" {
  for_each = local.enabled ? var.external_ip_sets : {}

  name               = each.key
  description        = each.value.description
  scope              = var.scope
  ip_address_version = "IPV4"

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [addresses, tags]
    precondition {
      condition     = !contains(keys(var.additional_ip_sets), each.key) && !contains(keys(local.ip_sets), each.key)
      error_message = "Use a unique IP set key across inline, additional and externally maintained sets."
    }
  }
}
