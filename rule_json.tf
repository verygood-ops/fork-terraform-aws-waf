# rule_json: raw rule list for statements the typed rule inputs cannot express
# (for example AND/NOT/OR nested deeper than the provider's rule blocks allow).
# "{{ip_set:<key>}}" in it is replaced with the ARN of the IP set this module manages under <key>:
# "<rule name>-ip-set" for sets created from ip_set_reference_statement_rules, or a key of additional_ip_sets.

resource "aws_wafv2_ip_set" "additional" {
  for_each = local.enabled ? var.additional_ip_sets : {}

  name               = coalesce(each.value.name, each.key)
  description        = each.value.description
  scope              = var.scope
  ip_address_version = each.value.ip_address_version
  addresses          = each.value.addresses

  tags = module.this.tags
}

locals {
  rule_json_ip_set_arns = merge(
    { for k, s in aws_wafv2_ip_set.default : k => s.arn },
    { for k, s in aws_wafv2_ip_set.additional : k => s.arn },
    { for k, s in aws_wafv2_ip_set.external : k => s.arn },
  )

  rule_json_parts = var.rule_json == null ? [] : split("{{ip_set:", var.rule_json)

  # Each part after the first starts with "<key>}}". An unknown key is left as a placeholder and
  # fails the precondition on aws_wafv2_web_acl.default.
  rule_json = var.rule_json == null ? null : join("", concat(
    [local.rule_json_parts[0]],
    [
      for part in slice(local.rule_json_parts, 1, length(local.rule_json_parts)) : format(
        "%s%s",
        lookup(local.rule_json_ip_set_arns, split("}}", part)[0], "{{ip_set:${split("}}", part)[0]}}}"),
        join("}}", slice(split("}}", part), 1, length(split("}}", part)))),
      )
    ],
  ))

  # Typed rule inputs that would be ignored because rule_json is set. ip_set_reference_statement_rules
  # is allowed: with rule_json it only creates IP sets.
  typed_rules_with_rule_json = var.rule_json == null ? [] : [
    for name, rules in {
      compound_block_rules                        = var.compound_block_rules
      byte_match_statement_rules                  = var.byte_match_statement_rules
      geo_allowlist_statement_rules               = var.geo_allowlist_statement_rules
      geo_match_statement_rules                   = var.geo_match_statement_rules
      managed_rule_group_statement_rules          = var.managed_rule_group_statement_rules
      rate_based_statement_rules                  = var.rate_based_statement_rules
      regex_pattern_set_reference_statement_rules = var.regex_pattern_set_reference_statement_rules
      regex_match_statement_rules                 = var.regex_match_statement_rules
      rule_group_reference_statement_rules        = var.rule_group_reference_statement_rules
      size_constraint_statement_rules             = var.size_constraint_statement_rules
      sqli_match_statement_rules                  = var.sqli_match_statement_rules
      xss_match_statement_rules                   = var.xss_match_statement_rules
      nested_statement_rules                      = var.nested_statement_rules
      and_match_statement_rules                   = var.and_match_statement_rules
      not_host_match_statement_rules              = var.not_host_match_statement_rules
    } : name if try(length(rules), 0) > 0
  ]
}
