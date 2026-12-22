mock_provider "aws" {
  override_during = plan
  mock_resource "aws_wafv2_ip_set" {
    defaults = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/trusted/11111111-2222-3333-4444-555555555555" }
  }
}

variables {
  namespace = "example"
  visibility_config = {
    cloudwatch_metrics_enabled = true
    metric_name                = "example"
    sampled_requests_enabled   = false
  }
  external_ip_sets = { trusted = {} }
  compound_block_rules = {
    routes = {
      priority          = 1
      visibility_config = { metric_name = "routes" }
      any_uri           = { substrings = ["/one", "/two"], transforms = ["URL_DECODE", "LOWERCASE"] }
    }
    writes = {
      priority          = 2
      visibility_config = { metric_name = "writes" }
      all_of = {
        method        = "POST"
        matches       = [{ field = "uri_path", pattern = "^/example" }]
        except_ip_set = "trusted"
        except_header = { name = "user-agent", pattern = "^example/", transforms = ["LOWERCASE"] }
      }
    }
  }
}

run "typed_rules" {
  command = plan
  assert {
    condition     = length(aws_wafv2_web_acl.default[0].rule) == 2 && length(aws_wafv2_ip_set.external) == 1
    error_message = "Expected two nested rules and one external IPv4 set."
  }
}

run "count_action" {
  command = plan
  variables {
    compound_block_rules = {
      routes = {
        priority          = 1
        action            = "count"
        visibility_config = { metric_name = "routes" }
        any_uri           = { substrings = ["/one", "/two"], transforms = ["URL_DECODE", "LOWERCASE"] }
      }
    }
  }
  assert {
    condition = alltrue([
      for r in aws_wafv2_web_acl.default[0].rule :
      length(r.action[0].count) == 1 && length(r.action[0].block) == 0
    ])
    error_message = "Expected the rule to count, not block."
  }
}

run "default_block_action" {
  command = plan
  assert {
    condition = alltrue([
      for r in aws_wafv2_web_acl.default[0].rule :
      length(r.action[0].block) == 1 && length(r.action[0].count) == 0
    ])
    error_message = "Expected rules without an action to block."
  }
}

run "reject_unknown_action" {
  command = plan
  variables {
    compound_block_rules = {
      invalid = {
        priority          = 1
        action            = "allow"
        visibility_config = { metric_name = "invalid" }
        any_uri           = { substrings = ["/one", "/two"], transforms = ["NONE"] }
      }
    }
  }
  expect_failures = [var.compound_block_rules]
}

run "reject_ambiguous_statements" {
  command = plan
  variables {
    compound_block_rules = {
      invalid = {
        priority          = 1
        visibility_config = { metric_name = "invalid" }
        any_uri           = { substrings = ["/one"], transforms = ["NONE"] }
      }
    }
  }
  expect_failures = [var.compound_block_rules]
}

run "reject_mixed_json" {
  command = plan
  variables {
    rule_json = "[]"
  }
  expect_failures = [aws_wafv2_web_acl.default]
}

run "existing_json_only" {
  command = plan
  variables {
    compound_block_rules = {}
    external_ip_sets     = {}
    rule_json            = "[]"
  }
  assert {
    condition     = length(aws_wafv2_web_acl.default[0].rule) == 0 && length(aws_wafv2_ip_set.external) == 0
    error_message = "JSON callers should have no extra managed sets or native rules."
  }
}
