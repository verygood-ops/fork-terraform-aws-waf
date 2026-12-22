variable "compound_block_rules" {
  description = "Named native block rules. Match any URI substring or all regex terms with an IP exemption, optionally qualified by a header. Set action to count to observe a rule without blocking."
  type = map(object({
    priority = number
    action   = optional(string, "block")
    visibility_config = object({
      metric_name                = string
      cloudwatch_metrics_enabled = optional(bool, true)
      sampled_requests_enabled   = optional(bool, false)
    })
    any_uri = optional(object({
      substrings = list(string)
      transforms = list(string)
    }))
    all_of = optional(object({
      method = optional(string)
      matches = list(object({
        field      = string
        header     = optional(string)
        pattern    = string
        transforms = optional(list(string), ["NONE"])
      }))
      except_ip_set = string
      except_header = optional(object({
        name       = string
        pattern    = string
        transforms = list(string)
      }))
    }))
  }))
  default  = {}
  nullable = false
  validation {
    condition = length(distinct([for r in var.compound_block_rules : r.priority])) == length(var.compound_block_rules) && alltrue([
      for r in var.compound_block_rules :
      contains(["block", "count"], r.action) &&
      (r.any_uri != null) != (r.all_of != null) &&
      (r.any_uri == null ? true : length(distinct(r.any_uri.substrings)) >= 2 && length(r.any_uri.transforms) > 0) &&
      (r.all_of == null ? true : (
        length(r.all_of.matches) > 0 &&
        (r.all_of.except_header == null ? true : length(r.all_of.except_header.transforms) > 0) &&
        alltrue([for m in r.all_of.matches :
          contains(["method", "uri_path", "single_header"], m.field) && (m.field == "single_header") == (m.header != null) && length(m.transforms) > 0
        ])
      ))
    ])
    error_message = "Use unique priorities, an action of block or count, and exactly one match type. Supply two distinct URI substrings or regex terms with a valid field and ordered transforms."
  }
}

variable "external_ip_sets" {
  description = "Existing IPv4 sets keyed by physical name. Import before use. External workflows own addresses and tags."
  type        = map(object({ description = optional(string) }))
  default     = {}
  nullable    = false
}
