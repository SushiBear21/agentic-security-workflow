mock_provider "aws" {}

variables {
  workload_account_id = "444455556666"
  notification_email  = "billing@example.invalid"
  monthly_limit_usd   = 100
}

run "staging_scope_and_notifications" {
  command = plan

  assert {
    condition = (
      one(aws_budgets_budget.staging.cost_filter).name == "LinkedAccount" &&
      one(one(aws_budgets_budget.staging.cost_filter).values) == var.workload_account_id &&
      aws_budgets_budget.staging.limit_amount == "100" &&
      aws_budgets_budget.staging.time_unit == "MONTHLY"
    )
    error_message = "Budget must match the workload account, monthly period, and approved ceiling."
  }

  assert {
    condition = toset([
      for item in aws_budgets_budget.staging.notification : "${item.notification_type}:${item.threshold}"
    ]) == toset(["FORECASTED:80", "ACTUAL:100"])
    error_message = "Expected both forecast and actual budget notifications."
  }
}

run "reject_zero_budget" {
  command = plan

  variables {
    monthly_limit_usd = 0
  }

  expect_failures = [var.monthly_limit_usd]
}
