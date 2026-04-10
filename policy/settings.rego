package main

import rego.v1

# Repository must not be public
deny contains msg if {
	input.repository.visibility == "public"
	msg := "Repository visibility must not be 'public' - use 'private' or 'internal'"
}

# Branch protection must be configured for the default branch
deny contains msg if {
	count([b | b := input.branches[_]; b.name == "default"]) == 0
	msg := "Branch protection must be configured for the 'default' branch"
}

# Required reviewers must be at least 1
deny contains msg if {
	some branch in input.branches
	branch.name == "default"
	branch.protection.required_pull_request_reviews.required_approving_review_count < 1
	msg := "Default branch must require at least 1 approving review"
}

# Stale reviews must be dismissed
deny contains msg if {
	some branch in input.branches
	branch.name == "default"
	branch.protection.required_pull_request_reviews.dismiss_stale_reviews != true
	msg := "Default branch protection must dismiss stale reviews"
}

# enforce_admins must be true
deny contains msg if {
	some branch in input.branches
	branch.name == "default"
	branch.protection.enforce_admins != true
	msg := "Default branch protection must enforce rules for administrators"
}

# No team should have admin permission in a repo-level settings file
deny contains msg if {
	some team in input.teams
	team.permission == "admin"
	msg := sprintf("Team '%v' cannot be granted 'admin' permission at the repo level", [team.name])
}

# Warn (don't block) if strict status checks are disabled
warn contains msg if {
	some branch in input.branches
	branch.name == "default"
	branch.protection.required_status_checks.strict != true
	msg := "Consider enabling strict status checks to require branches be up to date before merging"
}
