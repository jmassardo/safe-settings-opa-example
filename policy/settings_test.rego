package main

import rego.v1

# A baseline config that should pass all checks
valid_config := {
	"repository": {"visibility": "private"},
	"branches": [{
		"name": "default",
		"protection": {
			"required_pull_request_reviews": {
				"required_approving_review_count": 1,
				"dismiss_stale_reviews": true,
			},
			"required_status_checks": {"strict": true, "contexts": []},
			"enforce_admins": true,
			"restrictions": {"apps": [], "users": [], "teams": []},
		},
	}],
	"teams": [
		{"name": "developers", "permission": "push"},
	],
}

test_valid_config_passes if {
	count(deny) == 0 with input as valid_config
}

test_public_repo_denied if {
	cfg := json.patch(valid_config, [{"op": "replace", "path": "/repository/visibility", "value": "public"}])
	"Repository visibility must not be 'public' - use 'private' or 'internal'" in deny with input as cfg
}

test_insufficient_reviewers_denied if {
	cfg := json.patch(valid_config, [{"op": "replace", "path": "/branches/0/protection/required_pull_request_reviews/required_approving_review_count", "value": 0}])
	count(deny) > 0 with input as cfg
}

test_admin_team_denied if {
	cfg := json.patch(valid_config, [{"op": "add", "path": "/teams/-", "value": {"name": "some-team", "permission": "admin"}}])
	count(deny) > 0 with input as cfg
}

test_no_branch_protection_denied if {
	cfg := json.patch(valid_config, [{"op": "replace", "path": "/branches", "value": []}])
	count(deny) > 0 with input as cfg
}

test_stale_reviews_not_dismissed_denied if {
	cfg := json.patch(valid_config, [{"op": "replace", "path": "/branches/0/protection/required_pull_request_reviews/dismiss_stale_reviews", "value": false}])
	count(deny) > 0 with input as cfg
}

test_enforce_admins_false_denied if {
	cfg := json.patch(valid_config, [{"op": "replace", "path": "/branches/0/protection/enforce_admins", "value": false}])
	count(deny) > 0 with input as cfg
}
