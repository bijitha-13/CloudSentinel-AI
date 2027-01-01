package cloudsentinel.terraform

import rego.v1

default allow := false

bucket_changes contains resource if {
    some resource in input.resource_changes
    resource.type == "google_storage_bucket"
    resource.change.actions[_] == "create"
}

allow if {
    count(bucket_changes) > 0

    every resource in bucket_changes {
        resource.change.after.uniform_bucket_level_access == true
        resource.change.after.public_access_prevention == "enforced"
        resource.change.after.versioning[0].enabled == true
        resource.change.after.force_destroy == false
    }
}