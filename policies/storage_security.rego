package cloudsentinel.storage

import rego.v1

default allow := false

allow if {
    input.uniform_bucket_level_access == true
    input.public_access_prevention == "enforced"
    input.versioning == true
}