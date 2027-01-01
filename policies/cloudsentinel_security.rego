package cloudsentinel.security

import rego.v1

# Default decision
default allow := false

# Identify GCS bucket changes
buckets contains resource if {
    some resource in input.resource_changes
    resource.type == "google_storage_bucket"
    resource.change.actions[_] in {"create", "update"}
}

# Identify firewall rule changes
firewalls contains resource if {
    some resource in input.resource_changes
    resource.type == "google_compute_firewall"
    resource.change.actions[_] in {"create", "update"}
}

# Storage security violations
violations contains msg if {
    some bucket in buckets
    bucket.change.after.uniform_bucket_level_access != true
    msg := sprintf("Bucket %s: Uniform bucket-level access must be enabled", [bucket.address])
}

violations contains msg if {
    some bucket in buckets
    bucket.change.after.public_access_prevention != "enforced"
    msg := sprintf("Bucket %s: Public access prevention must be enforced", [bucket.address])
}

violations contains msg if {
    some bucket in buckets
    not bucket.change.after.versioning[0].enabled
    msg := sprintf("Bucket %s: Object versioning must be enabled", [bucket.address])
}

violations contains msg if {
    some bucket in buckets
    bucket.change.after.force_destroy == true
    msg := sprintf("Bucket %s: Force destroy must be disabled", [bucket.address])
}

# Firewall security violations
violations contains msg if {
    some firewall in firewalls
    firewall.change.after.direction == "INGRESS"
    firewall.change.after.source_ranges[_] == "0.0.0.0/0"
    msg := sprintf("Firewall %s: Unrestricted public ingress detected", [firewall.address])
}

# Final policy decision
allow if {
    count(violations) == 0
}