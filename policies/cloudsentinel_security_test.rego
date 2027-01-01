package cloudsentinel.security

import rego.v1

test_secure_bucket_allowed if {
    result := data.cloudsentinel.security.allow
    result with input as {
        "resource_changes": [{
            "address": "google_storage_bucket.secure",
            "type": "google_storage_bucket",
            "change": {
                "actions": ["create"],
                "after": {
                    "uniform_bucket_level_access": true,
                    "public_access_prevention": "enforced",
                    "versioning": [{"enabled": true}],
                    "force_destroy": false
                }
            }
        }]
    }
}

test_public_bucket_rejected if {
    result := data.cloudsentinel.security.allow with input as {
        "resource_changes": [{
            "address": "google_storage_bucket.insecure",
            "type": "google_storage_bucket",
            "change": {
                "actions": ["create"],
                "after": {
                    "uniform_bucket_level_access": true,
                    "public_access_prevention": "inherited",
                    "versioning": [{"enabled": true}],
                    "force_destroy": false
                }
            }
        }]
    }

    result == false
}

test_public_firewall_rejected if {
    result := data.cloudsentinel.security.allow with input as {
        "resource_changes": [{
            "address": "google_compute_firewall.public",
            "type": "google_compute_firewall",
            "change": {
                "actions": ["create"],
                "after": {
                    "direction": "INGRESS",
                    "source_ranges": ["0.0.0.0/0"]
                }
            }
        }]
    }

    result == false
}