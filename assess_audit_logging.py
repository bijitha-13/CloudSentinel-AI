
import google.auth
from google.cloud import logging_v2
from google.api_core.exceptions import Forbidden, GoogleAPICallError
from datetime import datetime, timedelta, timezone
from google.cloud.logging_v2.services.config_service_v2 import ConfigServiceV2Client

from project_config import PROJECT_ID
LOCATION = "global"


def inspect_log_buckets(config_client):
    print("\n1. LOG BUCKET DISCOVERY")
    print("=" * 60)

    parent = f"projects/{PROJECT_ID}/locations/{LOCATION}"

    try:
        buckets = list(config_client.list_buckets(parent=parent))

        if not buckets:
            print("No log buckets discovered.")
            return

        for bucket in buckets:
            print("-" * 60)
            print(f"Name: {bucket.name}")
            print(f"Retention days: {bucket.retention_days}")
            print(f"Locked: {bucket.locked}")
            print(f"Lifecycle state: {bucket.lifecycle_state}")

        print(f"\nTotal log buckets discovered: {len(buckets)}")

    except Forbidden as error:
        print("PERMISSION DENIED: Cannot list log buckets.")
        print(error)

    except GoogleAPICallError as error:
        print("GOOGLE CLOUD API ERROR:")
        print(error)


def inspect_log_sinks(logging_client):
    print("\n2. LOG SINK DISCOVERY")
    print("=" * 60)

    try:
        sinks = list(logging_client.list_sinks(max_results=20))

        if not sinks:
            print("No log sinks discovered.")
            return

        for sink in sinks:
            print("-" * 60)
            print(f"Name: {sink.name}")
            print(f"Destination: {sink.destination}")
            print(f"Filter: {sink.filter_}")
            print(f"Disabled: {getattr(sink, 'disabled', 'Not available')}")

        print(f"\nTotal log sinks discovered: {len(sinks)}")

    except Forbidden as error:
        print("PERMISSION DENIED: Cannot list log sinks.")
        print(error)

    except GoogleAPICallError as error:
        print("GOOGLE CLOUD API ERROR:")
        print(error)



def inspect_audit_logs(logging_client, log_type):
    print(f"\n3. {log_type.upper()} AUDIT LOG DISCOVERY")
    print("=" * 60)

    log_name = (
        f"projects/{PROJECT_ID}/logs/"
        f"cloudaudit.googleapis.com%2F{log_type}"
    )

    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    cutoff_text = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")

    filter_expression = (
        f'logName="{log_name}" '
        f'AND timestamp >= "{cutoff_text}"'
    )

    try:
        entries = list(
            logging_client.list_entries(
                filter_=filter_expression,
                order_by="timestamp desc",
                max_results=5,
                page_size=5
            )
        )

        if not entries:
            print("No matching audit log entries returned.")
            return

        for entry in entries:
            payload = entry.payload

            method_name = (
                payload.get("methodName", "Not available")
                if isinstance(payload, dict)
                else "Not available"
            )

            resource_type = (
                entry.resource.type
                if entry.resource
                else "Not available"
            )

            print("-" * 60)
            print(f"Timestamp: {entry.timestamp}")
            print(f"Log name: {entry.log_name}")
            print(f"Resource type: {resource_type}")
            print(f"Method name: {method_name}")

        print(f"\nAudit records retrieved: {len(entries)}")

    except Forbidden as error:
        print("PERMISSION DENIED: Cannot read audit log entries.")
        print(error)

    except GoogleAPICallError as error:
        print("GOOGLE CLOUD API ERROR:")
        print(error)



def main():
    print("CloudSentinel AI - Audit Logging Assessment")
    print("=" * 60)

    try:
        credentials, project = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )

        print("Google Cloud authentication successful.")
        print(f"Detected project: {project}")

        logging_client = logging_v2.Client(
            project=PROJECT_ID,
            credentials=credentials
        )

        config_client = ConfigServiceV2Client(
             credentials=credentials
)

        inspect_log_buckets(config_client)

        inspect_log_sinks(logging_client)

        inspect_audit_logs(logging_client, "activity")

        inspect_audit_logs(logging_client, "data_access")

        inspect_audit_logs(logging_client, "system_event")

        inspect_audit_logs(logging_client, "policy")

        print("\n" + "=" * 60)
        print("AUDIT LOGGING ASSESSMENT FINISHED.")
        print("This script only reads existing configurations and logs.")

    except Exception as error:
        print("\nAUTHENTICATION OR INITIALIZATION ERROR:")
        print(error)


if __name__ == "__main__":
    main()
