
import google.auth
from google.cloud import compute_v1
from google.api_core.exceptions import Forbidden, GoogleAPICallError

from project_config import PROJECT_ID
def main():
    print("CloudSentinel AI - Firewall Rule Discovery")
    print("=" * 55)

    try:
        credentials, project = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )

        print("Google Cloud authentication successful.")
        print(f"Detected project: {project}")

        client = compute_v1.FirewallsClient(
            credentials=credentials
        )

        print("\nRetrieving VPC firewall rules...\n")

        firewall_rules = list(client.list(project=PROJECT_ID))

        if not firewall_rules:
            print("No firewall rules discovered.")
            return

        for rule in firewall_rules:
            print("-" * 55)
            print(f"Name: {rule.name}")
            print(f"Network: {rule.network}")
            print(f"Direction: {rule.direction}")
            print(f"Priority: {rule.priority}")
            print(f"Action: {'DENY' if rule.denied else 'ALLOW'}")
            print(f"Source ranges: {list(rule.source_ranges)}")
            print(f"Target tags: {list(rule.target_tags)}")
            print(f"Target service accounts: {list(rule.target_service_accounts)}")
            print(f"Disabled: {rule.disabled}")

            print("Allowed protocols and ports:")
            for item in rule.allowed:
                print(f"  Protocol: {item.I_p_protocol}")
                print(f"  Ports: {list(item.ports)}")

            print("Denied protocols and ports:")
            for item in rule.denied:
                print(f"  Protocol: {item.I_p_protocol}")
                print(f"  Ports: {list(item.ports)}")

            logging_enabled = (
                rule.log_config.enable
                if rule.log_config
                else False
            )
            print(f"Firewall logging enabled: {logging_enabled}")

        print("\n" + "=" * 55)
        print(f"Total firewall rules discovered: {len(firewall_rules)}")
        print("Firewall discovery completed.")

    except Forbidden as error:
        print("\nPERMISSION ERROR:")
        print(error)
        print(
            "The service account may not have permission "
            "to list Compute Engine firewall rules."
        )

    except GoogleAPICallError as error:
        print("\nGOOGLE CLOUD API ERROR:")
        print(error)


if __name__ == "__main__":
    main()
