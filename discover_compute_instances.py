
import google.auth
from google.cloud import compute_v1
from google.api_core.exceptions import Forbidden, GoogleAPICallError

from project_config import PROJECT_ID
def main():
    print("CloudSentinel AI - VM Instance Discovery")
    print("=" * 60)

    try:
        credentials, project = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )

        print("Google Cloud authentication successful.")
        print(f"Detected project: {project}")

        client = compute_v1.InstancesClient(
            credentials=credentials
        )

        print("\nRetrieving VM instances across all zones...\n")

        instance_count = 0
        default_network_count = 0
        external_ip_count = 0

        # Each result contains a zone and its instance response.
        for scope, scoped_instances in client.aggregated_list(
            project=PROJECT_ID
        ):
            instances = scoped_instances.instances or []
            zone = scope.split("/")[-1]

            for instance in instances:
                instance_count += 1
                has_default_network = False
                has_default_network_external_ip = False

                print("-" * 60)
                print(f"Instance Name: {instance.name}")
                print(f"Zone: {zone}")
                print(f"Status: {instance.status}")

                tags = (
                    list(instance.tags.items)
                    if instance.tags
                    else []
                )
                print(f"Network Tags: {tags}")

                service_accounts = [
                    account.email
                    for account in instance.service_accounts
                ]
                print(f"Service Accounts: {service_accounts}")

                for nic in instance.network_interfaces:
                    network_url = nic.network or ""
                    network_name = (
                        network_url.rsplit("/", 1)[-1]
                        if network_url
                        else "Unknown"
                    )

                    print(f"Network: {network_name}")
                    print(f"Internal IP: {nic.network_i_p}")

                    external_ips = []

                    for config in nic.access_configs:
                        external_ip = getattr(
                            config, "nat_i_p", ""
                        )
                        if external_ip:
                            external_ips.append(external_ip)

                    print(f"External IPs: {external_ips}")

                    if network_name == "default":
                        has_default_network = True

                        if external_ips:
                            has_default_network_external_ip = True

                if has_default_network:
                    default_network_count += 1

                    if has_default_network_external_ip:
                        external_ip_count += 1

                        if instance.status == "RUNNING":
                            print(
                                "Assessment: Running VM on default "
                                "network with an external IP. "
                                "Potential exposure to public SSH/RDP "
                                "allow rules; further validation needed."
                            )
                        else:
                            print(
                                "Assessment: VM has an external IP "
                                "but is not currently running."
                            )
                    else:
                        print(
                            "Assessment: No external IP found on "
                            "the default network interface. "
                            "Review other possible access paths."
                        )
                else:
                    print(
                        "Assessment: VM is not attached to "
                        "the default network."
                    )

        print("\n" + "=" * 60)
        print("VM DISCOVERY SUMMARY")
        print(f"Total VM instances: {instance_count}")
        print(f"VMs on default network: {default_network_count}")
        print(
            "VMs with external IPs on default network: "
            f"{external_ip_count}"
        )

        if instance_count == 0:
            print("\nNo VM instances discovered in this project.")

        print("\nVM discovery completed.")

    except Forbidden as error:
        print("\nPERMISSION ERROR:")
        print(error)

    except GoogleAPICallError as error:
        print("\nGOOGLE CLOUD API ERROR:")
        print(error)


if __name__ == "__main__":
    main()
