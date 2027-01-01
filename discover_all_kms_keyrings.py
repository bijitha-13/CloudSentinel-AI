
import google.auth
from google.cloud import kms

from project_config import PROJECT_ID

print("CloudSentinel AI - Multi-Location KMS Key Ring Discovery")
print("=" * 65)

try:
    credentials, project = google.auth.default()

    print("Google Cloud authentication successful.")

    # Initialize KMS client
    client = kms.KeyManagementServiceClient(
        credentials=credentials
    )

    # Discover available KMS locations
    locations_parent = f"projects/{PROJECT_ID}"

    locations_response = client.list_locations(
        request={"name": locations_parent}
    )

    locations = locations_response.locations

    print(f"Total available locations: {len(locations)}")
    print("-" * 65)

    total_keyrings = 0
    successful_locations = 0
    failed_locations = []

    # Inspect each location
    for location in locations:

        location_id = location.location_id

        parent = (
            f"projects/{PROJECT_ID}/locations/{location_id}"
        )

        print(f"\nChecking location: {location_id}")

        try:
            keyrings = list(
                client.list_key_rings(
                    request={"parent": parent}
                )
            )

            successful_locations += 1

            if keyrings:
                for keyring in keyrings:
                    print(f"  Key Ring: {keyring.name}")
                    total_keyrings += 1
            else:
                print("  No Key Rings found.")

        except Exception as error:
            failed_locations.append(location_id)
            print(f"  Location assessment failed: {error}")

    # Final assessment summary
    print("\n" + "=" * 65)
    print("KMS KEY RING INVENTORY SUMMARY")
    print("=" * 65)

    print(f"Available locations: {len(locations)}")
    print(f"Successfully assessed locations: {successful_locations}")
    print(f"Failed locations: {len(failed_locations)}")
    print(f"Total Key Rings discovered: {total_keyrings}")

    if failed_locations:
        print("\nLocations requiring investigation:")
        for location_id in failed_locations:
            print(f"  - {location_id}")

    print("\nKMS multi-location discovery completed.")

except Exception as error:
    print("\nKMS inventory initialization failed.")
    print(f"Error: {error}")
