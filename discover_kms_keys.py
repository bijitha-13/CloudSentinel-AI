
import google.auth
from google.cloud import kms

from project_config import PROJECT_ID
print("CloudSentinel AI - KMS Cryptographic Key Discovery")
print("=" * 65)

try:
    # Authenticate using Application Default Credentials
    credentials, project = google.auth.default()

    print("Google Cloud authentication successful.")
    print(f"Detected project: {PROJECT_ID}")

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

    print(f"Available KMS locations: {len(locations)}")
    print("=" * 65)

    total_keyrings = 0
    total_keys = 0
    failed_locations = []

    # Inspect every available location
    for location in locations:

        location_id = location.location_id

        location_parent = (
            f"projects/{PROJECT_ID}/locations/{location_id}"
        )

        print(f"\nLocation: {location_id}")

        try:
            keyrings = client.list_key_rings(
                request={"parent": location_parent}
            )

            location_keyrings = list(keyrings)

            if not location_keyrings:
                print("  No Key Rings found.")
                continue

            # Inspect each Key Ring
            for keyring in location_keyrings:

                total_keyrings += 1

                print(f"\n  Key Ring: {keyring.name}")

                try:
                    crypto_keys = client.list_crypto_keys(
                        request={"parent": keyring.name}
                    )

                    keys = list(crypto_keys)

                    if not keys:
                        print("    No cryptographic keys found.")
                        continue

                    # Inspect each cryptographic key
                    for key in keys:

                        total_keys += 1

                        print("\n    Cryptographic Key")
                        print("    " + "-" * 45)

                        print(f"    Name: {key.name}")
                        print(f"    Purpose: {key.purpose.name}")
                        print(f"    Protection level: {key.primary.protection_level.name}")
                        print(f"    Algorithm: {key.primary.algorithm.name}")
                        print(f"    Primary version state: {key.primary.state.name}")

                        if key.rotation_period:
                            rotation_days = (
                                key.rotation_period.total_seconds() / 86400
                            )
                            print(
                                f"    Rotation period: {rotation_days:.0f} days"
                            )
                        else:
                            print("    Rotation period: Not configured")

                        if key.next_rotation_time:
                            print(
                                f"    Next rotation: {key.next_rotation_time}"
                            )
                        else:
                            print("    Next rotation: Not scheduled")

                        if key.destroy_scheduled_duration:
                            destruction_days = (
                                key.destroy_scheduled_duration.total_seconds()
                                / 86400
                            )
                            print(
                                f"    Scheduled destruction duration: "
                                f"{destruction_days:.0f} days"
                            )

                except Exception as error:
                    print(f"    Key discovery failed: {error}")

        except Exception as error:
            failed_locations.append(location_id)
            print(f"  Location discovery failed: {error}")

    # Final inventory summary
    print("\n" + "=" * 65)
    print("KMS INVENTORY SUMMARY")
    print("=" * 65)

    print(f"Available locations: {len(locations)}")
    print(f"Key Rings discovered: {total_keyrings}")
    print(f"Cryptographic keys discovered: {total_keys}")
    print(f"Failed locations: {len(failed_locations)}")

    if failed_locations:
        print("\nLocations requiring investigation:")
        for location_id in failed_locations:
            print(f"  - {location_id}")

    print("\nKMS cryptographic key discovery completed.")

except Exception as error:
    print("\nKMS inventory assessment failed.")
    print(f"Error: {error}")
