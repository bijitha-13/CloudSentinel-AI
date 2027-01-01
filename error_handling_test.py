import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    filename="cloudsentinel.log",
    filemode="a"
)

# Record application events
logging.info("CloudSentinel AI started.")

logging.warning("No compute instances were discovered.")

logging.error("Permission denied while accessing GCP resources.")

print("Logging test completed.")
print("Check cloudsentinel.log for recorded messages.")