import sys
import importlib.util
import platform

print("=" * 65)
print("CLOUDSENTINEL LOCAL EMBEDDING ENVIRONMENT CHECK")
print("=" * 65)

print("\nPython version:", sys.version)
print("Platform:", platform.platform())

packages = [
    "sentence_transformers",
    "transformers",
    "torch",
    "numpy",
    "huggingface_hub"
]

print("\nPACKAGE AVAILABILITY")
for package in packages:
    available = importlib.util.find_spec(package) is not None
    print(f"{package}: {'INSTALLED' if available else 'NOT INSTALLED'}")

print("\nHARDWARE CHECK")

try:
    import torch

    print("PyTorch version:", torch.__version__)
    print("CUDA available:", torch.cuda.is_available())

    if torch.cuda.is_available():
        print("GPU:", torch.cuda.get_device_name(0))
    else:
        print("Embedding will use CPU unless another backend is configured.")

except ImportError:
    print("PyTorch is not installed; hardware acceleration not checked.")

print("\n" + "=" * 65)
