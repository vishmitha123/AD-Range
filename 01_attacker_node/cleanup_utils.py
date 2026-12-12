import os
import glob

def clean_temp_files():
    """Removes temporary JSON outputs and old log files between test runs."""
    removed = []
    for pattern in ["*.json", "*.log"]:
        for filepath in glob.glob(pattern):
            try:
                os.remove(filepath)
                removed.append(filepath)
            except OSError as e:
                print(f"[!] Could not remove {filepath}: {e}")
    print(f"[+] Cleanup complete. Removed files: {removed}")

if __name__ == "__main__":
    clean_temp_files()
