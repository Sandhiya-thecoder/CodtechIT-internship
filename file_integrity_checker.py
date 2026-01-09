import os
import hashlib
import json
import argparse

HASH_FILE = 'file_hashes.json'

def calculate_file_hash(filepath, algorithm='sha256'):
    """Calculate the hash of a file using the specified algorithm."""
    hash_func = hashlib.new(algorithm)
    try:
        with open(filepath, 'rb') as f:
            while chunk := f.read(8192):
                hash_func.update(chunk)
        return hash_func.hexdigest()
    except (OSError, IOError) as e:
        print(f"Error reading file {filepath}: {e}")
        return None

def scan_directory(directory):
    """Scan a directory and return a dictionary of file paths to their hashes."""
    hashes = {}
    for root, dirs, files in os.walk(directory):
        for file in files:
            filepath = os.path.join(root, file)
            file_hash = calculate_file_hash(filepath)
            if file_hash:
                hashes[filepath] = file_hash
    return hashes

def save_hashes(hashes, filename=HASH_FILE):
    """Save the hashes dictionary to a JSON file."""
    try:
        with open(filename, 'w') as f:
            json.dump(hashes, f, indent=4)
        print(f"Hashes saved to {filename}")
    except (OSError, IOError) as e:
        print(f"Error saving hashes: {e}")

def load_hashes(filename=HASH_FILE):
    """Load the hashes dictionary from a JSON file."""
    try:
        with open(filename, 'r') as f:
            return json.load(f)
    except (OSError, IOError, json.JSONDecodeError) as e:
        print(f"Error loading hashes: {e}")
        return {}

def check_integrity(directory, hash_file=HASH_FILE):
    """Check the integrity of files in the directory by comparing with stored hashes."""
    stored_hashes = load_hashes(hash_file)
    current_hashes = scan_directory(directory)
    
    changes = {
        'added': [],
        'removed': [],
        'modified': []
    }
    
    # Check for added or modified files
    for filepath, current_hash in current_hashes.items():
        if filepath not in stored_hashes:
            changes['added'].append(filepath)
        elif stored_hashes[filepath] != current_hash:
            changes['modified'].append(filepath)
    
    # Check for removed files
    for filepath in stored_hashes:
        if filepath not in current_hashes:
            changes['removed'].append(filepath)
    
    return changes

def print_changes(changes):
    """Print the changes in a readable format."""
    if not any(changes.values()):
        print("No changes detected.")
        return
    
    if changes['added']:
        print("Added files:")
        for file in changes['added']:
            print(f"  + {file}")
    
    if changes['removed']:
        print("Removed files:")
        for file in changes['removed']:
            print(f"  - {file}")
    
    if changes['modified']:
        print("Modified files:")
        for file in changes['modified']:
            print(f"  ~ {file}")

def main():
    parser = argparse.ArgumentParser(description="File Integrity Checker")
    parser.add_argument('action', choices=['init', 'check'], help="Action to perform: 'init' to store hashes, 'check' to verify integrity")
    parser.add_argument('directory', help="Directory to monitor")
    parser.add_argument('--hash-file', default=HASH_FILE, help="File to store/load hashes (default: file_hashes.json)")
    parser.add_argument('--algorithm', default='sha256', choices=['md5', 'sha1', 'sha256', 'sha512'], help="Hash algorithm to use (default: sha256)")
    
    args = parser.parse_args()
    
    if args.action == 'init':
        print(f"Initializing hashes for directory: {args.directory}")
        hashes = scan_directory(args.directory)
        save_hashes(hashes, args.hash_file)
    elif args.action == 'check':
        print(f"Checking integrity for directory: {args.directory}")
        changes = check_integrity(args.directory, args.hash_file)
        print_changes(changes)

if __name__ == "__main__":
    main()