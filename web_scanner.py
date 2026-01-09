# Web Application Vulnerability Scanner
# This script is for educational purposes only. It demonstrates basic vulnerability scanning for SQL Injection (SQLi) and Cross-Site Scripting (XSS).
# IMPORTANT DISCLAIMER: This tool must only be used on websites you own or have explicit permission to test. Unauthorized scanning of websites is illegal and unethical.
# It may cause unintended consequences, such as disrupting services or triggering security alerts. Use responsibly and at your own risk.
import requests
from bs4 import BeautifulSoup
import sys

# Function to get the target URL from user input
def get_target_url():
    """
    Prompts the user to enter a target URL and validates it.
    Returns the URL if valid, otherwise exits the program.
    """
    try:
        url = input("Enter the target URL (e.g., http://example.com): ").strip()
        if not url.startswith(('http://', 'https://')):
            raise ValueError("URL must start with http:// or https://")
        return url
    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)

# Function to crawl the webpage and extract HTML forms
def extract_forms(url):
    """
    Sends a GET request to the URL, parses the HTML, and extracts all forms.
    Returns a list of dictionaries, each containing form details (action, method, inputs).
    """
    try:
        print("Scanning for forms on the webpage...")
        response = requests.get(url, timeout=10)
        response.raise_for_status()  # Raise an error for bad status codes
        soup = BeautifulSoup(response.text, 'html.parser')
        forms = []
        for form in soup.find_all('form'):
            form_details = {
                'action': form.get('action', url),  # Default to current URL if no action
                'method': form.get('method', 'get').lower(),
                'inputs': []
            }
            for input_tag in form.find_all('input'):
                input_type = input_tag.get('type', 'text')
                input_name = input_tag.get('name')
                if input_name and input_type in ['text', 'password', 'email', 'search']:  # Focus on injectable fields
                    form_details['inputs'].append({'name': input_name, 'type': input_type})
            if form_details['inputs']:  # Only include forms with inputs
                forms.append(form_details)
        print(f"Found {len(forms)} forms with input fields.")
        return forms
    except requests.RequestException as e:
        print(f"Error fetching the webpage: {e}")
        return []

# Function to test for SQL Injection
def test_sqli(url, forms):
    """
    Tests each form for SQL Injection by injecting common payloads into input fields.
    Checks for signs of injection in the response (e.g., database errors).
    Returns a list of results.
    """
    print("Testing for SQL Injection (SQLi)...")
    sqli_payloads = ["' OR '1'='1", "' OR '1'='1' --", "' OR 1=1 --"]
    results = []
    for form in forms:
        for input_field in form['inputs']:
            for payload in sqli_payloads:
                data = {inp['name']: payload for inp in form['inputs']}  # Inject payload into all inputs
                try:
                    if form['method'] == 'post':
                        response = requests.post(form['action'], data=data, timeout=10)
                    else:
                        response = requests.get(form['action'], params=data, timeout=10)
                    # Check for common SQL error indicators
                    if any(error in response.text.lower() for error in ['sql syntax', 'mysql', 'sqlite', 'oracle error']):
                        results.append(f"SQLi Detected in form at {form['action']} with input {input_field['name']}")
                        break  # Stop testing this form if detected
                except requests.RequestException:
                    continue  # Skip on error
            else:
                continue  # No detection for this input
            break  # Move to next form
        else:
            results.append(f"No SQLi Detected in form at {form['action']}")
    return results

# Function to test for Cross-Site Scripting (XSS)
def test_xss(url, forms):
    """
    Tests each form for XSS by injecting script payloads into input fields.
    Checks if the payload is reflected in the response without escaping.
    Returns a list of results.
    """
    print("Testing for Cross-Site Scripting (XSS)...")
    xss_payloads = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"]
    results = []
    for form in forms:
        for input_field in form['inputs']:
            for payload in xss_payloads:
                data = {inp['name']: payload for inp in form['inputs']}  # Inject payload into all inputs
                try:
                    if form['method'] == 'post':
                        response = requests.post(form['action'], data=data, timeout=10)
                    else:
                        response = requests.get(form['action'], params=data, timeout=10)
                    # Check if payload is reflected in the response
                    if payload in response.text:
                        results.append(f"XSS Detected in form at {form['action']} with input {input_field['name']}")
                        break  # Stop testing this form if detected
                except requests.RequestException:
                    continue  # Skip on error
            else:
                continue  # No detection for this input
            break  # Move to next form
        else:
            results.append(f"No XSS Detected in form at {form['action']}")
    return results

# Main function to run the scanner
def main():
    """
    Orchestrates the scanning process: gets URL, extracts forms, tests for vulnerabilities, and prints results.
    """
    print("Welcome to the Web Application Vulnerability Scanner!")
    print("Remember: Only scan websites you have permission to test.\n")
    
    target_url = get_target_url()
    forms = extract_forms(target_url)
    
    if not forms:
        print("No forms found to test. Exiting.")
        return
    
    sqli_results = test_sqli(target_url, forms)
    xss_results = test_xss(target_url, forms)
    
    print("\n--- Scan Results ---")
    print("SQL Injection Results:")
    for result in sqli_results:
        print(f"  - {result}")
    
    print("\nCross-Site Scripting Results:")
    for result in xss_results:
        print(f"  - {result}")
    
    print("\nScan complete. Note: This is a basic scanner and may produce false positives/negatives.")

if __name__ == "__main__":
    main()