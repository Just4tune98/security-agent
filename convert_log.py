import sys
try:
    with open('verify_enterprise.txt', 'r', encoding='utf-16le', errors='replace') as f:
        content = f.read()
    with open('verify_output_utf8.txt', 'w', encoding='utf-8') as f:
        f.write(content)
    print("Conversion successful.")
except Exception as e:
    print(f"Error: {e}")
