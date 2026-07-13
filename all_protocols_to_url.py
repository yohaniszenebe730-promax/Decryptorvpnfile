import base64
import json
import re
import pyperclip  # For clipboard functionality
import os
from tkinter import filedialog
import tkinter as tk
from urllib.parse import quote, urlencode

def vmess_base64_encode(data):
    """Encode string to base64"""
    return base64.b64encode(data.encode('utf-8')).decode('utf-8')

def detect_protocol(json_str):
    """Detect the protocol type from JSON string"""
    if re.search(r'"protocol"\s*:\s*"vmess"', json_str, re.IGNORECASE):
        return "vmess"
    elif re.search(r'"protocol"\s*:\s*"vless"', json_str, re.IGNORECASE):
        return "vless"
    elif re.search(r'"protocol"\s*:\s*"trojan"', json_str, re.IGNORECASE):
        return "trojan"
    elif re.search(r'"protocol"\s*:\s*"shadowsocks"', json_str, re.IGNORECASE):
        return "shadowsocks"
    elif re.search(r'"method"\s*:\s*"', json_str):  # Shadowsocks indicator
        return "shadowsocks"
    elif re.search(r'"password"\s*:\s*"', json_str) and not re.search(r'"id"\s*:\s*"', json_str):
        return "trojan"
    elif re.search(r'"id"\s*:\s*"[a-f0-9-]{36}"', json_str):  # UUID format
        return "vless" if re.search(r'"encryption"\s*:\s*"none"', json_str) else "vmess"
    else:
        return "vmess"  # Default fallback

def json_to_vmess_url(json_str):
    """Convert VMess JSON configuration to VMess URL"""
    if not json_str or json_str.strip() == "":
        return None, "Error: Empty JSON input"
    
    def get_field(pattern, fallback=""):
        """Extract field from JSON string using regex"""
        match = re.search(pattern, json_str)
        return match.group(1) if match else fallback
    
    # Extract fields from JSON string
    id_field = get_field(r'"id"\s*:\s*"([^"]+)"', "")
    address = get_field(r'"address"\s*:\s*"([^"]+)"', "")
    port_str = get_field(r'"port"\s*:\s*(\d+)', "443")
    port = int(port_str) if port_str else 443
    security = get_field(r'"security"\s*:\s*"([^"]+)"', "auto")
    alter_id_str = get_field(r'"alterId"\s*:\s*(\d+)', "0")
    alter_id = int(alter_id_str) if alter_id_str else 0
    network = get_field(r'"network"\s*:\s*"([^"]+)"', "tcp")
    host = get_field(r'"Host"\s*:\s*"([^"]+)"', "")
    path = get_field(r'"path"\s*:\s*"([^"]+)"', "/")
    sni = get_field(r'"serverName"\s*:\s*"([^"]+)"', "")
    tag = get_field(r'"tag"\s*:\s*"([^"]+)"', "VMESS")
    
    # Validate required fields
    if not id_field or not address:
        return None, "Error: Missing required fields (id or address)"
    
    # Determine TLS setting
    tls = "tls" if re.search(r'"security"\s*:\s*"tls"', json_str) else "none"
    
    # Create VMess configuration
    vmess_config = {
        "v": "2",
        "ps": tag,
        "add": address,
        "port": port,
        "id": id_field,
        "aid": alter_id,
        "scy": security,
        "net": network,
        "type": "none",
        "host": host,
        "path": path,
        "tls": tls,
        "sni": sni
    }
    
    # Convert to JSON string and encode to base64
    json_config = json.dumps(vmess_config, separators=(',', ':'))
    encoded_config = vmess_base64_encode(json_config)
    
    return f"vmess://{encoded_config}", None

def json_to_vless_url(json_str):
    """Convert VLESS JSON configuration to VLESS URL"""
    if not json_str or json_str.strip() == "":
        return None, "Error: Empty JSON input"
    
    def get_field(pattern, fallback=""):
        match = re.search(pattern, json_str)
        return match.group(1) if match else fallback
    
    # Extract fields
    uuid = get_field(r'"id"\s*:\s*"([^"]+)"', "")
    address = get_field(r'"address"\s*:\s*"([^"]+)"', "")
    port_str = get_field(r'"port"\s*:\s*(\d+)', "443")
    port = int(port_str) if port_str else 443
    encryption = get_field(r'"encryption"\s*:\s*"([^"]+)"', "none")
    network = get_field(r'"network"\s*:\s*"([^"]+)"', "tcp")
    security = get_field(r'"security"\s*:\s*"([^"]+)"', "")
    host = get_field(r'"Host"\s*:\s*"([^"]+)"', "")
    path = get_field(r'"path"\s*:\s*"([^"]+)"', "/")
    sni = get_field(r'"serverName"\s*:\s*"([^"]+)"', "")
    tag = get_field(r'"tag"\s*:\s*"([^"]+)"', "VLESS")
    
    if not uuid or not address:
        return None, "Error: Missing required fields (id or address)"
    
    # Build query parameters
    params = {
        "encryption": encryption,
        "security": security if security else "none",
        "type": network,
    }
    
    if host:
        params["host"] = host
    if path and network in ["ws", "h2"]:
        params["path"] = path
    if sni and security == "tls":
        params["sni"] = sni
    
    # Remove empty parameters
    params = {k: v for k, v in params.items() if v}
    
    query_string = urlencode(params)
    url = f"vless://{uuid}@{address}:{port}?{query_string}#{quote(tag)}"
    
    return url, None

def json_to_trojan_url(json_str):
    """Convert Trojan JSON configuration to Trojan URL"""
    if not json_str or json_str.strip() == "":
        return None, "Error: Empty JSON input"
    
    def get_field(pattern, fallback=""):
        match = re.search(pattern, json_str)
        return match.group(1) if match else fallback
    
    # Extract fields
    password = get_field(r'"password"\s*:\s*"([^"]+)"', "")
    address = get_field(r'"address"\s*:\s*"([^"]+)"', "")
    port_str = get_field(r'"port"\s*:\s*(\d+)', "443")
    port = int(port_str) if port_str else 443
    sni = get_field(r'"serverName"\s*:\s*"([^"]+)"', address)
    allowInsecure = get_field(r'"allowInsecure"\s*:\s*(true|false)', "false")
    tag = get_field(r'"tag"\s*:\s*"([^"]+)"', "TROJAN")
    
    if not password or not address:
        return None, "Error: Missing required fields (password or address)"
    
    # Build query parameters
    params = {
        "allowInsecure": "1" if allowInsecure == "true" else "0",
        "sni": sni
    }
    
    # Remove empty parameters
    params = {k: v for k, v in params.items() if v}
    
    query_string = urlencode(params)
    url = f"trojan://{password}@{address}:{port}?{query_string}#{quote(tag)}"
    
    return url, None

def json_to_shadowsocks_url(json_str):
    """Convert Shadowsocks JSON configuration to Shadowsocks URL"""
    if not json_str or json_str.strip() == "":
        return None, "Error: Empty JSON input"
    
    def get_field(pattern, fallback=""):
        match = re.search(pattern, json_str)
        return match.group(1) if match else fallback
    
    # Extract fields
    method = get_field(r'"method"\s*:\s*"([^"]+)"', "aes-256-gcm")
    password = get_field(r'"password"\s*:\s*"([^"]+)"', "")
    address = get_field(r'"address"\s*:\s*"([^"]+)"', "")
    port_str = get_field(r'"port"\s*:\s*(\d+)', "8388")
    port = int(port_str) if port_str else 8388
    tag = get_field(r'"tag"\s*:\s*"([^"]+)"', "SHADOWSOCKS")
    
    if not password or not address:
        return None, "Error: Missing required fields (password or address)"
    
    # Create base64 encoded user info
    user_info = f"{method}:{password}"
    encoded_user_info = base64.b64encode(user_info.encode('utf-8')).decode('utf-8')
    
    url = f"ss://{encoded_user_info}@{address}:{port}#{quote(tag)}"
    
    return url, None

def json_to_proxy_url(json_str):
    """Convert JSON configuration to appropriate proxy URL based on protocol"""
    if not json_str or json_str.strip() == "":
        return None, "Error: Empty JSON input"
    
    protocol = detect_protocol(json_str)
    
    print(f"🔍 Detected protocol: {protocol.upper()}")
    
    if protocol == "vmess":
        return json_to_vmess_url(json_str)
    elif protocol == "vless":
        return json_to_vless_url(json_str)
    elif protocol == "trojan":
        return json_to_trojan_url(json_str)
    elif protocol == "shadowsocks":
        return json_to_shadowsocks_url(json_str)
    else:
        return None, f"Error: Unsupported protocol: {protocol}"

def read_file(file_path):
    """Read content from file"""
    try:
        with open(file_path, 'r', encoding='utf-8') as file:
            return file.read().strip()
    except FileNotFoundError:
        return None, f"File not found: {file_path}"
    except Exception as e:
        return None, f"Error reading file: {str(e)}"

def select_file():
    """Open file dialog to select JSON/TXT file"""
    root = tk.Tk()
    root.withdraw()  # Hide the main window
    
    file_path = filedialog.askopenfilename(
        title="Select JSON or TXT file",
        filetypes=[
            ("JSON files", "*.json"),
            ("Text files", "*.txt"),
            ("All files", "*.*")
        ]
    )
    
    root.destroy()
    return file_path

def get_multiline_input():
    """Get multiline input from terminal"""
    print("Enter proxy JSON config (press Enter twice when finished):")
    print("Tip: You can paste long text here, it will handle multiple lines")
    print("Supported protocols: VMess, VLESS, Trojan, Shadowsocks")
    print("-" * 60)
    
    lines = []
    empty_line_count = 0
    
    while True:
        try:
            line = input()
            if line.strip() == "":
                empty_line_count += 1
                if empty_line_count >= 2:  # Two consecutive empty lines
                    break
                lines.append(line)
            else:
                empty_line_count = 0
                lines.append(line)
        except KeyboardInterrupt:
            print("\nOperation cancelled.")
            return None
        except EOFError:
            break
    
    return '\n'.join(lines).strip()

def main():
    """Main function to handle user input and conversion"""
    print("Multi-Protocol Proxy URL Converter")
    print("=" * 50)
    print("Supported protocols: VMess, VLESS, Trojan, Shadowsocks")
    print("=" * 50)
    print("Choose input method:")
    print("1. Select file (JSON/TXT)")
    print("2. Paste text directly")
    print("3. Enter file path manually")
    print("-" * 50)
    
    choice = input("Enter your choice (1-3): ").strip()
    json_input = ""
    
    if choice == "1":
        # File selection using GUI
        print("Opening file dialog...")
        try:
            file_path = select_file()
        except Exception as e:
            print(f"Error opening file dialog: {e}")
            print("Falling back to manual file path entry...")
            file_path = input("Enter full path to JSON/TXT file: ").strip()
        
        if not file_path:
            print("No file selected.")
            return
        
        result = read_file(file_path)
        if isinstance(result, tuple):  # Error occurred
            print(f"Error: {result[1]}")
            return
        
        json_input = result
        print(f"✅ File loaded: {os.path.basename(file_path)}")
        
    elif choice == "2":
        # Direct text input (multiline support)
        json_input = get_multiline_input()
        
        if not json_input:
            print("No text entered.")
            return
            
    elif choice == "3":
        # Manual file path entry
        file_path = input("Enter full path to JSON/TXT file: ").strip()
        
        if not file_path:
            print("No path entered.")
            return
        
        # Remove quotes if user copied path with quotes
        file_path = file_path.strip('"\'')
        
        if not os.path.exists(file_path):
            print(f"File not found: {file_path}")
            return
        
        result = read_file(file_path)
        if isinstance(result, tuple):  # Error occurred
            print(f"Error: {result[1]}")
            return
        
        json_input = result
        print(f"✅ File loaded: {os.path.basename(file_path)}")
        
    else:
        print("Invalid choice. Please run the program again.")
        return
    
    if not json_input:
        print("No content to process.")
        return
    
    print(f"\n📄 Processing content ({len(json_input)} characters)...")
    
    # Convert JSON to proxy URL
    url, error = json_to_proxy_url(json_input)
    
    if not url:
        print(f"❌ {error}")
        return
    
    # Display and copy result
    print("\n" + "="*60)
    print("✅ Conversion successful!")
    print("="*60)
    print(f"Proxy URL:\n{url}")
    print("="*60)
    
    # Copy to clipboard
    try:
        pyperclip.copy(url)
        print("✅ URL copied to clipboard!")
    except Exception as e:
        print(f"⚠️  Could not copy to clipboard: {e}")
        print("You can manually copy the URL above.")
    
    # Save to file option
    save_choice = input("\nDo you want to save the URL to a file? (y/n): ").strip().lower()
    if save_choice in ['y', 'yes']:
        try:
            protocol = detect_protocol(json_input)
            output_file = f"{protocol}_url.txt"
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(url)
            print(f"✅ URL saved to: {output_file}")
        except Exception as e:
            print(f"❌ Error saving file: {e}")

if __name__ == "__main__":
    main()
