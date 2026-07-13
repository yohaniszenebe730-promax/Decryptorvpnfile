# powered by VPNTREO SNIFFER IND TOOLS 🇮🇩
import base64
import json
import urllib.parse
import sys
import os
import re
from typing import List, Dict, Union

def decode_base64(data):
    """Decode base64 dengan handling padding"""
    try:
        # Remove any whitespace
        data = data.strip()
        # Add padding if necessary
        padding = 4 - len(data) % 4
        if padding != 4:
            data += '=' * padding
        decoded_bytes = base64.b64decode(data)
        return decoded_bytes.decode('utf-8')
    except Exception as e:
        print(f"Debug: Base64 decode failed for data: {data[:50]}...")
        return None

def parse_shadowsocks(ss_link):
    """Parse Shadowsocks link dengan handling yang lebih robust"""
    try:
        # Remove ss:// prefix
        encoded_data = ss_link.replace('ss://', '').strip()
        
        # Remove fragment (#... part)
        if '#' in encoded_data:
            encoded_data = encoded_data.split('#')[0]
        
        # Handle URL encoded format
        if '%' in encoded_data:
            encoded_data = urllib.parse.unquote(encoded_data)
        
        # Method 1: Standard format method:password@host:port
        if '@' in encoded_data:
            # Split into method:password and host:port
            method_password, server_port = encoded_data.split('@', 1)
            
            # Decode method:password part if needed
            if ':' not in method_password:
                # Might be base64 encoded
                decoded_mp = decode_base64(method_password)
                if decoded_mp and ':' in decoded_mp:
                    method, password = decoded_mp.split(':', 1)
                else:
                    raise ValueError("Format method:password tidak valid")
            else:
                method, password = method_password.split(':', 1)
            
            # Split host:port
            if ':' in server_port:
                host, port = server_port.split(':', 1)
            else:
                host = server_port
                port = "8388"  # Default port
            
        # Method 2: Base64 encoded format
        else:
            decoded_data = decode_base64(encoded_data)
            if not decoded_data:
                raise ValueError("Gagal decode base64")
            
            # Format: method:password@host:port or method:password:host:port
            if '@' in decoded_data:
                method_password, server_port = decoded_data.split('@', 1)
                method, password = method_password.split(':', 1)
                host, port = server_port.split(':', 1)
            else:
                # Format: method:password:host:port
                parts = decoded_data.split(':')
                if len(parts) >= 4:
                    method = parts[0]
                    password = parts[1]
                    host = parts[2]
                    port = parts[3]
                    # Handle case where host might have : in IPv6
                    if ':' in host and ']' not in host:
                        # IPv6 address
                        host = ':'.join(parts[2:-1])
                        port = parts[-1]
                else:
                    raise ValueError(f"Format tidak dikenali, parts: {parts}")
        
        # Clean up host (remove brackets for IPv6)
        host = host.replace('[', '').replace(']', '')
        
        # Validate port
        try:
            port = int(port)
        except ValueError:
            port = 8388  # Default port
        
        return {
            "method": method.strip(),
            "password": password.strip(),
            "add": host.strip(),
            "port": port,
            "net": "tcp"
        }
        
    except Exception as e:
        raise ValueError(f"Gagal parse Shadowsocks: {e}")

def parse_vmess(vmess_link):
    """Parse VMESS link"""
    try:
        encoded_data = vmess_link.replace('vmess://', '').strip()
        decoded_data = decode_base64(encoded_data)
        if not decoded_data:
            raise ValueError("Gagal decode base64")
        return json.loads(decoded_data)
    except Exception as e:
        raise ValueError(f"Gagal parse VMESS: {e}")

def parse_vless(vless_link):
    """Parse VLESS link"""
    try:
        parsed = urllib.parse.urlparse(vless_link)
        config = {
            "add": parsed.hostname,
            "port": parsed.port,
            "id": parsed.username,
            "net": "tcp",
            "type": "none",
            "host": "",
            "path": "",
            "tls": ""
        }
        
        # Parse query parameters
        query_params = urllib.parse.parse_qs(parsed.query)
        for key, value in query_params.items():
            if key in ["type", "headerType"]:
                config["net"] = value[0]
            elif key == "host":
                config["host"] = value[0]
            elif key == "path":
                config["path"] = value[0]
            elif key == "security":
                config["tls"] = value[0]
        
        return config
    except Exception as e:
        raise ValueError(f"Gagal parse VLESS: {e}")

def parse_trojan(trojan_link):
    """Parse Trojan link"""
    try:
        parsed = urllib.parse.urlparse(trojan_link)
        config = {
            "add": parsed.hostname,
            "port": parsed.port,
            "password": parsed.username,
            "net": "tcp",
            "type": "none",
            "host": "",
            "path": "",
            "tls": "tls"
        }
        
        # Parse query parameters
        query_params = urllib.parse.parse_qs(parsed.query)
        for key, value in query_params.items():
            if key in ["type", "headerType"]:
                config["net"] = value[0]
            elif key == "host":
                config["host"] = value[0]
            elif key == "path":
                config["path"] = value[0]
        
        return config
    except Exception as e:
        raise ValueError(f"Gagal parse Trojan: {e}")

def parse_protocol(link: str) -> str:
    """Deteksi jenis protocol dari link"""
    if link.startswith('vmess://'):
        return 'vmess'
    elif link.startswith('vless://'):
        return 'vless' 
    elif link.startswith('trojan://'):
        return 'trojan'
    elif link.startswith('ss://'):
        return 'shadowsocks'
    else:
        return 'unknown'

def convert_to_v2ray(link):
    """Convert berbagai jenis link ke konfigurasi V2Ray"""
    protocol = parse_protocol(link)
    
    if protocol == 'vmess':
        return convert_vmess(link)
    elif protocol == 'vless':
        return convert_vless(link)
    elif protocol == 'trojan':
        return convert_trojan(link)
    elif protocol == 'shadowsocks':
        return convert_shadowsocks(link)
    else:
        raise ValueError("Protocol tidak didukung")

def convert_vmess(vmess_link):
    """Convert VMESS ke V2Ray JSON"""
    vmess_config = parse_vmess(vmess_link)
    
    return {
        "inbounds": [],
        "outbounds": [
            {
                "mux": {"enabled": False},
                "protocol": "vmess",
                "settings": {
                    "vnext": [
                        {
                            "address": vmess_config["add"],
                            "port": vmess_config["port"],
                            "users": [
                                {
                                    "alterId": vmess_config.get("aid", 0),
                                    "id": vmess_config["id"],
                                    "level": 8,
                                    "security": "auto"
                                }
                            ]
                        }
                    ]
                },
                "streamSettings": {
                    "network": vmess_config.get("net", "tcp"),
                    "security": vmess_config.get("tls", ""),
                    "tlsSettings": {
                        "allowInsecure": True,
                        "serverName": vmess_config.get("host", vmess_config["add"])
                    } if vmess_config.get("tls") else {},
                    "wsSettings": {
                        "headers": {
                            "Host": vmess_config.get("host", "")
                        },
                        "path": vmess_config.get("path", "")
                    } if vmess_config.get("net") == "ws" else {}
                },
                "tag": "VMESS"
            }
        ],
        "policy": {
            "levels": {
                "8": {
                    "connIdle": 300,
                    "downlinkOnly": 1,
                    "handshake": 4,
                    "uplinkOnly": 1
                }
            }
        }
    }

def convert_vless(vless_link):
    """Convert VLESS ke V2Ray JSON"""
    vless_config = parse_vless(vless_link)
    
    return {
        "inbounds": [],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": vless_config["add"],
                            "port": vless_config["port"],
                            "users": [
                                {
                                    "id": vless_config["id"],
                                    "level": 8,
                                    "encryption": "none"
                                }
                            ]
                        }
                    ]
                },
                "streamSettings": {
                    "network": vless_config["net"],
                    "security": vless_config["tls"],
                    "tlsSettings": {
                        "allowInsecure": True,
                        "serverName": vless_config["host"] or vless_config["add"]
                    } if vless_config["tls"] else {},
                    "wsSettings": {
                        "headers": {
                            "Host": vless_config["host"]
                        },
                        "path": vless_config["path"]
                    } if vless_config["net"] == "ws" else {}
                },
                "tag": "VLESS"
            }
        ],
        "policy": {
            "levels": {
                "8": {
                    "connIdle": 300,
                    "downlinkOnly": 1,
                    "handshake": 4,
                    "uplinkOnly": 1
                }
            }
        }
    }

def convert_trojan(trojan_link):
    """Convert Trojan ke V2Ray JSON"""
    trojan_config = parse_trojan(trojan_link)
    
    return {
        "inbounds": [],
        "outbounds": [
            {
                "protocol": "trojan",
                "settings": {
                    "servers": [
                        {
                            "address": trojan_config["add"],
                            "port": trojan_config["port"],
                            "password": trojan_config["password"],
                            "level": 8
                        }
                    ]
                },
                "streamSettings": {
                    "network": trojan_config["net"],
                    "security": "tls",
                    "tlsSettings": {
                        "allowInsecure": True,
                        "serverName": trojan_config["host"] or trojan_config["add"]
                    },
                    "wsSettings": {
                        "headers": {
                            "Host": trojan_config["host"]
                        },
                        "path": trojan_config["path"]
                    } if trojan_config["net"] == "ws" else {}
                },
                "tag": "TROJAN"
            }
        ],
        "policy": {
            "levels": {
                "8": {
                    "connIdle": 300,
                    "downlinkOnly": 1,
                    "handshake": 4,
                    "uplinkOnly": 1
                }
            }
        }
    }

def convert_shadowsocks(ss_link):
    """Convert Shadowsocks ke V2Ray JSON"""
    ss_config = parse_shadowsocks(ss_link)
    
    return {
        "inbounds": [],
        "outbounds": [
            {
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [
                        {
                            "address": ss_config["add"],
                            "port": ss_config["port"],
                            "method": ss_config["method"],
                            "password": ss_config["password"],
                            "level": 8
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp"
                },
                "tag": "SHADOWSOCKS"
            }
        ],
        "policy": {
            "levels": {
                "8": {
                    "connIdle": 300,
                    "downlinkOnly": 1,
                    "handshake": 4,
                    "uplinkOnly": 1
                }
            }
        }
    }

def vmess_to_vless(vmess_config):
    """Convert VMESS config ke VLESS"""
    return {
        "inbounds": [],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": vmess_config["add"],
                            "port": vmess_config["port"],
                            "users": [
                                {
                                    "id": vmess_config["id"],
                                    "level": 8,
                                    "encryption": "none"
                                }
                            ]
                        }
                    ]
                },
                "streamSettings": {
                    "network": vmess_config.get("net", "tcp"),
                    "security": vmess_config.get("tls", ""),
                    "tlsSettings": {
                        "allowInsecure": True,
                        "serverName": vmess_config.get("host", vmess_config["add"])
                    } if vmess_config.get("tls") else {},
                    "wsSettings": {
                        "headers": {
                            "Host": vmess_config.get("host", "")
                        },
                        "path": vmess_config.get("path", "")
                    } if vmess_config.get("net") == "ws" else {}
                },
                "tag": "VLESS-CONVERTED"
            }
        ],
        "policy": {
            "levels": {
                "8": {
                    "connIdle": 300,
                    "downlinkOnly": 1,
                    "handshake": 4,
                    "uplinkOnly": 1
                }
            }
        }
    }

def vless_to_vmess(vless_config):
    """Convert VLESS config ke VMESS"""
    return {
        "inbounds": [],
        "outbounds": [
            {
                "mux": {"enabled": False},
                "protocol": "vmess", 
                "settings": {
                    "vnext": [
                        {
                            "address": vless_config["add"],
                            "port": vless_config["port"],
                            "users": [
                                {
                                    "id": vless_config["id"],
                                    "alterId": 0,
                                    "level": 8,
                                    "security": "auto"
                                }
                            ]
                        }
                    ]
                },
                "streamSettings": {
                    "network": vless_config.get("net", "tcp"),
                    "security": vless_config.get("tls", ""),
                    "tlsSettings": {
                        "allowInsecure": True,
                        "serverName": vless_config.get("host", vless_config["add"])
                    } if vless_config.get("tls") else {},
                    "wsSettings": {
                        "headers": {
                            "Host": vless_config.get("host", "")
                        },
                        "path": vless_config.get("path", "")
                    } if vless_config.get("net") == "ws" else {}
                },
                "tag": "VMESS-CONVERTED"
            }
        ],
        "policy": {
            "levels": {
                "8": {
                    "connIdle": 300,
                    "downlinkOnly": 1,
                    "handshake": 4,
                    "uplinkOnly": 1
                }
            }
        }
    }

def convert_link(link: str, target_protocol: str = None) -> Dict:
    """Convert single link dengan opsi konversi protocol"""
    source_protocol = parse_protocol(link)
    
    if source_protocol == 'vmess' and target_protocol == 'vless':
        vmess_config = parse_vmess(link)
        return vmess_to_vless(vmess_config)
    elif source_protocol == 'vless' and target_protocol == 'vmess':
        vless_config = parse_vless(link)
        return vless_to_vmess(vless_config)
    
    # Return konfigurasi asli jika tidak ada konversi
    return convert_to_v2ray(link)

def multi_link_conversion(links: List[str], target_protocol: str = None) -> List[Dict]:
    """Convert multiple links sekaligus"""
    results = []
    
    for i, link in enumerate(links):
        try:
            config = convert_link(link, target_protocol)
            results.append({
                'index': i + 1,
                'original_link': link[:50] + "..." if len(link) > 50 else link,
                'protocol': parse_protocol(link),
                'converted_config': config,
                'status': 'success'
            })
        except Exception as e:
            results.append({
                'index': i + 1,
                'original_link': link[:50] + "..." if len(link) > 50 else link,
                'protocol': parse_protocol(link),
                'error': str(e),
                'status': 'failed'
            })
    
    return results

# =============================
# FITUR IMPORT FROM FILE
# =============================

def import_from_txt(file_path: str) -> List[str]:
    """Import links dari file TXT"""
    links = []
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):  # Skip empty lines dan comments
                    # Cek jika line mengandung link yang valid
                    if any(proto in line for proto in ['vmess://', 'vless://', 'trojan://', 'ss://']):
                        links.append(line)
        return links
    except Exception as e:
        raise ValueError(f"Gagal membaca file TXT: {e}")

def import_from_json(file_path: str) -> List[str]:
    """Import links dari file JSON"""
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        links = []
        # Support berbagai format JSON
        if isinstance(data, list):
            for item in data:
                if isinstance(item, str):
                    links.append(item)
                elif isinstance(item, dict) and 'link' in item:
                    links.append(item['link'])
                elif isinstance(item, dict) and 'server' in item:
                    # Format konfigurasi existing
                    pass
        elif isinstance(data, dict) and 'links' in data:
            links = data['links']
        elif isinstance(data, dict) and 'outbounds' in data:
            # Extract dari konfigurasi V2Ray existing
            for outbound in data['outbounds']:
                if 'settings' in outbound:
                    links.extend(extract_links_from_outbound(outbound))
        
        return [link for link in links if link and any(proto in link for proto in ['vmess://', 'vless://', 'trojan://', 'ss://'])]
    
    except Exception as e:
        raise ValueError(f"Gagal membaca file JSON: {e}")

def extract_links_from_outbound(outbound: Dict) -> List[str]:
    """Extract links dari outbound configuration"""
    links = []
    try:
        if outbound['protocol'] == 'vmess' and 'vnext' in outbound['settings']:
            for server in outbound['settings']['vnext']:
                config = {
                    "v": "2",
                    "ps": outbound.get('tag', ''),
                    "add": server['address'],
                    "port": server['port'],
                    "id": server['users'][0]['id'],
                    "aid": server['users'][0].get('alterId', 0),
                    "net": outbound['streamSettings'].get('network', 'tcp'),
                    "type": "none",
                    "host": "",
                    "path": "",
                    "tls": outbound['streamSettings'].get('security', '')
                }
                
                # Extract WS settings
                if config['net'] == 'ws' and 'wsSettings' in outbound['streamSettings']:
                    config['host'] = outbound['streamSettings']['wsSettings'].get('headers', {}).get('Host', '')
                    config['path'] = outbound['streamSettings']['wsSettings'].get('path', '')
                
                vmess_json = json.dumps(config, separators=(',', ':'))
                vmess_base64 = base64.b64encode(vmess_json.encode()).decode()
                links.append(f"vmess://{vmess_base64}")
                
    except Exception:
        pass
    
    return links

def import_from_file(file_path: str) -> List[str]:
    """Auto-detect file type dan import links"""
    if not os.path.exists(file_path):
        raise ValueError(f"File tidak ditemukan: {file_path}")
    
    ext = os.path.splitext(file_path)[1].lower()
    
    if ext == '.txt':
        return import_from_txt(file_path)
    elif ext == '.json':
        return import_from_json(file_path)
    else:
        # Coba deteksi format
        try:
            return import_from_json(file_path)
        except:
            return import_from_txt(file_path)

def batch_convert_from_file():
    """Batch convert dari file"""
    print("\n--- BATCH CONVERT FROM FILE ---")
    print("Format file yang didukung:")
    print("📄 .txt - Satu link per baris")
    print("📄 .json - Array links atau konfigurasi V2Ray")
    print()
    
    file_path = input("Masukkan path file: ").strip()
    
    if not file_path:
        print("❌ Path file tidak boleh kosong!")
        return
    
    try:
        # Import links dari file
        links = import_from_file(file_path)
        
        if not links:
            print("❌ Tidak ada link yang ditemukan dalam file!")
            return
        
        print(f"📁 File: {file_path}")
        print(f"🔗 {len(links)} link ditemukan")
        
        # Tampilkan opsi konversi
        print("\nPilih tipe konversi:")
        print("1. Convert ke V2Ray JSON (default)")
        print("2. Convert VMESS → VLESS")
        print("3. Convert VLESS → VMESS")
        
        choice = input("Pilihan (1-3): ").strip() or "1"
        
        target_protocol = None
        if choice == "2":
            target_protocol = 'vless'
        elif choice == "3":
            target_protocol = 'vmess'
        
        # Proses konversi
        print(f"\n🔄 Memproses {len(links)} links...")
        results = multi_link_conversion(links, target_protocol)
        
        # Tampilkan hasil
        success_count = 0
        failed_links = []
        
        print("\n" + "=" * 60)
        print("HASIL KONVERSI BATCH")
        print("=" * 60)
        
        for result in results:
            if result['status'] == 'success':
                print(f"✅ {result['index']:2d}. {result['protocol']:12} - Berhasil")
                success_count += 1
            else:
                print(f"❌ {result['index']:2d}. {result['protocol']:12} - Gagal: {result['error']}")
                failed_links.append(result)
        
        print("=" * 60)
        print(f"📊 Total: {success_count} berhasil, {len(failed_links)} gagal")
        
        # Simpan hasil yang berhasil
        if success_count > 0:
            output_file = "v2ray_batch_output.json"
            successful_configs = []
            
            for result in results:
                if result['status'] == 'success':
                    successful_configs.append(result['converted_config'])
            
            # Jika hanya satu config, simpan sebagai single object
            if len(successful_configs) == 1:
                with open(output_file, 'w') as f:
                    json.dump(successful_configs[0], f, indent=2)
            else:
                # Multiple configs - gabungkan outbounds
                combined_config = {
                    "inbounds": [],
                    "outbounds": [config['outbounds'][0] for config in successful_configs],
                    "policy": successful_configs[0]['policy'] if successful_configs else {}
                }
                with open(output_file, 'w') as f:
                    json.dump(combined_config, f, indent=2)
            
            print(f"💾 Config berhasil disimpan sebagai: {output_file}")
        
        # Simpan log error jika ada
        if failed_links:
            error_log = "conversion_errors.log"
            with open(error_log, 'w') as f:
                f.write("LOG ERROR KONVERSI\n")
                f.write("=" * 50 + "\n")
                for error in failed_links:
                    f.write(f"Link: {error['original_link']}\n")
                    f.write(f"Error: {error['error']}\n")
                    f.write("-" * 30 + "\n")
            print(f"📝 Log error disimpan sebagai: {error_log}")
            
    except Exception as e:
        print(f"❌ Error: {e}")

def display_menu():
    """Tampilkan menu utama"""
    print("\n" + "=" * 60)
    print("           🚀 V2RAY CONFIGURATION CONVERTER")
    print("=" * 60)
    print("1. Convert Single Link")
    print("2. Convert Multiple Links (Manual Input)")
    print("3. Convert VMESS to VLESS")
    print("4. Convert VLESS to VMESS")
    print("5. 📁 Batch Convert dari File")
    print("6. Keluar")
    print("=" * 60)

def single_link_conversion():
    """Handle single link conversion"""
    print("\n--- SINGLE LINK CONVERSION ---")
    link = input("Masukkan link: ").strip()
    
    if not link:
        print("❌ Link tidak boleh kosong!")
        return
    
    try:
        config = convert_to_v2ray(link)
        protocol = parse_protocol(link)
        
        print(f"✅ {protocol.upper()} converted successfully!")
        print(json.dumps(config, indent=2))
        
        # Save to file
        filename = f"v2ray_{protocol}_config.json"
        with open(filename, 'w') as f:
            json.dump(config, f, indent=2)
        print(f"💾 Config disimpan sebagai: {filename}")
        
    except Exception as e:
        print(f"❌ Error: {e}")

def multiple_links_conversion():
    """Handle multiple links conversion"""
    print("\n--- MULTIPLE LINKS CONVERSION ---")
    print("Masukkan links (tekan Enter 2x untuk selesai):")
    
    links = []
    while True:
        link = input().strip()
        if link == "":
            if len(links) > 0:
                break
            else:
                print("Masukkan minimal 1 link!")
        else:
            links.append(link)
    
    if not links:
        print("❌ Tidak ada link yang dimasukkan!")
        return
    
    print(f"\n🔄 Memproses {len(links)} links...")
    results = multi_link_conversion(links)
    
    # Tampilkan hasil
    success_count = 0
    for result in results:
        if result['status'] == 'success':
            print(f"✅ {result['index']}. {result['protocol']}: Berhasil")
            success_count += 1
        else:
            print(f"❌ {result['index']}. {result['protocol']}: Gagal - {result['error']}")
    
    print(f"\n📊 Hasil: {success_count} berhasil, {len(links)-success_count} gagal")
    
    # Simpan config yang berhasil
    if success_count > 0:
        all_configs = {
            "inbounds": [],
            "outbounds": [r['converted_config']['outbounds'][0] for r in results if r['status'] == 'success'],
            "policy": results[0]['converted_config']['policy'] if success_count > 0 else {}
        }
        
        with open("v2ray_multiple_configs.json", 'w') as f:
            json.dump(all_configs, f, indent=2)
        print("💾 Semua config berhasil disimpan sebagai: v2ray_multiple_configs.json")

def protocol_conversion():
    """Handle protocol conversion"""
    print("\n--- PROTOCOL CONVERSION ---")
    print("1. VMESS → VLESS")
    print("2. VLESS → VMESS")
    
    choice = input("Pilih konversi (1-2): ").strip()
    
    if choice == "1":
        link = input("Masukkan VMESS link: ").strip()
        try:
            config = convert_link(link, 'vless')
            print("✅ VMESS → VLESS conversion successful!")
            print(json.dumps(config, indent=2))
            
            with open("v2ray_vless_converted.json", 'w') as f:
                json.dump(config, f, indent=2)
            print("💾 Config disimpan sebagai: v2ray_vless_converted.json")
            
        except Exception as e:
            print(f"❌ Error: {e}")
    
    elif choice == "2":
        link = input("Masukkan VLESS link: ").strip()
        try:
            config = convert_link(link, 'vmess')
            print("✅ VLESS → VMESS conversion successful!")
            print(json.dumps(config, indent=2))
            
            with open("v2ray_vmess_converted.json", 'w') as f:
                json.dump(config, f, indent=2)
            print("💾 Config disimpan sebagai: v2ray_vmess_converted.json")
            
        except Exception as e:
            print(f"❌ Error: {e}")
    
    else:
        print("❌ Pilihan tidak valid!")

def main():
    """Main function dengan menu interaktif"""
    
    # Jika ada argument command line
    if len(sys.argv) > 1:
        link = sys.argv[1]
        try:
            config = convert_to_v2ray(link)
            protocol = parse_protocol(link)
            print(f"✅ {protocol.upper()} converted successfully!")
            print(json.dumps(config, indent=2))
        except Exception as e:
            print(f"❌ Error: {e}")
        return
    
    # Mode interaktif
    while True:
        display_menu()
        choice = input("Pilih menu (1-6): ").strip()
        
        if choice == "1":
            single_link_conversion()
        elif choice == "2":
            multiple_links_conversion()
        elif choice == "3":
            protocol_conversion()
        elif choice == "4":
            protocol_conversion()  # Sama dengan pilihan 3
        elif choice == "5":
            batch_convert_from_file()
        elif choice == "6":
            print("👋 Terima kasih telah menggunakan V2Ray Converter!")
            break
        else:
            print("❌ Pilihan tidak valid!")
        
        input("\nTekan Enter untuk melanjutkan...")

if __name__ == "__main__":
    main()