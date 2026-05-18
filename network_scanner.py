import os
import re
import subprocess
import platform
import sys
import time
from datetime import datetime

def get_network_prefix():
    """Automatically detect network prefix"""
    try:
        if platform.system() == "Windows":
            result = subprocess.check_output("ipconfig", text=True)
            match = re.search(r"IPv4 Address[ .]*: (\d+\.\d+\.\d+)\.\d+", result)
            if match:
                return match.group(1)
        else:  # Linux/Mac
            result = subprocess.check_output("ifconfig", text=True)
            match = re.search(r"inet (\d+\.\d+\.\d+)\.\d+", result)
            if match:
                return match.group(1)
        print("⚠️ Could not detect network. Using default 192.168.1")
        return "192.168.1"
    except Exception as e:
        print(f"⚠️ Error detecting network: {str(e)}")
        return "192.168.1"

def run_command(command):
    """Run system command and return output"""
    try:
        result = subprocess.run(command, capture_output=True, text=True, shell=True)
        return result.stdout
    except Exception as e:
        print(f"Command failed: {str(e)}")
        return ""

def get_valid_arp_table():
    """Get ARP table entries and filter valid devices"""
    arp_table = {}
    try:
        if platform.system() == "Windows":
            output = run_command("arp -a")
            matches = re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f-]+)", output, re.IGNORECASE)
            for ip, mac in matches:
                # Filter out invalid MACs and multicast IPs
                if mac != "ff-ff-ff-ff-ff-ff" and not ip.startswith(("224.", "239.", "255.")):
                    arp_table[ip] = mac.replace('-', ':')
        else:  # Linux/Mac
            output = run_command("arp -n")
            matches = re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+\w+\s+([0-9a-f:]+)", output)
            for ip, mac in matches:
                if mac != "ff:ff:ff:ff:ff:ff" and not ip.startswith(("224.", "239.", "255.")):
                    arp_table[ip] = mac
        return arp_table
    except Exception as e:
        print(f"Error getting ARP table: {str(e)}")
        return {}

def get_default_gateway():
    """Get actual default gateway"""
    try:
        if platform.system() == "Windows":
            output = run_command("ipconfig")
            match = re.search(r"Default Gateway[ .]*: (\d+\.\d+\.\d+\.\d+)", output)
            if match:
                return match.group(1)
        else:  # Linux/Mac
            output = run_command("ip route show default")
            match = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", output)
            if match:
                return match.group(1)
        return None
    except:
        return None

def get_device_type(mac):
    """Get device type from MAC prefix"""
    if not mac or mac == "Unknown":
        return "Unknown"
    
    mac = mac.replace(':', '').upper()[:6]
    vendors = {
        "203DB2": "Router (Arris)",
        "B4C9B9": "HP Device",
        "001C43": "Cisco Device",
        "001D7E": "Netgear Device",
        "001E40": "Belkin Device",
        "0021D1": "ASUSTek Device",
        "0022CF": "D-Link Device",
        "0023EB": "TP-Link Device",
        "0024A5": "Zyxel Device",
        "0026F2": "Microsoft Device",
        "0026CE": "Roku Streaming",
        "001B63": "Apple Device",
        "001E52": "Apple Device",
        "001F5B": "Apple Device",
        "002312": "Apple Device",
        "0023DF": "Apple Device",
        "002436": "Apple Device",
        "00254B": "Apple Device",
        "0026BB": "Apple Device",
        "003065": "Sony Device",
        "001FA7": "Samsung Device",
        "001D25": "Samsung Device",
        "00166C": "Samsung Device",
        "0013E8": "Intel Device",
        "0014A5": "LG Electronics",
        "0019D2": "Motorola Device",
        "001C62": "Amazon Device",
        "002272": "Google Device",
        "B827EB": "Raspberry Pi"
    }
    
    return vendors.get(mac, "Unknown Device")

def main():
    print("🔍 Network Scanner - Filtered Version")
    print("="*50)
    
    # Check admin privileges
    if platform.system() == "Windows":
        try:
            subprocess.check_output("net session >nul 2>&1", shell=True)
        except:
            print("❌ ERROR: Please run as Administrator!")
            return
    else:
        if os.geteuid() != 0:
            print("❌ ERROR: Please run with sudo!")
            return
    
    network_prefix = get_network_prefix()
    print(f"🔌 Using network: {network_prefix}.*")
    
    # Get ARP table
    arp_table = get_valid_arp_table()
    
    # Get default gateway
    gateway = get_default_gateway()
    if gateway:
        print(f"🔑 Default gateway: {gateway}")
        # Add gateway if missing
        if gateway not in arp_table:
            arp_table[gateway] = "Unknown"
    
    if not arp_table:
        print("❌ No devices found! Try these solutions:")
        print("1. Connect a device directly to your network")
        print("2. Check your network prefix (current: {})".format(network_prefix))
        print("3. Try: ping -n 1 192.168.100.1 (replace with your gateway)")
        return
    
    # Display results
    print("\n🏠 Active devices on network (filtered):")
    print("-" * 60)
    print(f"{'IP ADDRESS':<15} {'MAC ADDRESS':<20} {'DEVICE TYPE':<25}")
    print("-" * 60)
    
    for ip, mac in arp_table.items():
        device_type = get_device_type(mac)
        print(f"{ip:<15} {mac:<20} {device_type:<25}")
    
    print("-" * 60)
    print(f"Found {len(arp_table)} active devices")
    print("\n💡 Tip: For more detailed scanning, try: nmap -sn {}.0/24".format(network_prefix))

if __name__ == "__main__":
    main()