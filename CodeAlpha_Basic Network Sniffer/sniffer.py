from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

def analyze_packet(packet):
    """
    This callback function is executed for every packet captured by the sniffer.
    """
    # 1. Check if the packet has an IP layer
    if IP in packet:
        # Extract Source and Destination IP addresses
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        
        # 2. Determine the specific protocol being used
        protocol_name = "Other"
        if TCP in packet:
            protocol_name = "TCP"
        elif UDP in packet:
            protocol_name = "UDP"
        elif ICMP in packet:
            protocol_name = "ICMP"
            
        # 3. Print the Header Information
        print(f"\n[+] Packet Captured:")
        print(f"    Source IP      : {src_ip}")
        print(f"    Destination IP : {dst_ip}")
        print(f"    Protocol       : {protocol_name}")
        
        # 4. Check for and extract the Payload (Raw data)
        if packet.haslayer("Raw"):
            raw_data = packet["Raw"].load
            
            # Attempt to decode the payload as human-readable text
            try:
                # errors='ignore' will skip bytes that can't be decoded as UTF-8
                decoded_data = raw_data.decode('utf-8', errors='ignore')
                # Truncate to 100 characters to keep the terminal readable
                print(f"    Payload (Text) : {decoded_data[:100]}...") 
            except Exception:
                # If decoding fails completely, print raw bytes
                print(f"    Payload (Raw)  : {raw_data[:50]}...")

if __name__ == "__main__":
    print("Starting Basic Network Sniffer...")
    print("Waiting for network traffic... (Press Ctrl+C to stop)")
    print("-" * 50)
    
    try:
        # Start sniffing
        # prn: The function to call for each packet
        # store=False: Tells Scapy not to store packets in RAM (prevents memory crashes)
        sniff(prn=analyze_packet, store=False)
        
    except KeyboardInterrupt:
        print("\n[!] Sniffer stopped by user.")
    except PermissionError:
        print("\n[!] Error: Insufficient permissions to capture packets.")
        print("    Please run this script as Administrator (Windows) or with 'sudo' (Linux/macOS).")