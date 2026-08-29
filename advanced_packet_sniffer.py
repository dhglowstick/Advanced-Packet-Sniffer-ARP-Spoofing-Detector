from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP
from datetime import datetime
import csv
import os


# ============================================================
# FILE NAMES
# ============================================================

PACKET_LOG = "packet_log.csv"
ARP_DEVICE_LOG = "arp_devices.csv"
ARP_ALERT_LOG = "arp_alerts.log"


# ============================================================
# DATA STORAGE
# ============================================================

# Stores the current IP-to-MAC mappings
ip_mac_table = {}

# Counts captured IP packets
packet_count = 0

# Counts possible ARP spoofing events
arp_alert_count = 0


# ============================================================
# CREATE PACKET CSV
# ============================================================

if not os.path.exists(PACKET_LOG):

    with open(PACKET_LOG, "w", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            "Time",
            "Source IP",
            "Destination IP",
            "Protocol",
            "Source Port",
            "Destination Port",
            "Packet Size"
        ])


# ============================================================
# CREATE ARP DEVICE CSV
# ============================================================

if not os.path.exists(ARP_DEVICE_LOG):

    with open(ARP_DEVICE_LOG, "w", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            "Time",
            "IP Address",
            "MAC Address"
        ])


# ============================================================
# PACKET PROCESSING FUNCTION
# ============================================================

def process_packet(packet):

    global packet_count
    global arp_alert_count


    # ========================================================
    # PART 1 — ARP MONITORING
    # ========================================================

    if ARP in packet:

        ip_address = packet[ARP].psrc
        mac_address = packet[ARP].hwsrc

        # Make sure the ARP packet contains an IP address
        if ip_address:

            current_time = datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )


            # ------------------------------------------------
            # IP HAS BEEN SEEN BEFORE
            # ------------------------------------------------

            if ip_address in ip_mac_table:

                previous_mac = ip_mac_table[ip_address]


                # Check for MAC address change
                if previous_mac.lower() != mac_address.lower():

                    arp_alert_count += 1

                    print("\n" + "!" * 75)
                    print("WARNING: POSSIBLE ARP SPOOFING DETECTED!")
                    print("!" * 75)

                    print(f"Time        : {current_time}")
                    print(f"IP Address : {ip_address}")
                    print(f"Old MAC    : {previous_mac}")
                    print(f"New MAC    : {mac_address}")

                    print("!" * 75)


                    # Save alert to log file
                    with open(ARP_ALERT_LOG, "a") as file:

                        file.write(
                            f"{current_time} | "
                            f"IP: {ip_address} | "
                            f"Old MAC: {previous_mac} | "
                            f"New MAC: {mac_address}\n"
                        )


                    # Update the mapping
                    ip_mac_table[ip_address] = mac_address


            # ------------------------------------------------
            # FIRST TIME SEEING THIS IP
            # ------------------------------------------------

            else:

                ip_mac_table[ip_address] = mac_address

                print(
                    f"[ARP DEVICE] "
                    f"IP: {ip_address} | "
                    f"MAC: {mac_address}"
                )


                # Save device information
                with open(ARP_DEVICE_LOG, "a", newline="") as file:

                    writer = csv.writer(file)

                    writer.writerow([
                        current_time,
                        ip_address,
                        mac_address
                    ])


    # ========================================================
    # PART 2 — NORMAL IP PACKET ANALYSIS
    # ========================================================

    if IP in packet:

        packet_count += 1

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        packet_size = len(packet)

        source_port = "-"
        destination_port = "-"


        # ----------------------------------------------------
        # TCP
        # ----------------------------------------------------

        if TCP in packet:

            protocol = "TCP"

            source_port = packet[TCP].sport
            destination_port = packet[TCP].dport


        # ----------------------------------------------------
        # UDP
        # ----------------------------------------------------

        elif UDP in packet:

            protocol = "UDP"

            source_port = packet[UDP].sport
            destination_port = packet[UDP].dport


        # ----------------------------------------------------
        # ICMP
        # ----------------------------------------------------

        elif ICMP in packet:

            protocol = "ICMP"


        # ----------------------------------------------------
        # OTHER
        # ----------------------------------------------------

        else:

            protocol = "Other"


        # Current time
        current_time = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )


        # ----------------------------------------------------
        # DISPLAY PACKET
        # ----------------------------------------------------

        print(
            f"{current_time} | "
            f"{source_ip:<15} -> "
            f"{destination_ip:<15} | "
            f"{protocol:<5} | "
            f"{str(source_port):<6} -> "
            f"{str(destination_port):<6} | "
            f"{packet_size} bytes"
        )


        # ----------------------------------------------------
        # SAVE PACKET TO CSV
        # ----------------------------------------------------

        with open(PACKET_LOG, "a", newline="") as file:

            writer = csv.writer(file)

            writer.writerow([
                current_time,
                source_ip,
                destination_ip,
                protocol,
                source_port,
                destination_port,
                packet_size
            ])


# ============================================================
# PROGRAM START
# ============================================================

print("=" * 100)

print(
    "          ADVANCED PACKET SNIFFER + ARP SPOOFING DETECTOR"
)

print("=" * 100)

print("Status          : MONITORING")
print("Packet Logging  : ENABLED")
print("ARP Monitoring  : ENABLED")
print("ARP Detection   : ENABLED")

print("Press Ctrl+C to stop.\n")

print("-" * 100)

print(
    "TIME                 | SOURCE IP       -> DESTINATION IP  | "
    "PROTO | PORTS          | SIZE"
)

print("-" * 100)


# ============================================================
# START PACKET CAPTURE
# ============================================================

try:

    sniff(prn=process_packet)


except KeyboardInterrupt:

    print("\n\n" + "=" * 100)

    print("                    MONITORING STOPPED")

    print("=" * 100)

    print(f"Total IP packets captured : {packet_count}")

    print(
        f"IP-MAC mappings discovered: "
        f"{len(ip_mac_table)}"
    )

    print(
        f"Possible ARP alerts       : "
        f"{arp_alert_count}"
    )

    print("\nFiles created/updated:")

    print(f"  - {PACKET_LOG}")
    print(f"  - {ARP_DEVICE_LOG}")

    if os.path.exists(ARP_ALERT_LOG):

        print(f"  - {ARP_ALERT_LOG}")

    else:

        print(
            f"  - {ARP_ALERT_LOG} "
            "(created only when an alert occurs)"
        )

    print("=" * 100)