import tkinter as tk
from tkinter import ttk, messagebox
from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP, ARP
from datetime import datetime
import csv
import os


# ============================================================
# FILES
# ============================================================

PACKET_LOG = "packet_log.csv"
ARP_DEVICE_LOG = "arp_devices.csv"
ARP_ALERT_LOG = "arp_alerts.log"


# ============================================================
# GLOBAL VARIABLES
# ============================================================

ip_mac_table = {}

packet_count = 0
arp_alert_count = 0

tcp_count = 0
udp_count = 0
icmp_count = 0
other_count = 0

monitoring = False
sniffer = None


# ============================================================
# CREATE LOG FILES IF THEY DON'T EXIST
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


if not os.path.exists(ARP_DEVICE_LOG):

    with open(ARP_DEVICE_LOG, "w", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            "Time",
            "IP Address",
            "MAC Address"
        ])


# ============================================================
# MAIN WINDOW
# ============================================================

window = tk.Tk()

window.title(
    "Advanced Packet Sniffer + ARP Spoofing Detector"
)

window.geometry(
    "1150x750"
)

window.minsize(
    950,
    600
)


# ============================================================
# TITLE
# ============================================================

title = tk.Label(
    window,
    text="ADVANCED PACKET SNIFFER + ARP SPOOFING DETECTOR",
    font=("Arial", 18, "bold")
)

title.pack(pady=15)


# ============================================================
# STATUS
# ============================================================

status_frame = tk.Frame(window)

status_frame.pack(
    fill="x",
    padx=20,
    pady=5
)


status_label = tk.Label(
    status_frame,
    text="● SYSTEM READY",
    font=("Arial", 12, "bold")
)

status_label.pack(
    side="left"
)


packet_label = tk.Label(
    status_frame,
    text="Packets Captured: 0",
    font=("Arial", 11)
)

packet_label.pack(
    side="right"
)


alert_label = tk.Label(
    status_frame,
    text="ARP Alerts: 0",
    font=("Arial", 11)
)

alert_label.pack(
    side="right",
    padx=30
)


# ============================================================
# PROTOCOL STATISTICS
# ============================================================

stats_frame = tk.LabelFrame(
    window,
    text="Protocol Statistics",
    font=("Arial", 11, "bold")
)

stats_frame.pack(
    fill="x",
    padx=20,
    pady=5
)


tcp_label = tk.Label(
    stats_frame,
    text="TCP: 0",
    font=("Arial", 10, "bold")
)

tcp_label.pack(
    side="left",
    padx=30,
    pady=8
)


udp_label = tk.Label(
    stats_frame,
    text="UDP: 0",
    font=("Arial", 10, "bold")
)

udp_label.pack(
    side="left",
    padx=30,
    pady=8
)


icmp_label = tk.Label(
    stats_frame,
    text="ICMP: 0",
    font=("Arial", 10, "bold")
)

icmp_label.pack(
    side="left",
    padx=30,
    pady=8
)


other_label = tk.Label(
    stats_frame,
    text="Other: 0",
    font=("Arial", 10, "bold")
)

other_label.pack(
    side="left",
    padx=30,
    pady=8
)


# ============================================================
# SECURITY ALERT PANEL
# ============================================================

alert_frame = tk.LabelFrame(
    window,
    text="Security Alerts",
    font=("Arial", 11, "bold")
)

alert_frame.pack(
    fill="x",
    padx=20,
    pady=5
)


alert_text = tk.Label(
    alert_frame,
    text="✓ No ARP spoofing alerts detected",
    font=("Arial", 11, "bold")
)

alert_text.pack(
    padx=10,
    pady=10
)


# ============================================================
# NETWORK TRAFFIC TABLE
# ============================================================

packet_frame = tk.LabelFrame(
    window,
    text="Network Traffic",
    font=("Arial", 11, "bold")
)

packet_frame.pack(
    fill="both",
    expand=True,
    padx=20,
    pady=10
)


packet_columns = (
    "time",
    "source",
    "destination",
    "protocol",
    "source_port",
    "destination_port",
    "size"
)


packet_table = ttk.Treeview(
    packet_frame,
    columns=packet_columns,
    show="headings"
)


packet_table.heading(
    "time",
    text="Time"
)

packet_table.heading(
    "source",
    text="Source IP"
)

packet_table.heading(
    "destination",
    text="Destination IP"
)

packet_table.heading(
    "protocol",
    text="Protocol"
)

packet_table.heading(
    "source_port",
    text="Source Port"
)

packet_table.heading(
    "destination_port",
    text="Destination Port"
)

packet_table.heading(
    "size",
    text="Size"
)


packet_table.column(
    "time",
    width=150
)

packet_table.column(
    "source",
    width=130
)

packet_table.column(
    "destination",
    width=140
)

packet_table.column(
    "protocol",
    width=80
)

packet_table.column(
    "source_port",
    width=100
)

packet_table.column(
    "destination_port",
    width=120
)

packet_table.column(
    "size",
    width=80
)


packet_table.pack(
    fill="both",
    expand=True,
    padx=5,
    pady=5
)


# ============================================================
# ARP DEVICE TABLE
# ============================================================

arp_frame = tk.LabelFrame(
    window,
    text="ARP Devices",
    font=("Arial", 11, "bold")
)

arp_frame.pack(
    fill="x",
    padx=20,
    pady=5
)


arp_columns = (
    "ip",
    "mac",
    "status"
)


arp_table = ttk.Treeview(
    arp_frame,
    columns=arp_columns,
    show="headings",
    height=5
)


arp_table.heading(
    "ip",
    text="IP Address"
)

arp_table.heading(
    "mac",
    text="MAC Address"
)

arp_table.heading(
    "status",
    text="Status"
)


arp_table.column(
    "ip",
    width=200
)

arp_table.column(
    "mac",
    width=250
)

arp_table.column(
    "status",
    width=200
)


arp_table.pack(
    fill="x",
    padx=5,
    pady=5
)


# ============================================================
# UPDATE PACKET TABLE
# ============================================================

def update_packet_table(
    time_value,
    source_ip,
    destination_ip,
    protocol,
    source_port,
    destination_port,
    packet_size
):

    packet_table.insert(
        "",
        "end",
        values=(
            time_value,
            source_ip,
            destination_ip,
            protocol,
            source_port,
            destination_port,
            packet_size
        )
    )

    items = packet_table.get_children()

    if len(items) > 100:

        packet_table.delete(
            items[0]
        )


# ============================================================
# UPDATE ARP TABLE
# ============================================================

def update_arp_table(
    ip_address,
    mac_address,
    status
):

    for item in arp_table.get_children():

        values = arp_table.item(
            item
        )["values"]

        if values and values[0] == ip_address:

            arp_table.item(
                item,
                values=(
                    ip_address,
                    mac_address,
                    status
                )
            )

            return


    arp_table.insert(
        "",
        "end",
        values=(
            ip_address,
            mac_address,
            status
        )
    )


# ============================================================
# UPDATE STATISTICS
# ============================================================

def update_statistics():

    tcp_label.config(
        text=f"TCP: {tcp_count}"
    )

    udp_label.config(
        text=f"UDP: {udp_count}"
    )

    icmp_label.config(
        text=f"ICMP: {icmp_count}"
    )

    other_label.config(
        text=f"Other: {other_count}"
    )


# ============================================================
# ARP SPOOFING ALERT
# ============================================================

def create_arp_alert(
    ip_address,
    old_mac,
    new_mac,
    test=False
):

    global arp_alert_count

    arp_alert_count += 1


    if test:

        message = (
            "⚠ POSSIBLE ARP SPOOFING "
            "DETECTED - TEST ALERT"
        )

    else:

        message = (
            "⚠ POSSIBLE ARP SPOOFING "
            f"DETECTED: {ip_address}"
        )


    alert_label.config(
        text=f"ARP Alerts: {arp_alert_count}"
    )


    alert_text.config(
        text=message
    )


    status_label.config(
        text="● SECURITY ALERT"
    )


    current_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )


    with open(
        ARP_ALERT_LOG,
        "a"
    ) as file:

        if test:

            file.write(
                f"{current_time} | "
                "TEST ARP SPOOFING ALERT | "
                f"IP: {ip_address} | "
                f"Old MAC: {old_mac} | "
                f"New MAC: {new_mac}\n"
            )

        else:

            file.write(
                f"{current_time} | "
                "POSSIBLE ARP SPOOFING | "
                f"IP: {ip_address} | "
                f"Old MAC: {old_mac} | "
                f"New MAC: {new_mac}\n"
            )


# ============================================================
# PROCESS PACKET
# ============================================================

def process_packet(packet):

    global packet_count
    global tcp_count
    global udp_count
    global icmp_count
    global other_count


    # ========================================================
    # ARP PACKET
    # ========================================================

    if ARP in packet:

        ip_address = packet[ARP].psrc

        mac_address = packet[ARP].hwsrc


        if ip_address:

            current_time = datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )


            if ip_address in ip_mac_table:

                previous_mac = ip_mac_table[
                    ip_address
                ]


                if (
                    previous_mac.lower()
                    !=
                    mac_address.lower()
                ):

                    create_arp_alert(
                        ip_address,
                        previous_mac,
                        mac_address
                    )


                    window.after(
                        0,
                        lambda ip=ip_address,
                        mac=mac_address:
                        update_arp_table(
                            ip,
                            mac,
                            "POSSIBLE SPOOFING"
                        )
                    )


                    ip_mac_table[
                        ip_address
                    ] = mac_address


            else:

                ip_mac_table[
                    ip_address
                ] = mac_address


                window.after(
                    0,
                    lambda ip=ip_address,
                    mac=mac_address:
                    update_arp_table(
                        ip,
                        mac,
                        "SAFE"
                    )
                )


                with open(
                    ARP_DEVICE_LOG,
                    "a",
                    newline=""
                ) as file:

                    writer = csv.writer(file)

                    writer.writerow([
                        current_time,
                        ip_address,
                        mac_address
                    ])


    # ========================================================
    # IP PACKET
    # ========================================================

    if IP not in packet:

        return


    packet_count += 1


    source_ip = packet[IP].src

    destination_ip = packet[IP].dst

    packet_size = len(packet)


    source_port = "-"

    destination_port = "-"


    # ========================================================
    # TCP
    # ========================================================

    if TCP in packet:

        protocol = "TCP"

        tcp_count += 1

        source_port = packet[TCP].sport

        destination_port = packet[TCP].dport


    # ========================================================
    # UDP
    # ========================================================

    elif UDP in packet:

        protocol = "UDP"

        udp_count += 1

        source_port = packet[UDP].sport

        destination_port = packet[UDP].dport


    # ========================================================
    # ICMP
    # ========================================================

    elif ICMP in packet:

        protocol = "ICMP"

        icmp_count += 1


    # ========================================================
    # OTHER
    # ========================================================

    else:

        protocol = "Other"

        other_count += 1


    current_time = datetime.now().strftime(
        "%H:%M:%S"
    )


    # ========================================================
    # GUI UPDATE
    # ========================================================

    window.after(
        0,
        lambda:
        update_packet_table(
            current_time,
            source_ip,
            destination_ip,
            protocol,
            source_port,
            destination_port,
            packet_size
        )
    )


    window.after(
        0,
        lambda count=packet_count:
        packet_label.config(
            text=f"Packets Captured: {count}"
        )
    )


    window.after(
        0,
        update_statistics
    )


    # ========================================================
    # SAVE PACKET
    # ========================================================

    with open(
        PACKET_LOG,
        "a",
        newline=""
    ) as file:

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
# SIMULATE ARP SPOOFING
# ============================================================

def simulate_arp_spoofing():

    if not ip_mac_table:

        messagebox.showwarning(
            "No ARP Device",
            "Start monitoring first so the program can learn an IP-to-MAC mapping."
        )

        return


    # Use the first discovered device

    test_ip = list(
        ip_mac_table.keys()
    )[0]


    original_mac = ip_mac_table[
        test_ip
    ]


    fake_mac = "AA:BB:CC:DD:EE:FF"


    # Create simulated alert

    create_arp_alert(
        test_ip,
        original_mac,
        fake_mac,
        test=True
    )


    update_arp_table(
        test_ip,
        fake_mac,
        "TEST SPOOFING"
    )


    messagebox.showwarning(
        "ARP Spoofing Test",
        (
            "A simulated ARP spoofing event was detected.\n\n"
            f"IP Address: {test_ip}\n"
            f"Original MAC: {original_mac}\n"
            f"Simulated MAC: {fake_mac}\n\n"
            "Check arp_alerts.log for the recorded alert."
        )
    )


# ============================================================
# START MONITORING
# ============================================================

def start_monitoring():

    global monitoring
    global sniffer


    if monitoring:

        return


    monitoring = True


    status_label.config(
        text="● MONITORING"
    )


    sniffer = AsyncSniffer(
        prn=process_packet
    )


    sniffer.start()


# ============================================================
# STOP MONITORING
# ============================================================

def stop_monitoring():

    global monitoring
    global sniffer


    if not monitoring:

        return


    monitoring = False


    if sniffer is not None:

        try:

            sniffer.stop()

        except Exception:

            pass


    status_label.config(
        text="● STOPPED"
    )


# ============================================================
# BUTTONS
# ============================================================

button_frame = tk.Frame(
    window
)

button_frame.pack(
    pady=15
)


start_button = tk.Button(
    button_frame,
    text="START MONITORING",
    width=20,
    font=("Arial", 10, "bold"),
    command=start_monitoring
)

start_button.pack(
    side="left",
    padx=5
)


stop_button = tk.Button(
    button_frame,
    text="STOP MONITORING",
    width=20,
    font=("Arial", 10, "bold"),
    command=stop_monitoring
)

stop_button.pack(
    side="left",
    padx=5
)


test_button = tk.Button(
    button_frame,
    text="SIMULATE ARP SPOOFING",
    width=22,
    font=("Arial", 10, "bold"),
    command=simulate_arp_spoofing
)

test_button.pack(
    side="left",
    padx=5
)


exit_button = tk.Button(
    button_frame,
    text="EXIT",
    width=12,
    font=("Arial", 10, "bold"),
    command=window.destroy
)

exit_button.pack(
    side="left",
    padx=5
)


# ============================================================
# SAFE WINDOW CLOSE
# ============================================================

def close_window():

    global monitoring
    global sniffer


    monitoring = False


    if sniffer is not None:

        try:

            sniffer.stop()

        except Exception:

            pass


    window.destroy()


window.protocol(
    "WM_DELETE_WINDOW",
    close_window
)


# ============================================================
# START APPLICATION
# ============================================================

window.mainloop()