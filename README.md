# Advanced Packet Sniffer + ARP Spoofing Detector

A Python-based network security and monitoring application built using **Scapy** and **Tkinter**.

The application captures network packets in real time, identifies common network protocols, records packet information, monitors IP-to-MAC address mappings, and detects suspicious changes that may indicate **ARP spoofing (ARP poisoning)**.

The project is designed for **educational and authorized defensive-security purposes** and demonstrates fundamental concepts in network monitoring and security.

---

## Project Overview

The **Advanced Packet Sniffer + ARP Spoofing Detector** provides a graphical interface for monitoring network traffic and identifying suspicious ARP mapping changes.

The application can:

- Capture network packets in real time.
- Identify TCP, UDP, ICMP, and other IP traffic.
- Record source and destination information.
- Monitor IP-to-MAC address mappings.
- Detect changes in previously observed IP-to-MAC mappings.
- Generate alerts for possible ARP spoofing.
- Maintain packet and ARP logs.
- Simulate an ARP spoofing event safely without sending an actual attack.

---

## Problem Statement

ARP spoofing is a network attack in which an attacker sends false ARP information to associate their MAC address with another device's IP address. This can allow network traffic to be intercepted, redirected, or manipulated.

Manually identifying suspicious ARP activity can be difficult.

This project addresses this problem by providing a basic defensive monitoring mechanism that observes IP-to-MAC relationships and alerts the user when an existing mapping changes.

---

## Objectives

The main objectives of the project are:

1. Develop a real-time network packet monitoring application.
2. Understand and analyze packet structures using Scapy.
3. Identify common network protocols.
4. Monitor IP-to-MAC address relationships.
5. Detect suspicious ARP mapping changes.
6. Generate security alerts for possible ARP spoofing.
7. Provide a simple graphical interface for network monitoring.
8. Maintain logs that can support basic network analysis.

---

## Key Features

### Packet Sniffing

Captures network packets in real time using Scapy.

### Protocol Identification

Classifies captured IP packets as:

- TCP
- UDP
- ICMP
- Other

### Packet Statistics

Displays:

- Total captured packets
- TCP packet count
- UDP packet count
- ICMP packet count
- Other packet count

### ARP Device Monitoring

Records discovered IP-to-MAC address mappings and displays them through the graphical interface.

### ARP Spoofing Detection

The application maintains previously observed IP-to-MAC mappings and checks for changes.

If the same IP address is later associated with a different MAC address, the application generates a possible ARP spoofing alert.

### Security Alerts

Displays a warning when a possible ARP spoofing event is detected and records the event in the security log.

### Safe ARP Spoofing Simulation

The GUI includes a simulation feature for demonstrating the detection mechanism.

The simulation:

- Does not send ARP spoofing packets.
- Does not perform an actual network attack.
- Creates a simulated IP-to-MAC change.
- Generates a test security alert.

### Logging

The application can maintain:

- Packet logs
- ARP device records
- ARP security alerts

---

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Application development |
| Scapy | Packet capture and packet analysis |
| Tkinter | Graphical User Interface |
| CSV | Packet and device data storage |
| Windows Command Prompt | Execution and testing |
| Npcap | Packet capture support on Windows |

---

## System Architecture

```text
                    Network Traffic
                           |
                           v
                  +------------------+
                  |  Scapy Sniffer   |
                  +------------------+
                           |
                           v
                  +------------------+
                  | Packet Analysis  |
                  +------------------+
                     /            \
                    /              \
                   v                v
          Protocol Detection    ARP Analysis
                   |                |
                   v                v
            TCP/UDP/ICMP       IP-MAC Mapping
                   |                |
                   |                v
                   |        Mapping Comparison
                   |                |
                   |                v
                   |        Possible ARP Spoofing
                   |                |
                   |                v
                   |          Security Alert
                   |                |
                   v                |
            GUI + Statistics <------+
                   |
                   v
                Log Files


---

ARP Spoofing Detection

The detector maintains a record of previously observed IP-to-MAC mappings.

For example:

Known mapping:

XXX.XXX.X.X → XX:XX:XX:XX:XX:XX

If the same IP address is later observed with a different MAC address:

XXX.XXX.X.X → AA:BB:CC:DD:EE:FF

the application treats the change as suspicious and generates a possible ARP spoofing alert.

This is a basic defensive detection mechanism and does not claim to detect every possible ARP-based attack.


---

Graphical User Interface

The GUI provides:

Start Monitoring

Stop Monitoring

Simulate ARP Spoofing

Exit

Packet statistics

Network traffic table

ARP device table

Security alert display


Example information displayed by the application:

Packets Captured: 132

TCP: 126
UDP: 6
ICMP: 0
Other: 0

ARP Devices:

XXX.XXX.X.X    XX:XX:XX:XX:XX:XX    SAFE
YYY.YYY.Y.X    XX:XX:XX:XX:XX:XX    SAFE

> Privacy note: Any network addresses shown in public screenshots should be anonymized before publishing.




---

Project Structure

Advanced_Packet_Sniffer/
│
├── sniffer_gui.py
├── advanced_packet_sniffer.py
├── requirements.txt
├── README.md
│
├── screenshots/
│   ├── gui_packets.png
│   ├── arp_devices.png
│   └── arp_alert.png
│
└── report/
    └── Advanced_Packet_Sniffer_Project_Report.pdf

Generated runtime files such as packet logs and packet captures are not required for the source-code repository and should not be committed.


---

Requirements

Python 3.x

Scapy

Tkinter

Windows operating system

Npcap for packet capture on Windows


Install the required Python package:

pip install -r requirements.txt


---

How to Run

1. Open Command Prompt

Navigate to the project directory:

cd C:\Users\YourName\Advanced_Packet_Sniffer

2. Start the application

python sniffer_gui.py

3. Start Packet Monitoring

Click:

START MONITORING

The application will begin displaying captured network traffic and updating protocol statistics.

4. Stop Monitoring

Click:

STOP MONITORING

5. Test ARP Detection

After ARP devices have been discovered, click:

SIMULATE ARP SPOOFING

The application will generate a safe simulated alert demonstrating how the detection mechanism responds to a changed IP-to-MAC mapping.


---

Testing

The application was tested for:

Successful packet capture

TCP packet identification

UDP packet identification

ICMP packet identification

Packet counting

Protocol statistics

ARP device discovery

IP-to-MAC mapping

Start/Stop monitoring

ARP spoofing alert generation

Packet logging

ARP logging

Safe ARP spoofing simulation


Example test results:

Packets Captured: 132

TCP: 126
UDP: 6
ICMP: 0
Other: 0

ARP Devices: 2

The ARP spoofing simulation successfully generated a security alert without performing an actual ARP spoofing attack.


---

Limitations

The project is an educational network-security monitoring tool and has several limitations:

It is not a replacement for professional intrusion detection systems.

Detection is primarily based on observed IP-to-MAC mapping changes.

It may not detect every form of ARP spoofing.

Encrypted application traffic cannot be interpreted as readable application content by this tool.

Packet visibility depends on the network interface and operating-system permissions.

Performance may vary depending on network traffic volume.

The tool is currently designed and tested primarily for Windows.



---

Future Enhancements

Possible future improvements include:

Real-time graphs and dashboards.

More advanced anomaly detection.

Whitelisting trusted MAC addresses.

Email or desktop notifications for security alerts.

Improved packet filtering.

Exporting reports in PDF format.

Database-based event storage.

Machine-learning-based network anomaly detection.

Improved detection of multiple ARP attack patterns.

Cross-platform support.



---

Ethical and Legal Notice

This project is intended for educational and authorized defensive-security purposes only.

Run the packet sniffer only on networks that you own or have explicit permission to monitor.

Unauthorized packet capture, network monitoring, or security testing may violate laws, organizational policies, or privacy requirements.

The included ARP spoofing demonstration is a simulation intended for testing the detection mechanism without performing an actual attack.

Do not upload real packet captures, network logs, or other sensitive network information to a public repository.


---

Author

Madhubala E

Project Title: Advanced Packet Sniffer + ARP Spoofing Detector

Technologies: Python, Scapy, Tkinter
