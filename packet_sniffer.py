from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
from collections import Counter

packet_count = 0
protocol_counter = Counter()

log_file = open("packet_log.txt", "a")


def packet_callback(packet):
    global packet_count

    if not packet.haslayer(IP):
        return

    packet_count += 1

    ip = packet[IP]

    protocol = "OTHER"

    print("\n" + "=" * 70)
    print(f"Packet Number : {packet_count}")
    print(f"Time          : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 70)
    print(f"Source IP     : {ip.src}")
    print(f"Destination IP: {ip.dst}")
    print(f"TTL           : {ip.ttl}")

    if packet.haslayer(TCP):
        protocol = "TCP"
        tcp = packet[TCP]

        print(f"Protocol      : {protocol}")
        print(f"Source Port   : {tcp.sport}")
        print(f"Destination Port: {tcp.dport}")
        print(f"Flags         : {tcp.flags}")

    elif packet.haslayer(UDP):
        protocol = "UDP"
        udp = packet[UDP]

        print(f"Protocol      : {protocol}")
        print(f"Source Port   : {udp.sport}")
        print(f"Destination Port: {udp.dport}")

    elif packet.haslayer(ICMP):
        protocol = "ICMP"
        icmp = packet[ICMP]

        print(f"Protocol      : {protocol}")
        print(f"Type          : {icmp.type}")
        print(f"Code          : {icmp.code}")

    else:
        print(f"Protocol No.  : {ip.proto}")

    protocol_counter[protocol] += 1

    log_file.write("=" * 70 + "\n")
    log_file.write(f"Packet Number : {packet_count}\n")
    log_file.write(f"Time          : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    log_file.write(f"Source IP     : {ip.src}\n")
    log_file.write(f"Destination IP: {ip.dst}\n")
    log_file.write(f"TTL           : {ip.ttl}\n")
    log_file.write(f"Protocol      : {protocol}\n")

    if protocol == "TCP":
        log_file.write(f"Source Port   : {tcp.sport}\n")
        log_file.write(f"Destination Port: {tcp.dport}\n")
        log_file.write(f"Flags         : {tcp.flags}\n")

    elif protocol == "UDP":
        log_file.write(f"Source Port   : {udp.sport}\n")
        log_file.write(f"Destination Port: {udp.dport}\n")

    elif protocol == "ICMP":
        log_file.write(f"Type          : {icmp.type}\n")
        log_file.write(f"Code          : {icmp.code}\n")

    log_file.write("\n")
    log_file.flush()


def main():
    print("=" * 70)
    print("               PYTHON PACKET SNIFFER v2")
    print("=" * 70)
    print("Capturing only IPv4 packets...")
    print("Press CTRL + C to stop.\n")

    try:
        sniff(
            filter="ip",
            prn=packet_callback,
            store=False
        )

    except KeyboardInterrupt:

        print("\n" + "=" * 70)
        print("Packet Sniffer Stopped")
        print("=" * 70)

        print(f"Total Packets Captured : {packet_count}")

        print("\nProtocol Statistics")

        for proto, count in protocol_counter.items():
            print(f"{proto:<10} : {count}")

        log_file.write("\n")
        log_file.write("=" * 70 + "\n")
        log_file.write("Packet Sniffer Stopped\n")
        log_file.write(f"Total Packets : {packet_count}\n")

        for proto, count in protocol_counter.items():
            log_file.write(f"{proto} : {count}\n")

        log_file.close()


if __name__ == "__main__":
    main()