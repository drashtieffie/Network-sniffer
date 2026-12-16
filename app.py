import pydivert
import datetime
import argparse
import sys

PROTO_MAP = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6",
             47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6"}


def safe(obj, *attrs, default="?"):
    for a in attrs:
        if hasattr(obj, a):
            v = getattr(obj, a)
            if v is not None:
                return v
    return default


def analyze(packet):
    ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"\n[{ts}] {'=' * 60}")

    ip = packet.ip
    src = ip.src_addr
    dst = ip.dst_addr
    proto_num = ip.protocol
    ttl = safe(ip, "ttl", "hop_limit")
    proto_name = PROTO_MAP.get(proto_num, f"IP({proto_num})")
    payload = packet.payload
    payload_len = len(payload)

    print(f"  L3  | SRC IP: {src}  ->  DST IP: {dst}")
    print(f"      | TTL: {ttl}  | Protocol: {proto_name}  | Payload: {payload_len} bytes")

    if proto_num == 6 and hasattr(packet, "tcp"):
        t = packet.tcp
        print(f"  L4  | TCP  {safe(t, 'src_port')} -> {safe(t, 'dst_port')}"
              f"  | Flags: {safe(t, 'flags')}"
              f"  | Seq: {safe(t, 'seq_num', 'seq')}"
              f"  | Ack: {safe(t, 'ack_num', 'ack')}")

    elif proto_num == 17 and hasattr(packet, "udp"):
        u = packet.udp
        ulen = safe(u, "length", "len", default=8 + payload_len)
        print(f"  L4  | UDP  {safe(u, 'src_port')} -> {safe(u, 'dst_port')}  | Length: {ulen}")

    elif proto_num in (1, 58):
        icmp = getattr(packet, "icmp", None) or getattr(packet, "icmpv4", None) or getattr(packet, "icmpv6", None)
        if icmp is not None:
            print(f"  L4  | ICMP Type: {safe(icmp, 'type')}  Code: {safe(icmp, 'code')}")

    if payload_len > 0:
        try:
            printable = ''.join(chr(b) if 32 <= b < 127 else '.' for b in payload[:128])
            print(f"  DATA| First {min(len(payload), 128)} of {payload_len} bytes: {printable}")
        except Exception:
            print(f"  DATA| <binary payload, {payload_len} bytes>")


def run_sniffer(filter_str, count):
    captured = 0
    print(f"[*] Starting capture | filter='{filter_str}' | count={count or 'infinite'}")
    print(f"[*] Press Ctrl+C to stop.\n")
    try:
        with pydivert.WinDivert(filter_str, layer=pydivert.Layer.NETWORK) as w:
            for packet in w:
                try:
                    analyze(packet)
                except Exception as e:
                    print(f"  [!] analyze error: {e}")
                finally:
                    try:
                        w.send(packet)
                    except Exception:
                        pass
                captured += 1
                if count and captured >= count:
                    break
    except KeyboardInterrupt:
        print("\n[*] Interrupted by user.")
    except PermissionError:
        print("[!] Permission denied. Run as Administrator/root.", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"[!] OS error: {e}", file=sys.stderr)
        sys.exit(1)
    finally:
        print(f"\n[*] Capture complete. Total packets: {captured}")


def main():
    parser = argparse.ArgumentParser(description="Packet sniffer using pydivert (no WinPcap/Npcap).")
    parser.add_argument("-f", "--filter", default="ip", help="WinDivert filter, e.g. 'tcp', 'udp', 'ip'")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0 = infinite)")
    args = parser.parse_args()
    run_sniffer(args.filter, args.count)


if __name__ == "__main__":
    main()
