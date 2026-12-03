"""Small bounded DNS client; no recursive chasing of returned records."""
import ipaddress
import secrets
import socket
import struct

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}


def read_name(packet, offset, visited=None):
    visited = set() if visited is None else visited
    parts = []
    end = None
    for _ in range(128):
        if offset >= len(packet) or offset in visited:
            raise ValueError("Malformed DNS name")
        visited.add(offset)
        size = packet[offset]
        if size & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Truncated DNS pointer")
            end = end if end is not None else offset + 2
            offset = ((size & 63) << 8) | packet[offset + 1]
            continue
        if size & 0xC0 or size > 63:
            raise ValueError("Invalid DNS label")
        offset += 1
        if size == 0:
            return ".".join(parts), end if end is not None else offset
        if offset + size > len(packet):
            raise ValueError("Truncated DNS label")
        parts.append(packet[offset:offset + size].decode("ascii"))
        offset += size
    raise ValueError("DNS name recursion limit")


def parse_response(packet, transaction, name, record_type):
    if len(packet) < 12:
        raise ValueError("Truncated DNS response")
    ident, flags, questions, answers, _, _ = struct.unpack("!6H", packet[:12])
    if ident != transaction or not flags & 0x8000 or flags & 0x0200 or questions != 1:
        raise ValueError("Invalid or truncated DNS response")
    question, offset = read_name(packet, 12)
    if packet[offset:offset + 4] != struct.pack("!HH", TYPES[record_type], 1) or question.lower() != name.lower():
        raise ValueError("DNS response question mismatch")
    offset += 4
    records = []
    for _ in range(min(answers, 100)):
        owner, offset = read_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("Truncated DNS record")
        kind, cls, ttl, length = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        end = offset + length
        if end > len(packet):
            raise ValueError("Truncated DNS record data")
        data = packet[offset:end]
        value = None
        if cls == 1 and kind in {1, 28}:
            value = str(ipaddress.ip_address(data))
        elif cls == 1 and kind in {2, 5}:
            value = read_name(packet, offset)[0]
        elif cls == 1 and kind == 15 and length >= 3:
            value = {"preference": struct.unpack("!H", data[:2])[0], "exchange": read_name(packet, offset + 2)[0]}
        elif cls == 1 and kind == 16:
            chunks, pos = [], 0
            while pos < len(data):
                size = data[pos]
                if pos + 1 + size > len(data):
                    raise ValueError("Invalid DNS TXT record")
                chunks.append(data[pos + 1:pos + 1 + size].decode("utf-8", errors="replace"))
                pos += size + 1
            value = "".join(chunks)
        if value is not None:
            records.append({"name": owner, "type": next(k for k, v in TYPES.items() if v == kind), "ttl": ttl, "value": value})
        offset = end
    return {"name": name, "record_type": record_type, "rcode": flags & 15, "answers": records}


def lookup(policy, name, record_type="A"):
    if record_type not in TYPES:
        raise ValueError("Supported DNS types: " + ", ".join(TYPES))
    name = name.rstrip(".").encode("idna").decode("ascii").lower()
    policy.host(name)
    if not policy.dns_server:
        raise PermissionError("Configure dns_server in the network policy")
    labels = name.split(".")
    if len(name) > 253 or any(not label or len(label) > 63 for label in labels):
        raise ValueError("Invalid DNS name")
    transaction = secrets.randbelow(65536)
    packet = struct.pack("!6H", transaction, 0x0100, 1, 0, 0, 0)
    packet += b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\x00"
    packet += struct.pack("!HH", TYPES[record_type], 1)
    policy.consume()
    family = socket.AF_INET6 if ":" in policy.dns_server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.settimeout(policy.timeout(3))
        client.connect((policy.dns_server, 53))
        client.send(packet)
        response = client.recv(65535)
    return parse_response(response, transaction, name, record_type)
