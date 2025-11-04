# 🕵️‍♂️ Wireshark Filter Techniques – Advanced Reference

## 1. Introduction
Wireshark filters are essential for isolating relevant network traffic during analysis. They allow analysts to pinpoint specific packets based on protocol, IP, ports, flags, payloads, and more. Filters come in two main types: **capture filters** and **display filters**.

---

## 2. Capture vs Display Filters
| Type | Applied When | Syntax Style | Example |
|------|---------------|---------------|----------|
| **Capture Filter** | Before packet capture | BPF (Berkeley Packet Filter) | `port 80` |
| **Display Filter** | After packets are captured | Wireshark syntax | `tcp.port == 80` |

**Tip:** Capture filters reduce the packets Wireshark collects. Display filters only hide irrelevant packets.

---

## 3. Common Display Filters
| Purpose | Filter |
|----------|--------|
| Show only TCP traffic | `tcp` |
| Show only UDP traffic | `udp` |
| Show only HTTP traffic | `http` |
| Show only DNS traffic | `dns` |
| Show traffic from a specific IP | `ip.src == 192.168.1.10` |
| Show traffic to a specific IP | `ip.dst == 10.0.0.5` |
| Filter by MAC address | `eth.addr == 00:1A:2B:3C:4D:5E` |
| Filter by protocol port | `tcp.port == 443` |
| Filter failed TCP connections | `tcp.flags.reset == 1` |

---

## 4. Advanced Display Filters
| Purpose | Filter |
|----------|--------|
| Show only SYN packets | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| Show retransmissions | `tcp.analysis.retransmission` |
| Show duplicate ACKs | `tcp.analysis.duplicate_ack` |
| Show only packets with errors | `frame.errors` |
| Show all ARP replies | `arp.opcode == 2` |
| Identify HTTP GET requests | `http.request.method == "GET"` |
| Detect suspicious DNS responses | `dns.flags.rcode != 0` |
| Find TLS handshake packets | `tls.handshake.type == 1` |

---

## 5. Capture Filter Syntax (BPF)
| Purpose | Filter |
|----------|--------|
| Capture only TCP traffic | `tcp` |
| Capture only UDP traffic | `udp` |
| Capture traffic on port 53 | `port 53` |
| Capture from specific IP | `host 192.168.1.100` |
| Capture to/from specific subnet | `net 192.168.1.0/24` |
| Capture only inbound traffic | `dst host 192.168.1.5` |
| Capture only outbound traffic | `src host 192.168.1.5` |

---

## 6. Combining Filters
| Operator | Meaning | Example |
|-----------|----------|----------|
| `&&` or `and` | Logical AND | `ip.src == 192.168.1.1 && tcp.port == 22` |
| `||` or `or` | Logical OR | `tcp.port == 80 || tcp.port == 443` |
| `!` or `not` | Logical NOT | `!arp` |

**Example:** Filter only HTTPS traffic from a specific IP:  
`ip.addr == 10.10.10.5 && tcp.port == 443`

---

## 7. Protocol, IP, Port, and MAC Filters
**Protocol:** `icmp`, `dns`, `tls`, `dhcp`

**IP Filters:**  
- `ip.src == 192.168.0.10`  
- `ip.dst == 10.0.0.20`

**Port Filters:**  
- `tcp.port == 21` (FTP)  
- `udp.port == 161` (SNMP)

**MAC Filters:**  
- `eth.src == 00:0c:29:ab:cd:ef`  
- `eth.dst == ff:ff:ff:ff:ff:ff`

---

## 8. Regular Expressions & String Matching
Wireshark allows pattern matching using `matches` and `contains`:

| Purpose | Filter |
|----------|--------|
| HTTP host contains a domain | `http.host contains "example.com"` |
| DNS query name pattern match | `dns.qry.name matches "^www.*"` |
| Payload text match | `frame contains "password"` |
| TCP payload regex | `tcp matches "user=.*&pass=.*"` |

---

## 9. Time-Based Filters
| Purpose | Filter |
|----------|--------|
| Show packets within time range | `frame.time >= "Nov 4, 2025 10:00:00" && frame.time <= "Nov 4, 2025 11:00:00"` |
| Show packets after a timestamp | `frame.time > "2025-11-04 10:30:00"` |

---

## 10. Advanced Scenarios
**a) Detecting ARP Spoofing:**  
`arp.duplicate-address-detected || arp.src.proto_ipv4 == arp.dst.proto_ipv4`

**b) DNS Tunneling:**  
`dns.qry.name.len > 50`

**c) Suspicious HTTP Keywords:**  
`http contains "cmd.exe" || http contains "powershell"`

**d) TLS Certificate Inspection:**  
`tls.handshake.extensions_server_name contains "malicious-domain.com"`

**e) SMB File Transfer:**  
`smb2.cmd == 5`

---

## 11. Blue Team & Threat Hunting Tips
- Use **color rules** to highlight suspicious traffic.
- Filter on **broadcast/multicast traffic** to spot anomalies: `eth.dst == ff:ff:ff:ff:ff:ff`.
- Filter traffic from **unauthorized IP ranges**.
- Combine `dns`, `http`, and `tls` filters to detect **C2 (command & control)** traffic.
- Save filters as profiles for specific use cases.

---

## 12. References
- [Wireshark Filter Reference](https://www.wireshark.org/docs/dfref/)
- [Wireshark Display Filter Syntax](https://wiki.wireshark.org/DisplayFilters)
- [Packet Capture Filters (BPF)](https://wiki.wireshark.org/CaptureFilters)

---

**Author:** Rizwan  
**Category:** Network Analysis / Cybersecurity  
**Last Updated:** November 2025

