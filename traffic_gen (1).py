import time

print("[TRAFFIC] Cleaning up old processes...")
for h in net.hosts:
    h.cmd("killall -q iperf ping 2>/dev/null")
time.sleep(1)

all_hosts = net.hosts
print(f"[TRAFFIC] Found {len(all_hosts)} hosts: {[h.name for h in all_hosts]}")

print("\n[TRAFFIC] Phase 1: ICMP ping flows...")

h1 = all_hosts[0]
h2 = all_hosts[1]

if len(all_hosts) >= 9:
    d1 = all_hosts[8]
    d2 = all_hosts[9] if len(all_hosts) > 9 else all_hosts[8]
else:
    d1 = all_hosts[-1]
    d2 = all_hosts[-2]

h1.cmd(f"ping -i 1 -c 120 {d1.IP()} > /tmp/ping1.log 2>&1 &")
h2.cmd(f"ping -i 1 -c 120 {d2.IP()} > /tmp/ping2.log 2>&1 &")
print(f"  {h1.name}({h1.IP()}) -> {d1.name}({d1.IP()})")
print(f"  {h2.name}({h2.IP()}) -> {d2.name}({d2.IP()})")

print("\n[TRAFFIC] Phase 2: TCP iperf flows...")

if len(all_hosts) >= 8:
    tcp_src1, tcp_dst1 = all_hosts[2], all_hosts[6]
    tcp_src2, tcp_dst2 = all_hosts[3], all_hosts[7]
else:
    tcp_src1, tcp_dst1 = all_hosts[0], all_hosts[-1]
    tcp_src2, tcp_dst2 = all_hosts[1], all_hosts[-2]

tcp_dst1.cmd("iperf -s -p 5201 > /tmp/iperf_s1.log 2>&1 &")
time.sleep(0.5)
tcp_src1.cmd(f"iperf -c {tcp_dst1.IP()} -p 5201 -t 90 -b 100K -l 900 > /tmp/iperf_c1.log 2>&1 &")
print(f"  {tcp_src1.name}({tcp_src1.IP()}) -> {tcp_dst1.name}({tcp_dst1.IP()})")
time.sleep(0.5)

tcp_dst2.cmd("iperf -s -p 5202 > /tmp/iperf_s2.log 2>&1 &")
time.sleep(0.5)
tcp_src2.cmd(f"iperf -c {tcp_dst2.IP()} -p 5202 -t 90 -b 100K -l 900 > /tmp/iperf_c2.log 2>&1 &")
print(f"  {tcp_src2.name}({tcp_src2.IP()}) -> {tcp_dst2.name}({tcp_dst2.IP()})")
time.sleep(3)

print("\n[TRAFFIC] Phase 3: UDP bulk flows...")

if len(all_hosts) >= 12:
    udp_src1, udp_dst1 = all_hosts[0], all_hosts[10]
    udp_src2, udp_dst2 = all_hosts[4], all_hosts[11]
else:
    udp_src1, udp_dst1 = all_hosts[1], all_hosts[-2]
    udp_src2, udp_dst2 = all_hosts[2], all_hosts[-3] if len(all_hosts) > 3 else all_hosts[-1]

udp_dst1.cmd("iperf -s -u -p 9999 > /tmp/iperf_us1.log 2>&1 &")
time.sleep(0.5)
udp_src1.cmd(f"iperf -c {udp_dst1.IP()} -u -p 9999 -t 90 -b 250K -l 1200 > /tmp/iperf_uc1.log 2>&1 &")
print(f"  {udp_src1.name}({udp_src1.IP()}) -> {udp_dst1.name}({udp_dst1.IP()})")
time.sleep(0.5)

udp_dst2.cmd("iperf -s -u -p 9998 > /tmp/iperf_us2.log 2>&1 &")
time.sleep(0.5)
udp_src2.cmd(f"iperf -c {udp_dst2.IP()} -u -p 9998 -t 90 -b 250K -l 1200 > /tmp/iperf_uc2.log 2>&1 &")
print(f"  {udp_src2.name}({udp_src2.IP()}) -> {udp_dst2.name}({udp_dst2.IP()})")

print("""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 All traffic started!
 Expected:
   QoS HIGH   >= 2
   QoS MEDIUM >= 2
   QoS LOW    >= 2
   Packet drops: 0%
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
""")
