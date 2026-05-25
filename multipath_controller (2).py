from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, icmp, tcp, udp, ether_types
from ryu.lib import hub
from ryu.topology import event
from ryu.topology.api import get_switch, get_link
from ryu.app.wsgi import WSGIApplication, ControllerBase, route
import networkx as nx
import time
import json
import random

QOS_HIGH   = 'high'
QOS_MEDIUM = 'medium'
QOS_LOW    = 'low'

OF_PRIORITY = {QOS_HIGH: 10, QOS_MEDIUM: 5, QOS_LOW: 2}

OF_IDLE_TIMEOUT = {QOS_HIGH: 60, QOS_MEDIUM: 30, QOS_LOW: 15}
OF_HARD_TIMEOUT = {QOS_HIGH: 0,  QOS_MEDIUM: 0,  QOS_LOW: 120}

CONGESTION_FLOW_THRESHOLD = 40
CONGESTION_BPS_THRESHOLD  = 250_000
CONGESTION_POLL_INTERVAL  = 5

ALPHA = 0.3
BETA  = 0.7
CONGESTION_SCORE_THRESHOLD = 0.6

REROUTE_COOLDOWN       = 10
REROUTE_THRESHOLD      = 0.30

MAX_REROUTES_PER_WINDOW = 3
REROUTE_WINDOW          = 60


class LoadBalancingSwitch(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(LoadBalancingSwitch, self).__init__(*args, **kwargs)

        self.graph        = nx.DiGraph()
        self.datapaths    = {}
        self.mac_to_port  = {}
        self.mac_to_dpid  = {}
        self.ip_to_mac    = {}
        self.switch_ports = {}
        self.all_ports    = {}

        self.flow_counter  = 0
        self.link_load     = {}
        self.flow_to_path  = {}
        self.flow_stats    = {}
        self.port_stats    = {}
        self.start_time    = time.time()
        self.hosts         = {}

        self.traffic_priority  = {}
        self.congested_links   = set()
        self.link_bps          = {}
        self.prev_port_stats   = {}
        self.last_monitor_time = time.time()
        self.reroute_count     = 0
        self.last_reroute_time = {}
        self.flow_path_history = {}

        self.qos_stats = {QOS_HIGH: 0, QOS_MEDIUM: 0, QOS_LOW: 0}

        self.flow_qos = {}

        self.reroute_timestamps = []

        wsgi = kwargs['wsgi']
        wsgi.register(DashboardController, {'switch_app': self})
        self.monitor_thread = hub.spawn(self._monitor_loop)

    def _normalize_link(self, s1, s2):
        return tuple(sorted((s1, s2)))

    def classify_qos(self, pkt_len, protocol, src_port=None, dst_port=None):
        if protocol == "ICMP":
            return QOS_HIGH

        if dst_port == 53 or src_port == 53:
            return QOS_HIGH

        if dst_port in (22, 23, 80, 443, 8080, 8443) or \
           src_port in (22, 23, 80, 443, 8080, 8443):
            return QOS_HIGH

        if dst_port in (5004, 5005, 7078, 16384, 49152) or \
           src_port in (5004, 5005, 7078, 16384, 49152):
            return QOS_HIGH

        if protocol == "TCP":
            if pkt_len > 1200:
                return QOS_MEDIUM
            elif pkt_len > 400:
                return QOS_MEDIUM
            else:
                return QOS_MEDIUM

        if protocol == "UDP":
            if pkt_len > 1000:
                return QOS_LOW
            else:
                return QOS_MEDIUM

        return QOS_LOW

    def _adapt_flow_qos(self, flow_key, src_mac, dst_mac):
        current_qos = self.traffic_priority.get(flow_key, QOS_MEDIUM)
        src_dpid = self.mac_to_dpid.get(src_mac)
        if src_dpid is None:
            return

        port_no = self.mac_to_port.get(src_dpid, {}).get(src_mac)
        if port_no is None:
            return

        port_data = self.port_stats.get(src_dpid, {}).get(port_no)
        if port_data is None:
            return

        tx = port_data.get('tx_bytes', 0)

        new_qos = current_qos
        if tx == 0 and current_qos != QOS_LOW:
            new_qos = QOS_LOW
        elif tx > 0 and current_qos == QOS_LOW:
            new_qos = QOS_MEDIUM

        if new_qos != current_qos:
            self.traffic_priority[flow_key] = new_qos
            self.logger.info("[QoS-ADAPT] %s->%s  %s → %s",
                             src_mac[-5:], dst_mac[-5:],
                             current_qos.upper(), new_qos.upper())

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp     = ev.msg.datapath
        ofp    = dp.ofproto
        parser = dp.ofproto_parser
        self.datapaths[dp.id] = dp

        self._add_flow(dp, 0, parser.OFPMatch(), [])
        self._add_flow(dp, 1,
            parser.OFPMatch(eth_type=ether_types.ETH_TYPE_ARP),
            [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])
        self._add_flow(dp, 1,
            parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP),
            [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])

        dp.send_msg(parser.OFPPortDescStatsRequest(dp, 0))
        self.logger.info("[SWITCH] Connected dpid=%016x", dp.id)

    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply, MAIN_DISPATCHER)
    def port_desc_reply_handler(self, ev):
        dpid = ev.msg.datapath.id
        self.all_ports.setdefault(dpid, set())
        for p in ev.msg.body:
            if p.port_no < ev.msg.datapath.ofproto.OFPP_MAX:
                self.all_ports[dpid].add(p.port_no)
        self.logger.info("[PORTS] Switch S%d has ports: %s",
                         dpid, self.all_ports[dpid])

    @set_ev_cls(event.EventSwitchEnter)
    def switch_enter(self, ev):
        self._update_topology()

    @set_ev_cls(event.EventLinkAdd)
    def link_add(self, ev):
        self._update_topology()

    def _update_topology(self):
        self.graph.clear()
        self.switch_ports = {}

        for sw in get_switch(self, None):
            self.graph.add_node(sw.dp.id)
            self.switch_ports[sw.dp.id] = set()

        for lk in get_link(self, None):
            self.graph.add_edge(lk.src.dpid, lk.dst.dpid, port=lk.src.port_no)
            self.switch_ports.setdefault(lk.src.dpid, set())
            self.switch_ports[lk.src.dpid].add(lk.src.port_no)

            norm_key = self._normalize_link(lk.src.dpid, lk.dst.dpid)
            if norm_key not in self.link_load:
                self.link_load[norm_key] = 0

        self.logger.info("[TOPO] %d switches, %d links",
                         self.graph.number_of_nodes(),
                         self.graph.number_of_edges())

    def _get_path_for_priority(self, src_dpid, dst_dpid, priority):
        try:
            all_paths = list(nx.all_simple_paths(
                self.graph, src_dpid, dst_dpid, cutoff=6))
            if not all_paths:
                return None

            free_paths = [p for p in all_paths
                          if not self._path_uses_congested_link(p)]
            candidate_paths = free_paths if free_paths else all_paths

            if priority == QOS_HIGH:
                chosen = min(candidate_paths, key=len)
            elif priority == QOS_MEDIUM:
                best, best_score = None, float('inf')
                for p in candidate_paths:
                    score = self._get_path_cost(p)
                    if score < best_score:
                        best_score, best = score, p
                chosen = best
            else:
                best, best_score = None, float('inf')
                for p in all_paths:
                    score = self._get_path_cost(p)
                    weighted = score * 10 + len(p)
                    if weighted < best_score:
                        best_score, best = weighted, p
                chosen = best

            return chosen

        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def _get_path_cost(self, path):
        cost = 0
        for i in range(len(path) - 1):
            norm_key = self._normalize_link(path[i], path[i + 1])
            flow_load = self.link_load.get(norm_key, 0)
            bps       = self.link_bps.get(norm_key, 0)

            flow_ratio = flow_load / max(CONGESTION_FLOW_THRESHOLD, 1)
            bps_ratio  = bps       / max(CONGESTION_BPS_THRESHOLD,  1)

            combined = ALPHA * flow_ratio + BETA * bps_ratio
            cost += combined * 100 + 1
        return cost

    def _path_uses_congested_link(self, path):
        for i in range(len(path) - 1):
            if self._normalize_link(path[i], path[i + 1]) in self.congested_links:
                return True
        return False

    def _get_load_balanced_path(self, src, dst):
        try:
            paths = list(nx.all_simple_paths(self.graph, src, dst, cutoff=5))
            if not paths:
                return None
            best, best_score = None, float('inf')
            for p in paths:
                score = self._get_path_cost(p)
                if score < best_score:
                    best_score, best = score, p
            return best
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def _update_link_load(self, path):
        for i in range(len(path) - 1):
            norm_key = self._normalize_link(path[i], path[i + 1])
            self.link_load[norm_key] = self.link_load.get(norm_key, 0) + 1

    def _decrease_link_load(self, path):
        for i in range(len(path) - 1):
            norm_key = self._normalize_link(path[i], path[i + 1])
            self.link_load[norm_key] = max(0, self.link_load.get(norm_key, 0) - 1)

    def _monitor_loop(self):
        while True:
            hub.sleep(CONGESTION_POLL_INTERVAL)
            for dp in self.datapaths.values():
                dp.send_msg(dp.ofproto_parser.OFPFlowStatsRequest(dp))
                dp.send_msg(dp.ofproto_parser.OFPPortStatsRequest(
                    dp, 0, dp.ofproto.OFPP_ANY))
            hub.sleep(1)
            self._detect_and_handle_congestion()
            self._update_qos_stats()
            self._print_monitoring_report()

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        dpid = ev.msg.datapath.id
        self.flow_stats[dpid] = [
            {'packets': s.packet_count,
             'bytes':   s.byte_count,
             'duration': s.duration_sec}
            for s in ev.msg.body if s.priority >= 2
        ]

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, ev):
        dpid = ev.msg.datapath.id
        self.port_stats[dpid] = {
            s.port_no: {
                'tx_bytes':   s.tx_bytes,
                'rx_bytes':   s.rx_bytes,
                'tx_packets': s.tx_packets,
                'rx_packets': s.rx_packets
            }
            for s in ev.msg.body
            if s.port_no != 0xfffffffe
        }

    def _detect_and_handle_congestion(self):
        now     = time.time()
        elapsed = max(now - self.last_monitor_time, 1)
        self.last_monitor_time = now

        newly_congested = set()

        link_bps_candidate = {}

        for dpid, ports in self.port_stats.items():
            prev    = self.prev_port_stats.get(dpid, {})
            sw_pts  = self.switch_ports.get(dpid, set())

            for port_no, stats in ports.items():
                if port_no not in sw_pts:
                    continue

                prev_s = prev.get(port_no)
                if prev_s:
                    tx_delta = stats['tx_bytes'] - prev_s.get('tx_bytes', 0)
                    rx_delta = stats['rx_bytes'] - prev_s.get('rx_bytes', 0)
                    bps      = (tx_delta + rx_delta) / elapsed

                    for (src, dst), edata in self.graph.edges.items():
                        if (src == dpid and edata.get('port') == port_no) or \
                           (dst == dpid and edata.get('port') == port_no):
                            norm_key = self._normalize_link(src, dst)
                            if bps > link_bps_candidate.get(norm_key, 0):
                                link_bps_candidate[norm_key] = bps
                            break

            self.prev_port_stats[dpid] = {p: dict(s) for p, s in ports.items()}

        self.link_bps.update(link_bps_candidate)

        for (s1, s2), load in self.link_load.items():
            norm_key   = (s1, s2)
            flow_ratio = load / max(CONGESTION_FLOW_THRESHOLD, 1)
            bps        = self.link_bps.get(norm_key, 0)
            bps_ratio  = bps  / max(CONGESTION_BPS_THRESHOLD, 1)

            score = ALPHA * flow_ratio + BETA * bps_ratio

            if score >= CONGESTION_SCORE_THRESHOLD:
                newly_congested.add(norm_key)
                self.logger.warning(
                    "[CONGESTION] S%d<->S%d  score=%.2f "
                    "(flows=%d/%.0f KB/s  α*%.2f+β*%.2f)",
                    s1, s2, score, load, bps / 1024,
                    flow_ratio, bps_ratio)

        newly_added   = newly_congested - self.congested_links
        newly_cleared = self.congested_links - newly_congested
        self.congested_links = newly_congested

        if newly_added:
            self.logger.warning("[CONGESTION] New: %s",
                                [list(l) for l in newly_added])
            self._reroute_congested_flows(newly_added)

        if newly_cleared:
            self.logger.info("[CONGESTION] Cleared: %s",
                             [list(l) for l in newly_cleared])

    def _should_reroute(self, flow_key, old_path, new_path, priority):
        if not new_path or new_path == old_path:
            return False

        now = time.time()

        if now - self.last_reroute_time.get(flow_key, 0) < REROUTE_COOLDOWN:
            return False

        history = self.flow_path_history.get(flow_key, [])
        recent_reroutes = sum(
            1 for h in history
            if now - h['time'] < REROUTE_WINDOW
        )
        if recent_reroutes >= MAX_REROUTES_PER_WINDOW:
            self.logger.debug(
                "[REROUTE-BLOCK] %s oscillation guard (%d reroutes in %ds)",
                flow_key, recent_reroutes, REROUTE_WINDOW)
            return False

        if priority == QOS_HIGH:
            self.last_reroute_time[flow_key] = now
            return True

        old_len = len(old_path)
        new_len = len(new_path)

        if new_len < old_len:
            self.last_reroute_time[flow_key] = now
            return True
        elif new_len == old_len:
            old_cost = self._get_path_cost(old_path)
            new_cost = self._get_path_cost(new_path)
            if old_cost > 0:
                improvement = (old_cost - new_cost) / old_cost
                if improvement >= REROUTE_THRESHOLD:
                    self.last_reroute_time[flow_key] = now
                    return True
            return random.random() < 0.1
        else:
            old_cost = self._get_path_cost(old_path)
            new_cost = self._get_path_cost(new_path)
            if old_cost > 0 and new_cost < old_cost * 0.5:
                self.last_reroute_time[flow_key] = now
                return True
            return False

    def _reroute_congested_flows(self, congested_set):
        priority_order = {QOS_HIGH: 0, QOS_MEDIUM: 1, QOS_LOW: 2}

        candidates = []
        for flow_key, path in list(self.flow_to_path.items()):
            for i in range(len(path) - 1):
                if self._normalize_link(path[i], path[i + 1]) in congested_set:
                    candidates.append(flow_key)
                    break

        candidates.sort(key=lambda k: priority_order.get(
            self.traffic_priority.get(k, QOS_MEDIUM), 1))

        rerouted = 0
        for flow_key in candidates:
            src_mac, dst_mac = flow_key
            old_path = self.flow_to_path.get(flow_key)
            if not old_path:
                continue

            src_dpid = self.mac_to_dpid.get(src_mac)
            dst_dpid = self.mac_to_dpid.get(dst_mac)
            if src_dpid is None or dst_dpid is None:
                continue

            priority = self.traffic_priority.get(flow_key, QOS_MEDIUM)
            new_path = self._get_path_for_priority(src_dpid, dst_dpid, priority)

            if self._should_reroute(flow_key, old_path, new_path, priority):
                self._decrease_link_load(old_path)
                self._update_link_load(new_path)
                self.flow_to_path[flow_key] = new_path

                self.flow_path_history.setdefault(flow_key, [])
                self.flow_path_history[flow_key].append({
                    'time':   time.time(),
                    'path':   new_path,
                    'reason': 'congestion'
                })
                self.flow_path_history[flow_key] = \
                    self.flow_path_history[flow_key][-10:]

                self._reinstall_path(new_path, src_mac, dst_mac, priority)
                rerouted += 1
                self.reroute_count += 1
                self.reroute_timestamps.append(time.time())
                self.logger.info(
                    "[REROUTE] %s->%s [%s] old=%s new=%s",
                    src_mac[-5:], dst_mac[-5:], priority.upper(),
                    old_path, new_path)

        if rerouted:
            self.logger.info("[REROUTE] %d flows rerouted (total=%d)",
                             rerouted, self.reroute_count)

    def _reinstall_path(self, path, src_mac, dst_mac, priority):
        of_priority = OF_PRIORITY.get(priority, 2)

        for i, dpid in enumerate(path):
            dp = self.datapaths.get(dpid)
            if dp is None:
                continue
            parser, ofp = dp.ofproto_parser, dp.ofproto

            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                eth_src=src_mac,
                eth_dst=dst_mac)

            dp.send_msg(parser.OFPFlowMod(
                datapath=dp,
                command=ofp.OFPFC_DELETE,
                priority=of_priority,
                match=match,
                out_port=ofp.OFPP_ANY,
                out_group=ofp.OFPG_ANY))

            if i == len(path) - 1:
                out_port = self.mac_to_port.get(dpid, {}).get(dst_mac)
                if out_port is None:
                    continue
            else:
                edge = self.graph.get_edge_data(dpid, path[i + 1])
                if edge is None:
                    continue
                out_port = edge['port']

            self._add_flow(dp, of_priority, match,
                           [parser.OFPActionOutput(out_port)],
                           priority_qos=priority)

    def _update_qos_stats(self):
        self.qos_stats = {QOS_HIGH: 0, QOS_MEDIUM: 0, QOS_LOW: 0}
        for qos_level in self.traffic_priority.values():
            if qos_level in self.qos_stats:
                self.qos_stats[qos_level] += 1

    def _print_monitoring_report(self):
        elapsed = int(time.time() - self.start_time)

        now = time.time()
        reroutes_last_min = sum(
            1 for t in self.reroute_timestamps if now - t < 60)

        total_flows   = self.flow_counter
        total_pkts    = sum(
            sum(f['packets'] for f in flows)
            for flows in self.flow_stats.values())
        avg_duration  = 0
        all_durations = [
            f['duration']
            for flows in self.flow_stats.values()
            for f in flows if f['duration'] > 0]
        if all_durations:
            avg_duration = sum(all_durations) / len(all_durations)

        self.logger.info("")
        self.logger.info("=" * 60)
        self.logger.info(" TRAFFIC MONITORING   uptime=%ds", elapsed)
        self.logger.info("=" * 60)
        self.logger.info("  Flows installed    : %d", self.flow_counter)
        self.logger.info("  Active paths       : %d", len(self.flow_to_path))
        self.logger.info("  Switches           : %d", len(self.datapaths))
        self.logger.info("  Known hosts        : %d", len(self.hosts))
        self.logger.info("  Total reroutes     : %d", self.reroute_count)
        self.logger.info("  Reroutes/min       : %d", reroutes_last_min)
        self.logger.info("  Avg flow duration  : %.1fs", avg_duration)
        self.logger.info("  Total packets seen : %d", total_pkts)
        self.logger.info("  Congested links    : %s",
                         [list(l) for l in self.congested_links] or "none")
        self.logger.info("  QoS HIGH/MED/LOW   : %d / %d / %d",
                         self.qos_stats.get(QOS_HIGH, 0),
                         self.qos_stats.get(QOS_MEDIUM, 0),
                         self.qos_stats.get(QOS_LOW, 0))

        self.logger.info("\n  [FLOW STATS]")
        for dpid, flows in self.flow_stats.items():
            self.logger.info("  S%d -> %d flows | %d pkts | %d bytes",
                dpid, len(flows),
                sum(f['packets'] for f in flows),
                sum(f['bytes']   for f in flows))

        self.logger.info("\n  [PORT STATS]")
        for dpid, ports in self.port_stats.items():
            self.logger.info("  Switch S%d:", dpid)
            for pno, s in ports.items():
                tag = "SW" if pno in self.switch_ports.get(dpid, set()) else "HOST"
                self.logger.info(
                    "    Port%d[%s] TX:%dB RX:%dB", pno, tag,
                    s['tx_bytes'], s['rx_bytes'])

        self.logger.info("\n  [LINK LOAD & CONGESTION SCORE]")
        for (s1, s2), load in sorted(self.link_load.items()):
            bps   = self.link_bps.get((s1, s2), 0)
            score = (ALPHA * load / max(CONGESTION_FLOW_THRESHOLD, 1) +
                     BETA  * bps  / max(CONGESTION_BPS_THRESHOLD, 1))
            status = " *** CONGESTED ***" \
                if (s1, s2) in self.congested_links else ""
            self.logger.info(
                "  S%d<->S%d : %d flows | %.1f KB/s | score=%.2f%s",
                s1, s2, load, bps / 1024, score, status)

        self.logger.info("\n  [ACTIVE PATHS + QoS]")
        for (sm, dm), path in self.flow_to_path.items():
            prio = self.traffic_priority.get((sm, dm), QOS_MEDIUM)
            history_count = len(self.flow_path_history.get((sm, dm), []))
            self.logger.info("  %s->%s [%s] path=%s reroutes=%d",
                             sm[-5:], dm[-5:], prio.upper(),
                             path, history_count)
        self.logger.info("=" * 60)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        try:
            msg    = ev.msg
            dp     = msg.datapath
            in_port = msg.match['in_port']
            dpid   = dp.id

            pkt = packet.Packet(msg.data)
            eth = pkt.get_protocol(ethernet.ethernet)
            if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
                return

            src_mac = eth.src
            dst_mac = eth.dst

            if in_port in self.switch_ports.get(dpid, set()):
                return

            self.mac_to_port.setdefault(dpid, {})
            self.mac_to_port[dpid][src_mac] = in_port
            self.mac_to_dpid[src_mac] = dpid

            if src_mac not in self.hosts:
                self.hosts[src_mac] = {'dpid': dpid, 'port': in_port, 'ip': None}

            arp_pkt = pkt.get_protocol(arp.arp)
            if arp_pkt:
                self._handle_arp(dp, in_port, arp_pkt)
                return

            ip_pkt   = pkt.get_protocol(ipv4.ipv4)
            tcp_pkt  = pkt.get_protocol(tcp.tcp)
            udp_pkt  = pkt.get_protocol(udp.udp)
            icmp_pkt = pkt.get_protocol(icmp.icmp)

            protocol = None
            src_port = dst_port = None
            src_ip   = dst_ip   = None
            pkt_len  = len(msg.data)

            if ip_pkt:
                src_ip = ip_pkt.src
                dst_ip = ip_pkt.dst

            if icmp_pkt:
                protocol = "ICMP"
            elif tcp_pkt:
                protocol = "TCP"
                src_port = tcp_pkt.src_port
                dst_port = tcp_pkt.dst_port
            elif udp_pkt:
                protocol = "UDP"
                src_port = udp_pkt.src_port
                dst_port = udp_pkt.dst_port

            if dst_mac in self.mac_to_dpid:
                dst_dpid       = self.mac_to_dpid[dst_mac]
                flow_key       = (src_mac, dst_mac)
                unique_flow_id = (src_ip, dst_ip, protocol,
                                  src_port, dst_port)

                if protocol:
                    new_priority = self.classify_qos(
                        pkt_len, protocol, src_port, dst_port)
                else:
                    new_priority = QOS_MEDIUM

                if unique_flow_id not in self.flow_qos:
                    self.flow_qos[unique_flow_id] = new_priority

                if flow_key not in self.flow_to_path:
                    self.traffic_priority[flow_key] = new_priority
                    path = self._get_path_for_priority(
                        dpid, dst_dpid, new_priority)
                    if path:
                        self.flow_to_path[flow_key] = path
                        self._update_link_load(path)
                        self.flow_counter += 1
                        self.logger.info(
                            "[FLOW] %s->%s [%s] path=%s "
                            "(len=%d proto=%s sport=%s dport=%s)",
                            src_mac[-5:], dst_mac[-5:],
                            new_priority.upper(), path,
                            pkt_len, protocol, src_port, dst_port)
                else:
                    old_priority = self.traffic_priority.get(
                        flow_key, QOS_HIGH)
                    priority_rank = {QOS_HIGH: 2, QOS_MEDIUM: 1, QOS_LOW: 0}
                    if priority_rank[new_priority] < priority_rank[old_priority]:
                        self.traffic_priority[flow_key] = new_priority
                        self.logger.info(
                            "[QoS-UPDATE] %s->%s  %s -> %s  (proto=%s)",
                            src_mac[-5:], dst_mac[-5:],
                            old_priority.upper(), new_priority.upper(),
                            protocol)

                path = self.flow_to_path.get(flow_key)
                if path:
                    priority = self.traffic_priority.get(flow_key, QOS_MEDIUM)
                    self._install_path_and_send(
                        path, src_mac, dst_mac, msg, in_port, priority)

        except Exception as e:
            self.logger.exception("[ERROR] packet_in: %s", e)

    def _handle_arp(self, dp, in_port, arp_pkt):
        src_ip  = arp_pkt.src_ip
        src_mac = arp_pkt.src_mac
        dst_ip  = arp_pkt.dst_ip

        self.ip_to_mac[src_ip] = src_mac
        if src_mac in self.hosts:
            self.hosts[src_mac]['ip'] = src_ip

        self.logger.info("[ARP] learn %s -> %s", src_ip, src_mac)

        if arp_pkt.opcode == arp.ARP_REQUEST:
            if dst_ip in self.ip_to_mac:
                self._send_arp_reply(dp, in_port,
                    self.ip_to_mac[dst_ip], dst_ip, src_mac, src_ip)
            else:
                self._flood_arp_all_host_ports(arp_pkt, dp.id, in_port)

    def _flood_arp_all_host_ports(self, arp_pkt, src_dpid, in_port):
        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(
            ethertype=ether_types.ETH_TYPE_ARP,
            dst='ff:ff:ff:ff:ff:ff', src=arp_pkt.src_mac))
        pkt.add_protocol(arp.arp(
            opcode=arp.ARP_REQUEST,
            src_mac=arp_pkt.src_mac, src_ip=arp_pkt.src_ip,
            dst_mac='00:00:00:00:00:00', dst_ip=arp_pkt.dst_ip))
        pkt.serialize()

        for dpid, dp in self.datapaths.items():
            ofp    = dp.ofproto
            parser = dp.ofproto_parser
            sw_pts = self.switch_ports.get(dpid, set())
            all_pts = self.all_ports.get(dpid, set())
            for port_no in all_pts:
                if port_no in sw_pts:
                    continue
                if dpid == src_dpid and port_no == in_port:
                    continue
                dp.send_msg(parser.OFPPacketOut(
                    datapath=dp,
                    buffer_id=ofp.OFP_NO_BUFFER,
                    in_port=ofp.OFPP_CONTROLLER,
                    actions=[parser.OFPActionOutput(port_no)],
                    data=pkt.data))

    def _send_arp_reply(self, dp, port, src_mac, src_ip, dst_mac, dst_ip):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(
            ethertype=ether_types.ETH_TYPE_ARP,
            dst=dst_mac, src=src_mac))
        pkt.add_protocol(arp.arp(
            opcode=arp.ARP_REPLY,
            src_mac=src_mac, src_ip=src_ip,
            dst_mac=dst_mac, dst_ip=dst_ip))
        pkt.serialize()
        dp.send_msg(parser.OFPPacketOut(
            datapath=dp, buffer_id=ofp.OFP_NO_BUFFER,
            in_port=ofp.OFPP_CONTROLLER,
            actions=[parser.OFPActionOutput(port)],
            data=pkt.data))
        self.logger.info("[ARP] proxy: %s is-at %s", src_ip, src_mac)

    def _install_path_and_send(self, path, src_mac, dst_mac,
                               msg, in_port, priority=QOS_MEDIUM):
        of_priority = OF_PRIORITY.get(priority, 2)

        for i, dpid in enumerate(path):
            dp = self.datapaths.get(dpid)
            if dp is None:
                continue
            parser, ofp = dp.ofproto_parser, dp.ofproto

            if i == len(path) - 1:
                out_port = self.mac_to_port.get(dpid, {}).get(dst_mac)
                if out_port is None:
                    continue
            else:
                edge = self.graph.get_edge_data(dpid, path[i + 1])
                if edge is None:
                    continue
                out_port = edge['port']

            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                eth_src=src_mac,
                eth_dst=dst_mac)

            self._add_flow(dp, of_priority, match,
                           [parser.OFPActionOutput(out_port)],
                           priority_qos=priority)

            if i == 0:
                dp.send_msg(parser.OFPPacketOut(
                    datapath=dp,
                    buffer_id=msg.buffer_id,
                    in_port=in_port,
                    actions=[parser.OFPActionOutput(out_port)],
                    data=msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None))

    def _add_flow(self, dp, priority, match, actions, priority_qos=None):
        parser, ofp = dp.ofproto_parser, dp.ofproto

        idle_timeout = OF_IDLE_TIMEOUT.get(priority_qos, 0) if priority_qos else 0
        hard_timeout = OF_HARD_TIMEOUT.get(priority_qos, 0) if priority_qos else 0

        dp.send_msg(parser.OFPFlowMod(
            datapath=dp,
            priority=priority,
            match=match,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
            instructions=[parser.OFPInstructionActions(
                ofp.OFPIT_APPLY_ACTIONS, actions)]))

    def get_dashboard_data(self):
        uptime = int(time.time() - self.start_time)
        self._update_qos_stats()

        now = time.time()
        reroutes_last_min = sum(
            1 for t in self.reroute_timestamps if now - t < 60)

        all_durations = [
            f['duration']
            for flows in self.flow_stats.values()
            for f in flows if f['duration'] > 0]
        avg_duration = (sum(all_durations) / len(all_durations)
                        if all_durations else 0)

        all_pkts = sum(
            sum(f['packets'] for f in flows)
            for flows in self.flow_stats.values())

        oscillation_flows = sum(
            1 for history in self.flow_path_history.values()
            if len([h for h in history if now - h['time'] < REROUTE_WINDOW])
               >= MAX_REROUTES_PER_WINDOW)

        switch_nodes = [{'id': f'S{d}', 'dpid': d, 'type': 'switch'}
                        for d in self.datapaths]
        host_nodes = [
            {'id': info['ip'] or mac[-8:],
             'mac': mac, 'ip': info['ip'],
             'dpid': info['dpid'], 'port': info['port'],
             'type': 'host'}
            for mac, info in self.hosts.items()
        ]

        seen = set()
        sw_links = []
        for (s1, s2), load in self.link_load.items():
            key = (s1, s2)
            if key not in seen:
                seen.add(key)
                bps   = self.link_bps.get(key, 0)
                score = (ALPHA * load / max(CONGESTION_FLOW_THRESHOLD, 1) +
                         BETA  * bps  / max(CONGESTION_BPS_THRESHOLD, 1))
                sw_links.append({
                    'source':    f'S{s1}',
                    'target':    f'S{s2}',
                    'load':      load,
                    'bps':       round(bps / 1024, 1),
                    'score':     round(score, 2),
                    'congested': key in self.congested_links
                })

        switch_stats = []
        for dpid in self.datapaths:
            flows = self.flow_stats.get(dpid, [])
            ports = self.port_stats.get(dpid, {})
            switch_stats.append({
                'id':       f'S{dpid}',
                'flows':    len(flows),
                'packets':  sum(f['packets'] for f in flows),
                'bytes':    sum(f['bytes']   for f in flows),
                'tx_bytes': sum(s['tx_bytes'] for s in ports.values()),
                'rx_bytes': sum(s['rx_bytes'] for s in ports.values()),
            })

        return {
            'uptime':             uptime,
            'total_flows':        self.flow_counter,
            'active_paths':       len(self.flow_to_path),
            'switches':           len(self.datapaths),
            'hosts':              len(self.hosts),
            'reroute_count':      self.reroute_count,
            'reroutes_last_min':  reroutes_last_min,
            'avg_flow_duration':  round(avg_duration, 1),
            'total_packets':      all_pkts,
            'oscillation_flows':  oscillation_flows,
            'congested_links':    [list(l) for l in self.congested_links],
            'qos_counts':         self.qos_stats,
            'switch_nodes':       switch_nodes,
            'host_nodes':         host_nodes,
            'sw_links':           sw_links,
            'switch_stats':       switch_stats,
            'flow_paths': [
                {
                    'src':      sm[-8:],
                    'dst':      dm[-8:],
                    'path':     p,
                    'priority': self.traffic_priority.get((sm, dm), QOS_MEDIUM),
                    'reroutes': len(self.flow_path_history.get((sm, dm), []))
                }
                for (sm, dm), p in self.flow_to_path.items()
            ],
            'ip_to_mac': self.ip_to_mac,
        }


class DashboardController(ControllerBase):
    def __init__(self, req, link, data, **config):
        super(DashboardController, self).__init__(req, link, data, **config)
        self.switch_app = data['switch_app']

    @route('dashboard', '/stats', methods=['GET'])
    def get_stats(self, req, **kwargs):
        from webob import Response
        body = json.dumps(self.switch_app.get_dashboard_data())
        return Response(
            content_type='application/json',
            charset='utf-8',
            headers={'Access-Control-Allow-Origin': '*'},
            body=body)
