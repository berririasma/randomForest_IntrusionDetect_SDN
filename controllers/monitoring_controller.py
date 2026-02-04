"""
Contrôleur SDN avec monitoring pour détection d'intrusions
Collecte : bytes, packets, duration, src/dst IP, ports
"""
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp
from ryu.lib import hub
import csv
import time
from datetime import datetime


class MonitoringController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(MonitoringController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        
        # Statistiques
        self.flow_stats = {}
        self.port_stats = {}
        
        # Fichier CSV pour dataset (dans le dossier data/)
        import os
        csv_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'network_traffic.csv')
        os.makedirs(os.path.dirname(csv_path), exist_ok=True)
        self.csv_file = open(csv_path, 'w', newline='')
        self.csv_writer = csv.writer(self.csv_file)
        self.csv_writer.writerow([
            'timestamp', 'src_ip', 'dst_ip', 'src_port', 'dst_port',
            'protocol', 'packet_count', 'byte_count', 'duration',
            'packets_per_second', 'bytes_per_second', 'label'
        ])
        
        # Thread de monitoring
        self.monitor_thread = hub.spawn(self._monitor)
        
        self.logger.info("Monitoring Controller demarre")
        self.logger.info("Collecte de metriques activee")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        self.datapaths[datapath.id] = datapath

        # Table-miss flow
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)
        
        self.logger.info("Switch %s connecte", datapath.id)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None, idle_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        
        if buffer_id:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id,
                                    priority=priority, match=match,
                                    instructions=inst, idle_timeout=idle_timeout)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                    match=match, instructions=inst,
                                    idle_timeout=idle_timeout)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        
        if eth.ethertype == 0x88cc:  # LLDP
            return

        dst = eth.dst
        src = eth.src
        dpid = datapath.id

        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # Installer un flow proactif
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, 1, match, actions, msg.buffer_id, idle_timeout=10)
                return
            else:
                self.add_flow(datapath, 1, match, actions, idle_timeout=10)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    def _monitor(self):
        """Thread de monitoring : demande les stats toutes les 5 secondes"""
        while True:
            for dp in self.datapaths.values():
                self._request_stats(dp)
            hub.sleep(5)

    def _request_stats(self, datapath):
        """Demander les statistiques de flux"""
        parser = datapath.ofproto_parser
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        """Recevoir et traiter les statistiques de flux"""
        body = ev.msg.body
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        for stat in body:
            # Ignorer la règle table-miss
            if stat.priority == 0:
                continue
                
            # Extraire les informations
            match = stat.match
            packet_count = stat.packet_count
            byte_count = stat.byte_count
            duration = stat.duration_sec + stat.duration_nsec / 1e9
            
            if duration > 0:
                packets_per_sec = packet_count / duration
                bytes_per_sec = byte_count / duration
            else:
                packets_per_sec = 0
                bytes_per_sec = 0
            
            # Extraire IPs et ports si disponibles
            src_ip = match.get('ipv4_src', 'unknown')
            dst_ip = match.get('ipv4_dst', 'unknown')
            src_port = match.get('tcp_src', match.get('udp_src', 0))
            dst_port = match.get('tcp_dst', match.get('udp_dst', 0))
            protocol = 'TCP' if 'tcp_src' in match else ('UDP' if 'udp_src' in match else 'OTHER')
            
            # Label par défaut : normal (sera changé manuellement pour les attaques)
            label = 'normal'
            
            # Écrire dans le CSV
            self.csv_writer.writerow([
                timestamp, src_ip, dst_ip, src_port, dst_port,
                protocol, packet_count, byte_count, duration,
                round(packets_per_sec, 2), round(bytes_per_sec, 2), label
            ])
            self.csv_file.flush()
            
            # Log si trafic suspect
            if packets_per_sec > 1000 or bytes_per_sec > 1000000:
                self.logger.warning("ALERTE - Trafic suspect detecte : %s -> %s (%d pps, %d Bps)",
                                   src_ip, dst_ip, packets_per_sec, bytes_per_sec)