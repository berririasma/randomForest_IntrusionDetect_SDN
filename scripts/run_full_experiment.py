#!/usr/bin/env python3
"""
Experience SDN complete - generation trafic normal + attaques
Usage: sudo python3 scripts/run_full_experiment.py
"""
import sys
import os
import time
import argparse
from datetime import datetime
from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.log import setLogLevel, info
from mininet.link import TCLink

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from topos.network_topo import SecurityTopo
from scripts.attack_generator import AttackGenerator

LABEL_FILE = '/tmp/sdn_current_label.txt'


def set_label(label):
    """Change le label pour le dataset"""
    try:
        with open(LABEL_FILE, 'w') as f:
            f.write(label)
        os.chmod(LABEL_FILE, 0o666)
    except:
        pass
    info(f'   [LABEL] -> {label}\n')


class SDNExperiment:
    """Experience SDN avec labellisation"""
    
    def __init__(self, normal_duration=60, attack_duration=20):
        self.normal_duration = normal_duration
        self.attack_duration = attack_duration
        self.net = None
        self.attack_gen = None
        
    def setup(self):
        """Creer et demarrer le reseau"""
        info('*** Creation du reseau\n')
        
        self.net = Mininet(
            topo=SecurityTopo(),
            controller=lambda name: RemoteController(name, ip='127.0.0.1', port=6653),
            link=TCLink,
            autoSetMacs=True,
            autoStaticArp=True
        )
        
        self.net.start()
        self.attack_gen = AttackGenerator(self.net, set_label)
        
        info('*** Attente controleur (5s)\n')
        time.sleep(5)
        
        info('*** Test connectivite\n')
        self.net.pingAll()
        set_label('normal')
        
    def trafic_normal(self, duration=None):
        """Genere du trafic reseau normal"""
        if duration is None:
            duration = self.normal_duration
            
        info(f'\n=== TRAFIC NORMAL ({duration}s) ===\n')
        set_label('normal')
        
        h1, h2, h3, h4 = self.net.get('h1', 'h2', 'h3', 'h4')
        start = time.time()
        
        # Ping en arriere-plan
        h1.cmd('ping -i 0.5 10.0.0.2 > /tmp/ping1.log 2>&1 &')
        h3.cmd('ping -i 0.5 10.0.0.4 > /tmp/ping2.log 2>&1 &')
        
        # Serveurs iperf
        h2.cmd('iperf -s -p 5001 > /tmp/iperf_srv1.log 2>&1 &')
        h4.cmd('iperf -s -p 5002 > /tmp/iperf_srv2.log 2>&1 &')
        time.sleep(2)
        
        # Clients iperf
        iperf_dur = min(30, duration - 10)
        h1.cmd(f'iperf -c 10.0.0.2 -p 5001 -t {iperf_dur} > /tmp/iperf1.log 2>&1 &')
        h3.cmd(f'iperf -c 10.0.0.4 -p 5002 -t {iperf_dur} > /tmp/iperf2.log 2>&1 &')
        
        # Serveur HTTP
        h2.cmd('python3 -m http.server 8080 --directory /tmp > /tmp/http.log 2>&1 &')
        time.sleep(1)
        
        # Requetes HTTP periodiques
        while time.time() - start < duration - 5:
            h1.cmd('curl -s --connect-timeout 1 http://10.0.0.2:8080/ > /dev/null 2>&1 &')
            time.sleep(2)
            
        # Attendre la fin
        remaining = duration - (time.time() - start)
        if remaining > 0:
            time.sleep(remaining)
            
        # Arreter les processus
        for h in [h1, h2, h3, h4]:
            h.cmd('killall ping iperf python3 curl 2>/dev/null')
            
    def lancer_attaques(self):
        """Execute toutes les attaques"""
        info('\n=== PHASE ATTAQUES ===\n')
        
        h1 = self.net.get('h1')
        h1.cmd('ping -i 1 10.0.0.2 > /tmp/bg_ping.log 2>&1 &')  # trafic fond
        
        attaques = [
            ('ICMP Flood', lambda: self.attack_gen.icmp_flood(duration=self.attack_duration)),
            ('TCP SYN Flood', lambda: self.attack_gen.tcp_syn_flood(duration=self.attack_duration)),
            ('UDP Flood', lambda: self.attack_gen.udp_flood(duration=self.attack_duration)),
            ('Flow Table Saturation', lambda: self.attack_gen.flow_table_saturation(num_flows=200, duration=self.attack_duration)),
            ('Scan Horizontal', lambda: self.attack_gen.port_scan_horizontal(duration=self.attack_duration)),
            ('Scan Vertical', lambda: self.attack_gen.port_scan_vertical(duration=self.attack_duration)),
            ('Scan Stealth', lambda: self.attack_gen.port_scan_stealth(duration=self.attack_duration)),
            ('Packet-In Overflow', lambda: self.attack_gen.packet_in_overflow(duration=self.attack_duration)),
        ]
        
        for nom, func in attaques:
            info(f'\n--- ATTAQUE: {nom} ---\n')
            func()
            info('   [PAUSE] 10s\n')
            set_label('normal')
            time.sleep(10)
            
        h1.cmd('killall ping 2>/dev/null')
        
    def stats_finales(self):
        """Affiche les stats finales"""
        info('\n=== STATS FINALES ===\n')
        log = self.attack_gen.get_attack_log()
        info(f'Attaques executees: {len(log)}\n')
        for e in log:
            info(f"  - {e['type']}: {e['attacker']} -> {e['target']}\n")
        self.net.pingAll()
        
    def cleanup(self):
        """Arrete le reseau"""
        if self.net:
            info('\n*** Arret du reseau\n')
            self.net.stop()
        set_label('normal')
            
    def run(self):
        """Execute l'experience complete"""
        try:
            info(f'\n### EXPERIENCE SDN - {datetime.now()} ###\n')
            
            self.setup()
            self.trafic_normal()
            self.lancer_attaques()
            
            info('\n=== RETOUR NORMAL (30s) ===\n')
            set_label('normal')
            self.trafic_normal(duration=30)
            
            self.stats_finales()
            info('\n*** Experience terminee ***\n')
            return 0
            
        except KeyboardInterrupt:
            info('\n*** Interruption ***\n')
            return 1
        except Exception as e:
            info(f'\n*** Erreur: {e} ***\n')
            return 1
        finally:
            self.cleanup()


def main():
    parser = argparse.ArgumentParser(description='Experience SDN')
    parser.add_argument('--duration-normal', type=int, default=60)
    parser.add_argument('--duration-attack', type=int, default=20)
    args = parser.parse_args()
    
    setLogLevel('info')
    exp = SDNExperiment(normal_duration=args.duration_normal, attack_duration=args.duration_attack)
    sys.exit(exp.run())


if __name__ == '__main__':
    main()
