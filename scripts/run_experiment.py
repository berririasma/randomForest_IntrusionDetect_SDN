#!/usr/bin/env python3
"""
Expérience SDN complète : trafic normal + attaques
"""
import sys
import os
import time
from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.log import setLogLevel, info

# Ajouter le dossier parent au path pour importer les topos
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from topos.network_topo import SecurityTopo


class SDNExperiment:
    """Classe pour gérer l'expérience SDN"""
    
    def __init__(self, controller_ip='127.0.0.1', controller_port=6653):
        self.controller_ip = controller_ip
        self.controller_port = controller_port
        self.net = None
        
    def setup_network(self):
        """Créer et démarrer le réseau"""
        info('*** Création du réseau\n')
        self.net = Mininet(
            topo=SecurityTopo(),
            controller=lambda name: RemoteController(
                name, 
                ip=self.controller_ip,
                port=self.controller_port
            ),
            autoSetMacs=True,
            autoStaticArp=True
        )
        
        info('*** Démarrage du réseau\n')
        self.net.start()
        
        info('*** Attente connexion contrôleur (3s)\n')
        time.sleep(3)
        
    def generate_normal_traffic(self):
        """Phase 1 : Générer du trafic normal"""
        info('\n' + '=' * 60 + '\n')
        info('Phase 1 : Trafic normal (30s)\n')
        info('=' * 60 + '\n')
        
        h1 = self.net.get('h1')
        h2 = self.net.get('h2')
        h3 = self.net.get('h3')
        h4 = self.net.get('h4')
        
        # Ping entre hôtes
        info('   > Ping h1 -> h2 (10 paquets)\n')
        h1.cmd('ping -c 10 -i 0.5 10.0.0.2 > /tmp/ping_h1_h2.log 2>&1 &')
        
        info('   > Ping h3 -> h4 (10 paquets)\n')
        h3.cmd('ping -c 10 -i 0.5 10.0.0.4 > /tmp/ping_h3_h4.log 2>&1 &')
        
        # Trafic iperf
        info('   > Demarrage serveur iperf sur h2\n')
        h2.cmd('iperf -s -p 5001 > /tmp/iperf_server.log 2>&1 &')
        
        time.sleep(2)
        
        info('   > Client iperf h1 -> h2 (20s)\n')
        h1.cmd('iperf -c 10.0.0.2 -p 5001 -t 20 > /tmp/iperf_client.log 2>&1 &')
        
        # Attendre que le trafic se termine
        info('   Attente fin du trafic normal...\n')
        time.sleep(25)
        
    def generate_attacks(self):
        """Phase 2 : Générer des attaques"""
        info('\n' + '=' * 60 + '\n')
        info('Phase 2 : Attaques (20s)\n')
        info('=' * 60 + '\n')
        
        h5 = self.net.get('h5')
        
        # Attaque 1 : ICMP Flood
        info('   > Attaque 1 : ICMP Flood (h5 -> h1)\n')
        h5.cmd('ping -f -c 1000 10.0.0.1 > /tmp/attack_icmp_flood.log 2>&1 &')
        
        time.sleep(10)
        
        # Attaque 2 : TCP Flood
        info('   > Attaque 2 : TCP Flood (h5 -> h2)\n')
        h5.cmd('for i in $(seq 1 100); do nc -w 1 10.0.0.2 80 2>/dev/null & done > /tmp/attack_tcp_flood.log 2>&1 &')
        
        time.sleep(10)
        
    def verify_connectivity(self):
        """Phase 3 : Vérifier le retour à la normale"""
        info('\n' + '=' * 60 + '\n')
        info('Phase 3 : Retour au normal (10s)\n')
        info('=' * 60 + '\n')
        
        h1 = self.net.get('h1')
        h3 = self.net.get('h3')
        
        info('   > Ping h1 -> h2\n')
        result = h1.cmd('ping -c 5 10.0.0.2')
        info(result + '\n')
        
        info('   > Ping h3 -> h4\n')
        result = h3.cmd('ping -c 5 10.0.0.4')
        info(result + '\n')
        
        time.sleep(5)
        
    def cleanup(self):
        """Arrêter le réseau"""
        if self.net:
            info('\n*** Arrêt du réseau\n')
            self.net.stop()
            
    def run(self):
        """Exécuter l'expérience complète"""
        try:
            self.setup_network()
            self.generate_normal_traffic()
            self.generate_attacks()
            self.verify_connectivity()
            
            info('\nExperience terminee avec succes\n')
            return 0
            
        except KeyboardInterrupt:
            info('\n*** Interruption utilisateur\n')
            return 1
            
        except Exception as e:
            info(f'\nErreur : {e}\n')
            import traceback
            traceback.print_exc()
            return 1
            
        finally:
            self.cleanup()


def main():
    """Point d'entrée principal"""
    setLogLevel('info')
    
    experiment = SDNExperiment(
        controller_ip='127.0.0.1',
        controller_port=6653
    )
    
    exit_code = experiment.run()
    sys.exit(exit_code)


if __name__ == '__main__':
    main()