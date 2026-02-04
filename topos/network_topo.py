"""
Topologie réseau pour détection d'intrusions
3 switches en arbre, 5 hôtes
"""
from mininet.topo import Topo

class SecurityTopo(Topo):
    """
    Topologie :
    
              s1 (Core)
             /  \\
           s2    s3 (Aggregation)
          / \\    / 
        h1  h2  h3  
        
    h4, h5 : Attaquants potentiels
    """
    
    def build(self):
        # Core switch
        s1 = self.addSwitch('s1')
        
        # Aggregation switches
        s2 = self.addSwitch('s2')
        s3 = self.addSwitch('s3')
        
        # Hosts normaux
        h1 = self.addHost('h1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
        h2 = self.addHost('h2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
        h3 = self.addHost('h3', ip='10.0.0.3/24', mac='00:00:00:00:00:03')
        
        # Hosts attaquants
        h4 = self.addHost('h4', ip='10.0.0.4/24', mac='00:00:00:00:00:04')
        h5 = self.addHost('h5', ip='10.0.0.5/24', mac='00:00:00:00:00:05')
        
        # Links switches
        self.addLink(s1, s2, bw=100)  # 100 Mbps
        self.addLink(s1, s3, bw=100)
        
        # Links hosts
        self.addLink(h1, s2, bw=10)
        self.addLink(h2, s2, bw=10)
        self.addLink(h3, s3, bw=10)
        self.addLink(h4, s2, bw=10)
        self.addLink(h5, s3, bw=10)

topos = {'security': SecurityTopo}