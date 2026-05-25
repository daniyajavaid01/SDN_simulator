from mininet.topo import Topo
class SDNTopo(Topo):
    def build(self):
        s1 = self.addSwitch('s1')
        s2 = self.addSwitch('s2')
        s3 = self.addSwitch('s3')
        s4 = self.addSwitch('s4')
        hosts = []
        for i in range(1, 17):
            hosts.append(self.addHost(f'h{i}'))
        for i in range(0, 4):
            self.addLink(hosts[i], s1)
        for i in range(4, 8):
            self.addLink(hosts[i], s2)
        for i in range(8, 12):
            self.addLink(hosts[i], s3)
        for i in range(12, 16):
            self.addLink(hosts[i], s4)
        # Multi-path inter-switch links
        self.addLink(s1, s2)
        self.addLink(s2, s3)
        self.addLink(s3, s4)
        self.addLink(s1, s3)
        self.addLink(s2, s4)
topos = {'sdntopo': (lambda: SDNTopo())}

        

      
