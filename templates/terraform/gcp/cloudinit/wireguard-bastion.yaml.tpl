#cloud-config
# WireGuard server bootstrap for the PurpleForge bastion (GCP).
# Generates the WireGuard keypair on first boot (never transits Terraform state)
# and masquerades both WireGuard tunnel traffic and private-subnet egress out
# to the internet (so private Windows/Linux VMs need no Cloud NAT).
runcmd:
  - |
    if ! command -v wg >/dev/null 2>&1; then
      apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard-tools
    fi
    umask 077
    wg genkey | tee /etc/wireguard/privatekey | wg pubkey > /etc/wireguard/publickey
    PRIVKEY=$(cat /etc/wireguard/privatekey)
    WANIF=$(ip route show default | awk '{print $5; exit}')
    cat > /etc/wireguard/wg0.conf <<WGCONF
    [Interface]
    Address = ${tunnel_cidr}
    ListenPort = ${wireguard_port}
    PrivateKey = $PRIVKEY
    # Drop mirrored east-west VPC traffic (GCP Packet Mirroring) so ip_forward
    # never loops mirrored packets back into the VPC. Zeek sniffs via AF_PACKET
    # before netfilter, so passive telemetry is unaffected.
    PostUp = iptables -I FORWARD 1 -i $WANIF -s ${vpc_cidr} -d ${vpc_cidr} -j DROP
    PostDown = iptables -D FORWARD -i $WANIF -s ${vpc_cidr} -d ${vpc_cidr} -j DROP
    # Tunnel clients reach the VPC:
    PostUp = iptables -t nat -A POSTROUTING -s ${tunnel_cidr} -d ${vpc_cidr} -j MASQUERADE
    PostDown = iptables -t nat -D POSTROUTING -s ${tunnel_cidr} -d ${vpc_cidr} -j MASQUERADE
    # NAT the private domain subnets' egress out to the internet gateway (never intra-VPC):
    PostUp = iptables -t nat -A POSTROUTING -s ${vpc_cidr} ! -d ${vpc_cidr} -o $WANIF -j MASQUERADE
    PostDown = iptables -t nat -D POSTROUTING -s ${vpc_cidr} ! -d ${vpc_cidr} -o $WANIF -j MASQUERADE
    WGCONF
    chmod 600 /etc/wireguard/wg0.conf
  - sysctl -w net.ipv4.ip_forward=1
  - sed -i 's/^#net.ipv4.ip_forward=1/net.ipv4.ip_forward=1/' /etc/sysctl.conf
  - systemctl enable wg-quick@wg0
  - systemctl start wg-quick@wg0
