#cloud-config
# WireGuard server bootstrap for the PurpleForge bastion (AWS).
# The server keypair is generated locally on first boot (wg genkey/wg pubkey) so
# the private key never transits Terraform state or plan output. Adding lab-user
# peers is a post-deploy operational step — this script only brings up the
# server side with zero peers configured.
#
# This bastion ALSO acts as the NAT instance for the private domain subnets:
# their route tables default-route to this host's ENI (see network.tf), so in
# addition to the tunnel->VPC MASQUERADE it masquerades the whole VPC supernet
# out to the internet gateway. That is what gives the private, public-IP-less
# Windows hosts their egress (e.g. the user_data ConfigureRemotingForAnsible
# download) without a paid NAT Gateway.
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
    # Drop unexpected east-west VPC traffic arriving on WANIF so ip_forward never
    # loops mirrored/stray intra-VPC packets back into the VPC. Zeek sniffs via
    # AF_PACKET before netfilter (and VXLAN UDP 4789 terminates locally), so
    # passive telemetry is unaffected.
    PostUp = iptables -I FORWARD 1 -i $WANIF -s ${vpc_cidr} -d ${vpc_cidr} -j DROP
    PostDown = iptables -D FORWARD -i $WANIF -s ${vpc_cidr} -d ${vpc_cidr} -j DROP
    # Tunnel clients reach the VPC:
    PostUp = iptables -t nat -A POSTROUTING -s ${tunnel_cidr} -d ${vpc_cidr} -j MASQUERADE
    PostDown = iptables -t nat -D POSTROUTING -s ${tunnel_cidr} -d ${vpc_cidr} -j MASQUERADE
    # NAT the private domain subnets' egress out to the internet gateway (never intra-VPC):
    PostUp = iptables -t nat -A POSTROUTING -s ${vpc_cidr} ! -d ${vpc_cidr} -o $WANIF -j MASQUERADE
    PostDown = iptables -t nat -D POSTROUTING -s ${vpc_cidr} ! -d ${vpc_cidr} -o $WANIF -j MASQUERADE
    # Peers are added post-deploy:
    #   wg set wg0 peer <client-pubkey> allowed-ips <client-tunnel-ip>/32
    WGCONF
    chmod 600 /etc/wireguard/wg0.conf
  - sysctl -w net.ipv4.ip_forward=1
  - sed -i 's/^#net.ipv4.ip_forward=1/net.ipv4.ip_forward=1/' /etc/sysctl.conf
  - systemctl enable wg-quick@wg0
  - systemctl start wg-quick@wg0
