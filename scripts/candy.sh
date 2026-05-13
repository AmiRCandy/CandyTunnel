#!/usr/bin/env bash
set -euo pipefail

# CandyTunnel systemd setup script (client/server)

bold() { printf '\033[1m%s\033[0m\n' "$*" > /dev/tty; }
blue() { printf '\033[34m%s\033[0m\n' "$*" > /dev/tty; }
green() { printf '\033[32m%s\033[0m\n' "$*" > /dev/tty; }
yellow() { printf '\033[33m%s\033[0m\n' "$*" > /dev/tty; }
red() { printf '\033[31m%s\033[0m\n' "$*" > /dev/tty; }

banner() {
  blue "============================================================"
  bold "CandyTunnel Systemd Setup"
  blue "============================================================"
}

need_root() {
  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    red "This script must run as root (use sudo)."
    exit 1
  fi
}

prompt() {
  local label="$1"
  local def="$2"
  local input
  if [ -n "$def" ]; then
    printf '%s [%s]: ' "$label" "$def" > /dev/tty
    if ! read -r input < /dev/tty; then
      input=""
    fi
    if [ -z "$input" ]; then
      input="$def"
    fi
  else
    printf '%s: ' "$label" > /dev/tty
    read -r input < /dev/tty
  fi
  printf '%s' "$input"
}

prompt_bool() {
  local label="$1"
  local def="$2"
  local input
  while true; do
    printf '%s [%s] (y/n): ' "$label" "$def" > /dev/tty
    read -r input < /dev/tty
    if [ -z "$input" ]; then
      input="$def"
    fi
    case "$input" in
      y|Y) printf 'true'; return 0 ;;
      n|N) printf 'false'; return 0 ;;
    esac
    printf 'Please answer y or n.\n' > /dev/tty
  done
}

prompt_list() {
  local label="$1"
  local def="$2"
  local input
  printf '%s [%s]: ' "$label" "$def" > /dev/tty
  read -r input < /dev/tty
  if [ -z "$input" ]; then
    input="$def"
  fi
  input="${input// /}"
  printf '%s' "$input"
}

write_list_toml() {
  local list="$1"
  if [ -z "$list" ]; then
    printf "[]"
    return 0
  fi
  IFS=',' read -r -a items <<< "$list"
  printf "["
  local first=1
  for it in "${items[@]}"; do
    if [ -z "$it" ]; then
      continue
    fi
    if [ $first -eq 1 ]; then
      first=0
    else
      printf ", "
    fi
    printf '"%s"' "$it"
  done
  printf "]"
}

validate_protocol() {
  local p="$1"
  case "$p" in
    udp|icmp|quic) return 0 ;;
    *) return 1 ;;
  esac
}

choose_mode() {
  bold "Choose mode"
  printf '  1) client\n' > /dev/tty
  printf '  2) server\n' > /dev/tty
  local sel
  while true; do
    sel=$(prompt "Mode" "1")
    case "$sel" in
      1) echo "client"; return 0 ;;
      2) echo "server"; return 0 ;;
      *) printf 'Please choose 1 or 2.\n' > /dev/tty ;;
    esac
  done
}

choose_action() {
  bold "What do you want to do?"
  printf '  1) New tunnel\n' > /dev/tty
  printf '  2) Show and manage existing tunnels\n' > /dev/tty
  local sel
  while true; do
    sel=$(prompt "Action" "1")
    case "$sel" in
      1) echo "new"; return 0 ;;
      2) echo "manage"; return 0 ;;
      *) printf 'Please choose 1 or 2.\n' > /dev/tty ;;
    esac
  done
}

list_units() {
  ls -1 /etc/systemd/system/candy-tunnel-*.service 2>/dev/null | sed 's#.*/##' | sed 's/\.service$//' || true
}

choose_unit() {
  local units
  units=$(list_units)
  if [ -z "$units" ]; then
    yellow "No CandyTunnel units found."
    echo ""
    return 1
  fi

  bold "Existing tunnels"
  local i=1
  local map=()
  while IFS= read -r u; do
    printf '  %s) %s\n' "$i" "$u" > /dev/tty
    map+=("$u")
    i=$((i + 1))
  done <<< "$units"

  local sel
  while true; do
    sel=$(prompt "Select tunnel" "1")
    if [ "$sel" -ge 1 ] 2>/dev/null && [ "$sel" -le "${#map[@]}" ]; then
      echo "${map[$((sel - 1))]}"
      return 0
    fi
    printf 'Please choose a valid number.\n' > /dev/tty
  done
}

manage_tunnel() {
  local unit
  unit=$(choose_unit) || return 0

  while true; do
    echo
    bold "Manage ${unit}"
    echo "  1) Status"
    echo "  2) Start"
    echo "  3) Stop"
    echo "  4) Restart"
    echo "  5) Enable"
    echo "  6) Disable"
    echo "  7) Logs (follow)"
    echo "  8) Delete tunnel"
    echo "  9) Back"

    local sel
    sel=$(prompt "Action" "1")
    case "$sel" in
      1) systemctl status "$unit" --no-pager || true ;;
      2) systemctl start "$unit" ;;
      3) systemctl stop "$unit" ;;
      4) systemctl restart "$unit" ;;
      5) systemctl enable "$unit" ;;
      6) systemctl disable "$unit" ;;
      7) journalctl -u "$unit" -f ;;
      8)
        yellow "This will stop, disable, and delete ${unit}."
        local confirm
        confirm=$(prompt "Type DELETE to confirm" "")
        if [ "$confirm" = "DELETE" ]; then
          local cfg
          cfg=$(sed -n 's/^ExecStart=.*--config[[:space:]]\+\(.*\)/\1/p' "/etc/systemd/system/${unit}.service" 2>/dev/null || true)
          systemctl stop "$unit" || true
          systemctl disable "$unit" || true
          rm -f "/etc/systemd/system/${unit}.service"
          if [ -n "$cfg" ] && [ -f "$cfg" ]; then
            rm -f "$cfg"
          fi
          systemctl daemon-reload
          green "Deleted ${unit}."
          return 0
        else
          yellow "Delete cancelled."
        fi
        ;;
      9) return 0 ;;
      *) echo "Please choose a valid option." ;;
    esac
  done
}

write_config() {
  local mode="$1"
  local cfg_path="$2"

  bold "Configuration (${mode})"
  local real_ip peer_real_ip spoofed_ip peer_spoofed_ip spoofed_ip_pool
  local uplink_protocol downlink_protocol data_port icmp_id
  local quic_server_name quic_cert quic_key quic_alpn quic_idle_timeout_ms
  local quic_max_data quic_max_stream_data quic_max_streams_bidi
  local enable_multiplex multiplex_flush_ms multiplex_max_payload enable_fec fec_group_size
  local pre_shared_key allowed_peers tunnel_count mtu channel_capacity
  local interface tun_name tun_ip tun_peer_ip tun_netmask tun_mtu
  local forward_ports forward_port

  real_ip=$(prompt "Real IPv4 address" "10.0.0.1")
  peer_real_ip=$(prompt "Peer real IPv4 address" "203.0.113.1")
  spoofed_ip=$(prompt "Spoofed source IP" "8.8.4.4")
  peer_spoofed_ip=$(prompt "Peer spoofed source IP" "1.2.3.4")
  spoofed_ip_pool=$(prompt_list "Spoofed IP pool (comma)" "")

  while true; do
    uplink_protocol=$(prompt "Uplink protocol (udp/icmp/quic)" "udp")
    if validate_protocol "$uplink_protocol"; then break; fi
    printf 'Invalid protocol.\n' > /dev/tty
  done
  while true; do
    downlink_protocol=$(prompt "Downlink protocol (udp/icmp/quic)" "udp")
    if validate_protocol "$downlink_protocol"; then break; fi
    printf 'Invalid protocol.\n' > /dev/tty
  done

  data_port=$(prompt "UDP data port" "51820")
  icmp_id=$(prompt "ICMP identifier (hex or int)" "0x4321")

  if [ "${uplink_protocol}" = "quic" ] || [ "${downlink_protocol}" = "quic" ]; then
    quic_server_name=$(prompt "QUIC server name (SNI)" "candy-spoof")
    quic_cert=$(prompt "QUIC cert path" "/etc/candy-spoof/quic_cert.pem")
    quic_key=$(prompt "QUIC key path" "/etc/candy-spoof/quic_key.pem")
    quic_alpn=$(prompt "QUIC ALPN" "h3")
    quic_idle_timeout_ms=$(prompt "QUIC idle timeout (ms)" "30000")
    quic_max_data=$(prompt "QUIC max data (bytes)" "10000000")
    quic_max_stream_data=$(prompt "QUIC max stream data (bytes)" "1000000")
    quic_max_streams_bidi=$(prompt "QUIC max bidi streams" "64")

    # generate self-signed cert/key if missing
    if [ ! -f "${quic_cert}" ] || [ ! -f "${quic_key}" ]; then
      mkdir -p "$(dirname "${quic_cert}")"
      mkdir -p "$(dirname "${quic_key}")"
      if command -v openssl >/dev/null 2>&1; then
        printf 'Generating self-signed QUIC certificate and key...\n' > /dev/tty
        openssl req -x509 -nodes -newkey rsa:2048 -keyout "${quic_key}" -out "${quic_cert}" -days 365 -subj "/CN=${quic_server_name}" >/dev/null 2>&1 || true
        green "Generated QUIC cert/key: ${quic_cert}, ${quic_key}"
      else
        yellow "OpenSSL not found; please create ${quic_cert} and ${quic_key} manually."
      fi
    fi
  else
    quic_server_name=""
    quic_cert=""
    quic_key=""
    quic_alpn=""
    quic_idle_timeout_ms=0
    quic_max_data=0
    quic_max_stream_data=0
    quic_max_streams_bidi=0
  fi

  enable_multiplex=$(prompt_bool "Enable multiplexing (udp/icmp only)" "n")
  if [ "$enable_multiplex" = "true" ]; then
    multiplex_flush_ms=$(prompt "Mux flush interval (ms)" "2")
    multiplex_max_payload=$(prompt "Mux max payload (bytes)" "1200")
  else
    multiplex_flush_ms=0
    multiplex_max_payload=0
  fi
  enable_fec=$(prompt_bool "Enable XOR FEC (udp/icmp only)" "n")
  if [ "$enable_fec" = "true" ]; then
    fec_group_size=$(prompt "FEC group size" "4")
  else
    fec_group_size=0
  fi

  pre_shared_key=$(prompt "Pre-shared key" "change-this-to-a-random-secret-key-at-least-32-chars")
  allowed_peers=$(prompt_list "Allowed peer IPs (comma)" "")
  tunnel_count=$(prompt "Tunnel count" "4")
  mtu=$(prompt "MTU" "1380")
  channel_capacity=$(prompt "Channel capacity" "4096")

  interface=$(prompt "Network interface" "eth0")
  tun_name=$(prompt "TUN name" "candy0")
  tun_ip=$(prompt "TUN local IP" "10.66.0.2")
  tun_peer_ip=$(prompt "TUN peer IP" "10.66.0.1")
  tun_netmask=$(prompt "TUN netmask" "255.255.255.252")
  tun_mtu=$(prompt "TUN MTU" "1380")

  if [ "$mode" = "client" ]; then
    forward_ports=$(prompt_list "Forward ports (comma, empty=all)" "8080,8443")
  else
    forward_ports=$(prompt_list "Forward ports (required field)" "8080,8443")
  fi
  # Legacy forward port is fixed to 80
  forward_port=80

  mkdir -p "$(dirname "$cfg_path")"

  cat > "$cfg_path" <<EOF
# CandyTunnel ${mode} configuration
role = "${mode}"
real_ip = "${real_ip}"
peer_real_ip = "${peer_real_ip}"
spoofed_ip = "${spoofed_ip}"
peer_spoofed_ip = "${peer_spoofed_ip}"
spoofed_ip_pool = $(write_list_toml "$spoofed_ip_pool")

uplink_protocol = "${uplink_protocol}"
downlink_protocol = "${downlink_protocol}"

data_port = ${data_port}

# Mux/FEC settings (UDP/ICMP only)
enable_multiplex = ${enable_multiplex}
multiplex_flush_ms = ${multiplex_flush_ms}
multiplex_max_payload = ${multiplex_max_payload}
enable_fec = ${enable_fec}
fec_group_size = ${fec_group_size}

icmp_id = ${icmp_id}

quic_server_name = "${quic_server_name}"
quic_cert = "${quic_cert}"
quic_key = "${quic_key}"
quic_alpn = "${quic_alpn}"
quic_idle_timeout_ms = ${quic_idle_timeout_ms}
quic_max_data = ${quic_max_data}
quic_max_stream_data = ${quic_max_stream_data}
quic_max_streams_bidi = ${quic_max_streams_bidi}

pre_shared_key = "${pre_shared_key}"
allowed_peers = $(write_list_toml "$allowed_peers")

tunnel_count = ${tunnel_count}
mtu = ${mtu}
channel_capacity = ${channel_capacity}

interface = "${interface}"
tun_name = "${tun_name}"
tun_ip = "${tun_ip}"
tun_peer_ip = "${tun_peer_ip}"
tun_netmask = "${tun_netmask}"
tun_mtu = ${tun_mtu}

forward_ports = $(write_list_toml "$forward_ports")
forward_port = ${forward_port}
EOF

  green "Wrote config: ${cfg_path}"
}

install_binary() {
  local mode="$1"
  local bin_name="$2"

  bold "Binary setup"
  local src
  src=$(prompt "Path to ${bin_name} binary" "./target/release/${bin_name}")
  if [ ! -f "$src" ]; then
    red "Binary not found: ${src}"
    exit 1
  fi

  install -m 0755 "$src" "/usr/local/bin/${bin_name}"
  green "Installed /usr/local/bin/${bin_name}"
}

write_unit() {
  local mode="$1"
  local bin_name="$2"
  local cfg_path="$3"
  local unit_name="$4"

  cat > "/etc/systemd/system/${unit_name}.service" <<EOF
[Unit]
Description=CandyTunnel ${mode} service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/${bin_name} --config ${cfg_path}
Restart=on-failure
RestartSec=2
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
EOF

  green "Wrote systemd unit: /etc/systemd/system/${unit_name}.service"
}

show_manage_help() {
  local unit="$1"
  echo
  bold "Manage service"
  echo "  systemctl daemon-reload"
  echo "  systemctl enable --now ${unit}"
  echo "  systemctl status ${unit}"
  echo "  systemctl restart ${unit}"
  echo "  systemctl stop ${unit}"
  echo
  bold "View logs"
  echo "  journalctl -u ${unit} -f"
}

main() {
  banner
  need_root

  local action
  action=$(choose_action)
  if [ "$action" = "manage" ]; then
    manage_tunnel
    return 0
  fi

  local mode
  mode=$(choose_mode)

  local tunnel_name
  tunnel_name=$(prompt "Tunnel name" "${mode}1")
  tunnel_name="${tunnel_name// /-}"

  local cfg_dir="/etc/candy-spoof"
  local cfg_path="${cfg_dir}/${mode}-${tunnel_name}.toml"

  local bin_name="candy-tunnel"

  local unit_name="candy-tunnel-${mode}-${tunnel_name}"
  if [ -f "/etc/systemd/system/${unit_name}.service" ]; then
    yellow "Unit ${unit_name} already exists."
    local overwrite
    overwrite=$(prompt_bool "Overwrite" "n")
    if [ "$overwrite" != "true" ]; then
      return 0
    fi
  fi

  write_config "$mode" "$cfg_path"
  install_binary "$mode" "$bin_name"
  write_unit "$mode" "$bin_name" "$cfg_path" "$unit_name"

  systemctl daemon-reload

  green "Setup complete."
  show_manage_help "$unit_name"
}

main "$@"
