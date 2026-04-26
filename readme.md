# EH-based Firewall Evasion PoC

## Overview

This Proof-of-Concept demonstrates IPv6 firewall evasion through Extension Header (EH) injection using eBPF. The tool injects custom extension headers into outgoing packets at the TC egress hook, enabling traffic to evade firewall rules that inadequately inspect extension headers.

## Environment

+ ubuntu 20.04
+ linux kernel 5.4.180-general
+ clang

> Close tcp checksum offload by `ethtool -K eth0 tx off rx off`
## Setup

install necessary packages
```bash
apt update -y
apt install -y build-essential linux-tools-$(uname -r) linux-headers-$(uname -r) linux-tools-common libelf-dev libcap-dev binutils-dev libbpf-dev pkg-config libz-dev net-tools iputils-ping iproute2 libssl-dev clang llvm g++-multilib
```

mount the necessary filesystems
```bash
mount -t debugfs debugfs /sys/kernel/debug
mount -t bpf /sys/fs/bpf /sys/fs/bpf
```

compile the BPF and USER programs
```bash
make
```

## Get started

Inject EH
```bash
# dst
./inject_eh -i "eth0" -n 60 -f 0 "0000010400000000"
# afrag
./inject_eh -i "eth0" -n 44 -f 0 "0000000001020304"
```

Evade firewall
```bash
ssh [user]@[protected_host]

traceroute -6 [target_host]
```

## Reference

https://github.com/IurmanJ/ebpf-ipv6-exthdr-injection
