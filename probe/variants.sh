#!/bin/bash
cd "$(dirname "$0")/.."; d=$(mktemp -d /tmp/nl.XXXX)
cat > $d/e.plist <<'P'
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.security.virtualization</key><true/></dict></plist>
P
cat > $d/v.c <<'C'
#include <vmnet/vmnet.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
int main(int c, char **v) { (void)c; vmnet_return_t s = 0; int bits = atoi(v[1]);
 vmnet_network_configuration_ref g = vmnet_network_configuration_create(bits & 1 ? VMNET_SHARED_MODE : VMNET_HOST_MODE, &s);
 printf("%s %s %s: config %p %u ", bits&1?"shared":"host", bits&2?"subnet":"", bits&4?"nodhcp":"", (void*)g, s);
 struct in_addr a, m; inet_pton(AF_INET, "10.77.0.1", &a); inet_pton(AF_INET, "255.255.255.0", &m);
 if (bits & 2) printf("subnet %u ", vmnet_network_configuration_set_ipv4_subnet(g, &a, &m));
 if (bits & 4) vmnet_network_configuration_disable_dhcp(g);
 vmnet_network_ref n = vmnet_network_create(g, &s); printf("network %p %u\n", (void*)n, s); return 0; }
C
clang -mmacosx-version-min=26.0 -framework vmnet -o $d/v $d/v.c || exit 1
for b in 0 1 2 6; do $d/v $b; done
echo "with com.apple.security.virtualization:"; codesign -s - -f --entitlements $d/e.plist $d/v
for b in 0 1 2 6; do $d/v $b; done
clang -O2 -Wall -Wextra -Werror -framework vmnet -o $d/dev_vmnet scripts/dev_vmnet.c && codesign -s - -f --entitlements $d/e.plist $d/dev_vmnet
echo; ENT=$d/e.plist probe/run.sh
