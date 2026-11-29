// SPDX-License-Identifier: GPL-2.0
/*
 * Failure-only ABI stubs for a kernel without the IPv6 protocol stack.
 *
 * Network drivers can still receive Ethernet frames marked as IPv6.  Extension
 * header parsing must fail closed rather than guessing a transport offset.
 */
#include <linux/cache.h>
#include <linux/errno.h>
#include <linux/export.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>
#include <net/protocol.h>

void (*__fib6_flush_trees)(struct net *net);
EXPORT_SYMBOL(__fib6_flush_trees);

/* No IPv6 offload can be registered without the IPv6 protocol stack. */
const struct net_offload __rcu *inet6_offloads[MAX_INET_PROTOS] __read_mostly;
EXPORT_SYMBOL(inet6_offloads);

bool ipv6_ext_hdr(u8 nexthdr)
{
	return nexthdr == NEXTHDR_HOP ||
	       nexthdr == NEXTHDR_ROUTING ||
	       nexthdr == NEXTHDR_FRAGMENT ||
	       nexthdr == NEXTHDR_AUTH ||
	       nexthdr == NEXTHDR_NONE ||
	       nexthdr == NEXTHDR_DEST;
}
EXPORT_SYMBOL(ipv6_ext_hdr);

int __ipv6_addr_type(const struct in6_addr *addr)
{
	return IPV6_ADDR_ANY;
}
EXPORT_SYMBOL(__ipv6_addr_type);

int ipv6_skip_exthdr(const struct sk_buff *skb, int start, u8 *nexthdrp,
		     __be16 *frag_offp)
{
	if (nexthdrp)
		*nexthdrp = NEXTHDR_NONE;
	if (frag_offp)
		*frag_offp = 0;

	return -EAFNOSUPPORT;
}
EXPORT_SYMBOL(ipv6_skip_exthdr);

int ipv6_find_hdr(const struct sk_buff *skb, unsigned int *offset, int target,
		  unsigned short *fragoff, int *fragflg)
{
	if (fragoff)
		*fragoff = 0;
	if (fragflg)
		*fragflg = 0;

	return -EAFNOSUPPORT;
}
EXPORT_SYMBOL(ipv6_find_hdr);
