// Minimal control program for the XDP overhead benchmark: returns XDP_PASS for every
// frame without touching it. Attaching it isolates the cost of "any native XDP program
// on veth" (e.g. lost GRO/TSO aggregation) from the per-packet work in adg-xdp.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_pass(struct xdp_md *ctx)
{
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
